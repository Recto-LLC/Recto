using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Recto.Shared.Common;
using Recto.Shared.Protocol.V04;
using Recto.Shared.Services;
using Xunit;

namespace Recto.Shared.Tests.Services;

/// <summary>A failure is told by its cause: no connection, an expired card or code, a person's own "no", a refusal.</summary>
public class FailureWordsTests
{
    private static BootloaderClient Client(HttpStatusCode status, string body)
        => new(new HttpClient(new Fixed(status, body)), NullLogger<BootloaderClient>.Instance);

    private static BootloaderClient Offline() => new(new HttpClient(new Fixed(null, "")), NullLogger<BootloaderClient>.Instance);

    private static async Task<Error> AnswerError(BootloaderClient client)
        => (await client.RespondAsync("https://b.example", "r1",
            new RespondRequest(PhoneId: "p", Decision: RespondDecision.Approved), CancellationToken.None)).Error;

    [Fact]
    public async Task AnAnswer_TellsOfflineGoneAndRefusedApart()
    {
        Assert.Equal(FailureWords.Unreachable, FailureWords.Answer(await AnswerError(Offline())).Title);

        var gone = await AnswerError(Client(HttpStatusCode.BadRequest,
            """{"error":"bootloader_error","detail":"request_id 'r1' not found"}"""));
        Assert.Equal(FailureWords.Gone, FailureWords.Answer(gone).Title);
        // The first answer may have been taken and its reply lost: this is not told as an expiry alone.
        Assert.Contains("already answered", FailureWords.Answer(gone).Text);
        var closed = await AnswerError(Client(HttpStatusCode.Gone,
            """{"error":"top_plane_card_expired","detail":"this act or reset is closed; start it again"}"""));
        Assert.Equal(FailureWords.Gone, FailureWords.Answer(closed).Title);
        Assert.Equal(FailureWords.Expired, FailureWords.WindowClosed("12:00").Title);

        var refused = FailureWords.Answer(await AnswerError(Client(HttpStatusCode.BadRequest,
            """{"error":"bootloader_error","detail":"approved-response signature invalid"}""")));
        Assert.NotEqual(FailureWords.Gone, refused.Title);
        Assert.NotEqual(FailureWords.Unreachable, refused.Title);
        Assert.Contains("signature invalid", refused.Text);
    }

    [Theory]
    [InlineData(-2, true)]      // cancelled
    [InlineData(-4, true)]      // the prompt was closed
    [InlineData(-1, true)]      // not recognised
    [InlineData(-6, false)]     // Face ID is off for the app
    [InlineData(-7, false)]     // none enrolled
    [InlineData(-5, false)]     // no passcode
    public void APersonsOwnNo_IsToldFromAPhoneThatCannot(long code, bool person)
    {
        var refusal = EnclaveErrors.Ios(KeyAct.Sign, new[] { new PlatformFault(EnclaveErrors.LaDomain, code) },
            new BiometricsAnswer(BiometricsStatus.Available, BiometricsKind.FaceId));

        // The demo finishes without a biometric exactly where this is false.
        Assert.Equal(person, EnclaveErrors.PersonDidNotConfirm(refusal));
        var words = FailureWords.KeyAct(refusal);
        Assert.Equal(person, words.Title == FailureWords.NotApproved);
        Assert.Equal(person, words.Text.EndsWith("The request is still waiting."));
        Assert.StartsWith(refusal.Message, words.Text);
    }

    [Fact]
    public void AMissingKey_IsNotAPersonsNo() => Assert.False(EnclaveErrors.PersonDidNotConfirm(EnclaveErrors.KeyMissing()));

    [Theory]
    [InlineData("pairing code expired or invalid", "This code has expired or is wrong.")]
    [InlineData("pairing code already used - get a new code", "This code was already used.")]
    [InlineData("registration challenge expired or invalid", "The pairing took too long.")]
    public async Task ACodesRefusal_IsNamed(string detail, string title)
    {
        var client = Client(HttpStatusCode.BadRequest, JsonSerializer.Serialize(new { error = "bootloader_error", detail }));
        var error = (await client.GetRegistrationChallengeAsync("https://b.example", "123456", CancellationToken.None)).Error;
        Assert.Equal(title, FailureWords.Pairing(error).Title);
    }

    [Fact]
    public async Task APairingWithNoConnection_IsNotToldAsABadCode()
    {
        var error = (await Offline().GetRegistrationChallengeAsync("https://b.example", "123456", CancellationToken.None)).Error;
        Assert.Equal("Couldn't reach the service.", FailureWords.Pairing(error).Title);
    }

    [Fact]
    public void AStoppedPairing_KeepsTheKeysWords_AndABoundAccountNamesTheService()
    {
        Assert.Equal(new FailureWords(FailureWords.NotPaired, EnclaveErrors.KeyMissing().Message),
            FailureWords.Pairing(EnclaveErrors.KeyMissing()));
        var cancelled = EnclaveErrors.AndroidPrompt(10);
        Assert.Equal(new FailureWords(FailureWords.NotPaired, cancelled.Message), FailureWords.Pairing(cancelled));

        var bound = FailureWords.Pairing(Error.Failure("HTTP 409: member_subject_bound: pair again with member_rebind_b64u"));
        Assert.Contains("Contact the service", bound.Text);
        Assert.DoesNotContain("member_rebind", bound.Text);
    }

    // The bootloader mirrors the service's status, so its refusal arrives as a failed request with the service's body.
    [Fact]
    public async Task AServicesRefusal_KeepsTheServicesReason()
    {
        async Task<FailureWords> Refused(string body)
        {
            var request = new DevicesPairRequest("https://s.example",
                new DevicesPairRecord("b", "s", new string('a', 128), "ABCD2345", 4102444800), "a.b.c", "p", "sig");
            var answer = await Client(HttpStatusCode.NotFound, body)
                .PairDeviceAsync("https://b.example", request, CancellationToken.None);
            return FailureWords.Pairing(answer.Error);
        }

        Assert.Equal("This code has expired or is wrong.", (await Refused(
            """{"consumer_status":404,"consumer_body":{"error":"pairing_code_not_found","reason":"Unknown or expired."}}""")).Title);
        Assert.Contains("Someone else holds this key.", (await Refused(
            """{"consumer_status":404,"consumer_body":{"error":"taken","reason":"Someone else holds this key."}}""")).Text);
        Assert.Contains("404", (await Refused("""{"consumer_status":404,"consumer_body":null}""")).Text);
    }

    [Theory]
    [InlineData("""{"status":"pending_approval"}""", false)]
    [InlineData("""{"status":"already_paired"}""", true)]
    [InlineData("""{"status":7}""", true)]
    [InlineData("[]", true)]
    public void AServiceThatStillWaits_IsNotCalledConnected(string body, bool connected)
    {
        using var doc = JsonDocument.Parse(body);
        Assert.Equal(connected, FailureWords.Paired("Example", doc.RootElement).Title == "Connected");
        Assert.Equal("Connected", FailureWords.Paired("Example", null).Title);
    }

    private sealed class Fixed(HttpStatusCode? status, string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => status is { } code
                ? Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(body, Encoding.UTF8, "application/json") })
                : throw new HttpRequestException("no route");
    }
}

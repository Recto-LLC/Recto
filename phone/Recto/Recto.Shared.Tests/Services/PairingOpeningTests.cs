using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Recto.Shared.Common;
using Recto.Shared.Models;
using Recto.Shared.Protocol.V04;
using Recto.Shared.Services;
using Xunit;

namespace Recto.Shared.Tests.Services;

/// <summary>The order of a pairing's first half: a phone that cannot use its biometric costs no pairing code.</summary>
public class PairingOpeningTests
{
    private const string Alias = "identity";
    private const string Challenge = "Y2hhbGxlbmdl";

    // --- no code is spent when the device says no ---------------------------

    [Theory]
    [InlineData(BiometricsStatus.PermissionOff, false)]
    [InlineData(BiometricsStatus.NoneEnrolled, false)]
    [InlineData(BiometricsStatus.NoPasscode, true)]
    [InlineData(BiometricsStatus.LockedOut, false)]
    [InlineData(BiometricsStatus.NoHardware, true)]
    [InlineData(BiometricsStatus.TemporarilyUnavailable, true)]
    [InlineData(BiometricsStatus.UpdateRequired, true)]
    public async Task ADeviceThatSaysNo_StopsThePairing_BeforeAKeyIsTouchedOrACodeIsSent(BiometricsStatus status, bool attests)
    {
        var phone = new Phone { Attests = attests, Says = new(status, BiometricsKind.FaceId) };
        var result = await phone.OpenAsync();

        Assert.Null(result.Opened);
        Assert.Equal(PairingCodeFate.NotSent, result.Code);
        Assert.Equal(EnclaveErrors.Words(phone.Says), result.Refusal!.Message);
        Assert.Empty(phone.Did);
    }

    [Theory]
    [InlineData(BiometricsStatus.Available)]
    [InlineData(BiometricsStatus.Unknown)]   // a device that cannot say is not taken to have said no
    public async Task APhoneThatMakesItsKeyFreely_SignsOnce_BeforeTheCodeIsSent(BiometricsStatus status)
    {
        var phone = new Phone { Says = new(status, BiometricsKind.FaceId) };
        var result = await phone.OpenAsync();

        Assert.Equal(new[] { "make", "make-poll", "sign:delegation", "CODE", "evidence", "sign:challenge" }, phone.Did);
        Assert.Equal(PairingCodeFate.Used, result.Code);
        var opened = result.Opened!;
        Assert.Equal(Challenge, opened.Challenge.ChallengeB64u);
        Assert.Equal(new byte[] { 1 }, opened.Identity.PublicKey);
        Assert.Equal(new byte[] { 2 }, opened.PollPublicKey);
        // Each signature is the one asked for, over the bytes the bootloader checks.
        Assert.Equal(PollSigning.BuildDelegationPayload("AQ", "Ag"), opened.PollDelegation);
        Assert.Equal(Encoding.ASCII.GetBytes(Challenge), opened.ChallengeSignature);
    }

    [Fact]
    public async Task ARefusalAtTheFirstPrompt_CostsNoCode()
    {
        // iOS asks to allow Face ID at the first prompt: "Don't Allow" is only known there.
        var phone = new Phone { SignFailsAt = 1 };
        var result = await phone.OpenAsync();

        Assert.DoesNotContain("CODE", phone.Did);
        Assert.Equal(PairingCodeFate.NotSent, result.Code);
        Assert.Same(Phone.NoSignature, result.Refusal);
    }

    [Theory]
    [InlineData("make")]
    [InlineData("make-poll")]
    public async Task AKeyThatCannotBeMade_CostsNoCode(string failing)
    {
        var phone = new Phone { Fails = failing };
        var result = await phone.OpenAsync();
        Assert.DoesNotContain("CODE", phone.Did);
        Assert.Equal(PairingCodeFate.NotSent, result.Code);
    }

    // --- the platform that attests at creation ------------------------------

    [Fact]
    public async Task AnAttestingPhone_MakesANewKeyOverTheChallenge_SoTheCodeGoesFirst()
    {
        var phone = new Phone { Attests = true };
        var result = await phone.OpenAsync();
        Assert.Equal(new[] { "CODE", "make-attested", "make-poll", "sign:delegation", "evidence", "sign:challenge" }, phone.Did);
        Assert.Equal(DeviceEvidence.AndroidChallenge(Challenge), phone.AttestedOver);
        Assert.NotNull(result.Opened);
    }

    [Fact]
    public async Task AnAttestingPhone_ReusesAKeyABootloaderMayHold_AndThenSignsBeforeTheCode()
    {
        var phone = new Phone { Attests = true, HasKey = true, Journal = null };
        await phone.OpenAsync();
        Assert.Equal(new[] { "read", "make-poll", "sign:delegation", "CODE", "evidence", "sign:challenge" }, phone.Did);
    }

    [Theory]
    [InlineData(true, "make-attested")]
    [InlineData(false, "read")]
    public async Task AKeyNoBootloaderWasSent_IsRemade_OnlyWhereTheKeyCarriesTheChallenge(bool attests, string first)
    {
        var phone = new Phone { Attests = attests, HasKey = true, Journal = IdentityKeyJournal.New };
        await phone.OpenAsync();
        Assert.Contains(first, phone.Did);
        Assert.DoesNotContain(attests ? "read" : "make", phone.Did);
    }

    [Fact]
    public async Task ANewKey_IsJournalledAsSentToNoOne()
    {
        var phone = new Phone();
        await phone.OpenAsync();
        Assert.Equal(IdentityKeyJournal.New, phone.Journal);
    }

    [Fact]
    public async Task AKeystoreThatCannotSay_IsNotTakenToHoldNoKey()
    {
        var phone = new Phone { Fails = "exists" };
        var result = await phone.OpenAsync();
        Assert.Empty(phone.Did);   // no key was made over the one that may be there
        Assert.Equal(PairingCodeFate.NotSent, result.Code);
    }

    // --- what the person is told of the code --------------------------------

    [Theory]
    [InlineData(true, 1)]    // the delegation, on a phone whose key needed the challenge
    [InlineData(false, 2)]   // the challenge itself
    public async Task AStopAfterTheChallengeCame_SaysTheCodeIsUsed(bool attests, int failAt)
    {
        var phone = new Phone { Attests = attests, SignFailsAt = failAt };
        var result = await phone.OpenAsync();
        Assert.Null(result.Opened);
        Assert.Equal(PairingCodeFate.Used, result.Code);
    }

    [Fact]
    public async Task ACodeTheBootloaderRefused_KeepsTheBootloadersWords()
    {
        var phone = new Phone { Fails = "CODE" };
        var result = await phone.OpenAsync();
        Assert.Equal(PairingCodeFate.Refused, result.Code);
        Assert.Equal("CODE", phone.Did[^1]);
        Assert.Equal(result.Refusal!.Message, PairingOpening.WithCode(result.Refusal.Message, result.Code));
        Assert.Equal(3, new HashSet<string>
        {
            PairingOpening.WithCode("x", PairingCodeFate.NotSent),
            PairingOpening.WithCode("x", PairingCodeFate.Refused),
            PairingOpening.WithCode("x", PairingCodeFate.Used),
        }.Count);
    }

    /// <summary>A phone and its bootloader: what each was asked, in order. A signature is the bytes it was asked over.</summary>
    private sealed class Phone : IEnclaveKeyService, IBiometricsAvailability, IPairingStateService
    {
        public static readonly Error NoSignature = new("KeyAct.Cancelled", "no", string.Empty);

        public readonly List<string> Did = new();
        public BiometricsAnswer Says = new(BiometricsStatus.Available, BiometricsKind.FaceId);
        public bool Attests, HasKey;
        public string? Journal;
        public string? Fails;
        public int SignFailsAt;
        public byte[]? AttestedOver;
        private int _signed;

        public Task<PairingOpeningResult> OpenAsync() => new PairingOpening(this, this, this).RunAsync(
            Alias,
            () => Step("CODE", new RegistrationChallengeResponse(Challenge, 0)),
            (_, _, _) =>
            {
                Did.Add("evidence");
                return Task.FromResult<DeviceEvidence?>(null);
            },
            _ => Task.CompletedTask,
            CancellationToken.None);

        private Task<Result<T>> Step<T>(string name, T value)
        {
            Did.Add(name);
            return Task.FromResult(Fails == name ? Result.Failure<T>(Error.Failure(name)) : Result.Success(value));
        }

        public string Algorithm => V04Protocol.AlgorithmEcdsaP256;
        public bool AttestsAtCreation => Attests;
        public Task<BiometricsAnswer> CheckAsync(CancellationToken ct) => Task.FromResult(Says);
        public Task<Result<bool>> KeyExistsAsync(string a, CancellationToken ct) => Task.FromResult(
            Fails == "exists" ? Result.Failure<bool>(Error.Failure("exists")) : Result.Success(HasKey));
        public Task<Result<EnclavePublicKey>> GenerateAsync(string a, CancellationToken ct) => Step("make", Key(1));
        public Task<Result<EnclavePublicKey>> GenerateDeviceKeyAsync(string a, CancellationToken ct) => Step("make-poll", Key(2));
        public Task<Result<EnclavePublicKey>> GetPublicKeyAsync(string a, CancellationToken ct) => Step("read", Key(1));
        public Task<Result<EnclavePublicKey>> GenerateAttestedAsync(string a, byte[] over, CancellationToken ct)
        {
            AttestedOver = over;
            return Step("make-attested", Key(1));
        }

        public Task<Result<byte[]>> SignAsync(string a, byte[] message, CancellationToken ct)
        {
            Did.Add(Encoding.ASCII.GetString(message) == Challenge ? "sign:challenge" : "sign:delegation");
            return Task.FromResult(++_signed == SignFailsAt ? Result.Failure<byte[]>(NoSignature) : Result.Success(message));
        }

        private static EnclavePublicKey Key(byte b) => new(new[] { b }, V04Protocol.AlgorithmEcdsaP256);

        public Task<string?> GetIdentityKeyJournalAsync(CancellationToken ct) => Task.FromResult(Journal);
        public Task SetIdentityKeyJournalAsync(string? entry, CancellationToken ct)
        {
            Journal = entry;
            return Task.CompletedTask;
        }

        public Task<Result> DeleteAsync(string a, CancellationToken ct) => throw new NotSupportedException();
        public Task<Result<PairingState?>> GetCurrentAsync(CancellationToken ct) => throw new NotSupportedException();
        public Task<Result> SaveAsync(PairingState state, CancellationToken ct) => throw new NotSupportedException();
        public Task<Result> ClearAsync(CancellationToken ct) => throw new NotSupportedException();
        public Task<Result<string>> GetOrCreatePhoneIdAsync(CancellationToken ct) => throw new NotSupportedException();
    }
}

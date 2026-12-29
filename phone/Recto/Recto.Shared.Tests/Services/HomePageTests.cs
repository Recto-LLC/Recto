using System.Net;
using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.Web.HtmlRendering;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.JSInterop;
using NSubstitute;
using Recto.Shared.Capability;
using Recto.Shared.Common;
using Recto.Shared.Models;
using Recto.Shared.Pages;
using Recto.Shared.Services;
using Xunit;

namespace Recto.Shared.Tests.Services;

/// <summary>The home page itself, rendered: what a person reads as a code is scanned, as the app comes back and in the
/// demo. The phone's services are stand-ins; the words are the page's own.</summary>
[Collection("AppInFront")]   // a page that starts to poll ends the last one's, in the whole process
public sealed class HomePageTests : IAsyncDisposable, IComponentActivator
{
    private const string Lookalike = "https://bootl\u043eader.example.com:8443/";
    private const string Used = "The pairing code has been used";

    private readonly IPairDeepLinkState _link = Substitute.For<IPairDeepLinkState>();
    private readonly IBiometricsAvailability _biometrics = Substitute.For<IBiometricsAvailability>();
    private readonly INotificationSettings _notifications = Substitute.For<INotificationSettings>();
    private readonly IAppResumeSignal _resume = Substitute.For<IAppResumeSignal>();
    private readonly IPairingStateService _pairing = Substitute.For<IPairingStateService>();
    private readonly IConnectedServiceRegistry _registry = Substitute.For<IConnectedServiceRegistry>();
    private readonly IUnpairService _unpair = Substitute.For<IUnpairService>();
    private readonly IPushWakeSignal _wake = Substitute.For<IPushWakeSignal>();
    private readonly NoRoute _route = new();
    private readonly ServiceProvider _services;
    private readonly HtmlRenderer _renderer;
    private HtmlRootComponent _root;
    private Home? _home;

    public HomePageTests()
    {
        _link.TryConsume().Returns((PairDeepLinkPayload?)null);
        Device(BiometricsStatus.Available);
        _notifications.ReadAsync().Returns(NotificationsStatus.On);
        Paired(null);
        _registry.GetAllAsync(default).ReturnsForAnyArgs(
            Result.Success<IReadOnlyList<ConnectedService>>(Array.Empty<ConnectedService>()));
        _unpair.UnpairAllAsync(default!, default).ReturnsForAnyArgs(new UnpairAllResult(UnpairAllStatus.Completed));

        var tokens = Substitute.For<IPushTokenService>();
        IBootloaderClient client = new BootloaderClient(new HttpClient(_route), NullLogger<BootloaderClient>.Instance);
        _services = new ServiceCollection()
            .AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance)
            .AddSingleton<IComponentActivator>(this)
            .AddSingleton<NavigationManager>(new StillNavigation())
            .AddSingleton(_link).AddSingleton(_biometrics).AddSingleton(_notifications).AddSingleton(_resume)
            .AddSingleton(_pairing).AddSingleton(_registry).AddSingleton(_unpair).AddSingleton(tokens).AddSingleton(client)
            .AddSingleton(new PushTokenSync(tokens, client, Substitute.For<IPushTokenSendStore>()))
            .AddSingleton(new SeenPayloads())
            .AddSingleton<IDeviceSettings>(new NullDeviceSettings())
            .AddSingleton(Substitute.For<IFormFactor>()).AddSingleton(Substitute.For<IEnclaveKeyService>())
            .AddSingleton(Substitute.For<ITotpService>()).AddSingleton(Substitute.For<IEthSignService>())
            .AddSingleton(Substitute.For<IBtcSignService>()).AddSingleton(Substitute.For<IEd25519ChainSignService>())
            .AddSingleton(Substitute.For<ITronSignService>()).AddSingleton(Substitute.For<IPinningService>())
            .AddSingleton(Substitute.For<IGenesisStateService>()).AddSingleton(Substitute.For<IJSRuntime>())
            .AddSingleton(_wake).AddSingleton<IAppInFront>(new InMemoryAppInFront()).AddSingleton(Substitute.For<IPushTokenRefreshSignal>())
            .BuildServiceProvider();
        _renderer = new HtmlRenderer(_services, NullLoggerFactory.Instance);
    }

    [Fact]
    public async Task AScannedCode_NamesTheAddressItCarries_AndDoesNotVouchForIt()
    {
        await OpenAsync();
        Assert.Contains("choose Pair my phone", await TextAsync());
        Assert.Contains("App Store reviewer", await VisibleAsync());

        Scan(Lookalike);
        var page = await UntilAsync(p => p.Contains("Connect your phone"));
        Assert.Contains("xn--bootlader-42h.example.com:8443", page);
        Assert.Contains("scanned the code there", page);
        Assert.Contains("up to three times", page);
        // Where the build carries a service, it is named as what the app pairs with, never as what the code proved.
        if (KnownConsumer.Current is { } known)
        {
            Assert.Contains($"{known.AppName} at {AddressToCheck.Of(known.BaseUrl)}", page);
            Assert.True(page.IndexOf("xn--", StringComparison.Ordinal) < page.IndexOf(known.AppName, StringComparison.Ordinal));
            Assert.Contains("does not prove", page);
        }
        foreach (var owners in new[] { "Test device", "Owner reset", "Recovery device" }) Assert.DoesNotContain(owners, page);
        Assert.DoesNotContain("App Store reviewer", await VisibleAsync());
    }

    [Fact]
    public async Task APhoneWithNoFaceId_IsWarned_AndTheDemoIsNot()
    {
        Device(BiometricsStatus.NoHardware);
        await OpenAsync();
        var page = await TextAsync();
        Assert.Contains("does not run without it", page);
        Assert.Contains("The demo above works without a face or fingerprint.", page);

        await SetAsync("_pairingCode", "000000");
        page = await TextAsync();
        Assert.DoesNotContain("does not run without it", page);
        Assert.Contains("Demo mode active", page);
    }

    /// <summary>A push can start the app behind a locked screen (an iPhone, 2026-12-29: it asked there, unsigned).</summary>
    [Fact]
    public async Task StartedBehindTheScreen_NothingIsAsked_UntilThePersonSeesIt()
    {
        InMemoryAppInFront.SetGlobal(false);
        try
        {
            Paired(Demo() with { BootloaderUrl = "https://b.example" });
            await OpenAsync();
            _wake.WakeRequested += Raise.Event<Action>();
            await Task.Delay(300);
            Assert.Equal(0, _route.Asks);

            InMemoryAppInFront.SetGlobal(true);
            for (var i = 0; i < 100 && _route.Asks < 2; i++) await Task.Delay(50);
            Assert.True(_route.Asks >= 2, $"{_route.Asks}");       // its cards, and its phones
        }
        finally
        {
            InMemoryAppInFront.SetGlobal(true);
        }
    }

    [Fact]
    public async Task ANewCode_IsNotToldAsTheUsedOne()
    {
        Device(BiometricsStatus.LockedOut);
        await OpenAsync();
        var words = EnclaveErrors.Words(new(BiometricsStatus.LockedOut, BiometricsKind.FaceId))!;
        foreach (var kind in new[] { PairDeepLinkKind.Service, PairDeepLinkKind.Bootloader })
        {
            await SetAsync("_biometricsStatusMessage", PairingOpening.WithCode(words, PairingCodeFate.Used));
            Assert.Contains(Used, await TextAsync());
            Scan("https://b.example/", kind);
            var page = await UntilAsync(p => !p.Contains(Used));
            Assert.Contains("is locked after too many failed tries", page);   // the device's own state stands
        }
    }

    [Fact]
    public async Task OnAPairedPhone_ANoticeOfTheDevicesState_GoesWhenThePersonHasPutItRight()
    {
        Paired(Demo());
        Device(BiometricsStatus.PermissionOff);
        await OpenAsync();
        var refusal = EnclaveErrors.Ios(KeyAct.Sign, [], new(BiometricsStatus.PermissionOff, BiometricsKind.FaceId));
        await CallAsync("ShowKeyRefusalAsync", refusal);
        Assert.Contains("Face ID is off for Recto", await TextAsync());

        _resume.Resumed += Raise.Event<Action>();
        await UntilAsync(p => p.Contains("Face ID is off for Recto"));   // still off: it stands

        Device(BiometricsStatus.Available);
        _resume.Resumed += Raise.Event<Action>();
        await UntilAsync(p => !p.Contains("Face ID is off for Recto"));
    }

    [Fact]
    public async Task NotificationsAllowedAfterThePageOpened_AreNotCalledOff()
    {
        Paired(Demo() with { BootloaderUrl = "https://b.example" });
        _notifications.ReadAsync().Returns(NotificationsStatus.Off);
        await OpenAsync();
        await UntilAsync(p => p.Contains("Notifications are off"));

        _notifications.ReadAsync().Returns(NotificationsStatus.On);
        _resume.Resumed += Raise.Event<Action>();   // what the Android activity raises on the person's answer
        await UntilAsync(p => !p.Contains("Notifications are off"));
    }

    [Fact]
    public async Task StartFresh_AfterADemoFromAScannedCode_IsTheOrdinaryPage()
    {
        await OpenAsync();
        Scan("https://b.example/");
        await UntilAsync(p => p.Contains("Connect your phone"));
        await SetAsync("_paired", Demo());
        Assert.Contains("Demo mode active", await TextAsync());

        await CallAsync("HandleStartFreshClick");
        var page = await TextAsync();
        Assert.DoesNotContain("Connect your phone", page);
        Assert.Contains("App Store reviewer", await VisibleAsync());
    }

    // The two below need a build that carries a service (known-consumer.json); in one that carries none the page shows
    // neither, and that is what they check.
    [Fact]
    public async Task AServiceWithNoSignedPairing_AsksForOne_AndLeadsToTheBuildsOwnService()
    {
        var known = KnownConsumer.Current;
        Paired(Demo() with { BootloaderUrl = "https://b.example" });
        await OpenAsync();
        // The name and address came with a request: the bootloader's word.
        await SetAsync("_connectedServices", (IReadOnlyList<ConnectedService>)
        [
            new(known?.AppId ?? "svc", "Someone Else", "", "https://elsewhere.example", null,
                DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, 1),
        ]);
        var html = await HtmlAsync();
        Assert.Equal(known is not null, html.Contains("Pair this service once more"));
        Assert.DoesNotContain("href=\"https://elsewhere.example", html);
        if (known is not null) Assert.Contains($"href=\"{known.BaseUrl}\"", html);
    }

    [Fact]
    public async Task APairedPhone_IsToldToScan_AndThenToConnect()
    {
        Paired(Demo() with { BootloaderUrl = "https://b.example" });
        await OpenAsync();
        if (!KnownConsumer.IsConfigured)
        {
            Assert.DoesNotContain("Add a service", await TextAsync());
            return;
        }
        Assert.Contains("point this phone's camera at the code", await TextAsync());
        Scan("https://b.example/");
        var page = await UntilAsync(p => p.Contains("Tap Connect."));
        Assert.Contains("ABCD2345", page);
        Assert.DoesNotContain("master pubkey", page);
    }

    [Fact]
    public async Task AddAService_StandsAboveWhatWaits_UntilItIsPutBack_AndNeverMovesWhileAPairingRuns()
    {
        if (!KnownConsumer.IsConfigured) return;
        Paired(Demo() with { BootloaderUrl = "https://b.example" });
        await OpenAsync();
        Assert.False(await AboveAsync());
        Scan("https://b.example/");
        await UntilAsync(p => p.Contains("Tap Connect."));
        Assert.True(await AboveAsync());

        await SetAsync("_pairServiceBusy", true);
        await DoAsync("PutAddServiceBack");
        Assert.True(await AboveAsync());

        await SetAsync("_pairServiceBusy", false);
        await SetAsync("_pairServiceSuccessMessage", "It is connected.");
        var page = await TextAsync();
        Assert.Contains("It is connected.", page);
        Assert.Contains("Done", page);
        Assert.True(await AboveAsync());

        await DoAsync("DismissPairServiceSuccess");
        await DoAsync("PutAddServiceBack");
        Assert.False(await AboveAsync());
        Assert.DoesNotContain("It is connected.", await TextAsync());
        Assert.Contains("Add a service", await TextAsync());
    }

    private async Task<bool> AboveAsync()
    {
        var page = await TextAsync();
        return page.IndexOf("Add a service", StringComparison.Ordinal) < page.IndexOf("Waiting for you", StringComparison.Ordinal);
    }

    private Task DoAsync(string method) => _renderer.Dispatcher.InvokeAsync(() =>
    {
        typeof(Home).GetMethod(method, BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(_home, null);
        Render();
    });

    // --- the page ---

    private static PairingState Demo() => new("p", "b", "demo://recto-app-review", [], DateTimeOffset.UtcNow);

    private void Paired(PairingState? state)
        => _pairing.GetCurrentAsync(default).ReturnsForAnyArgs(Result.Success(state));

    private void Device(BiometricsStatus status)
        => _biometrics.CheckAsync(default).ReturnsForAnyArgs(new BiometricsAnswer(status, BiometricsKind.FaceId));

    private void Scan(string bootloader, PairDeepLinkKind kind = PairDeepLinkKind.Service)
    {
        var payload = kind == PairDeepLinkKind.Service
            ? new PairDeepLinkPayload("ABCD2345", null, kind, bootloader, "123456", "subject", 4102444800)
            : new PairDeepLinkPayload("123456", bootloader, kind);
        _link.PayloadArrived += Raise.Event<Action<PairDeepLinkPayload>>(payload);
    }

    private Task OpenAsync() => _renderer.Dispatcher.InvokeAsync(async () => { _root = await _renderer.RenderComponentAsync<Home>(); });

    private Task<string> HtmlAsync() => _renderer.Dispatcher.InvokeAsync(() => _root.ToHtmlString());

    private static string Words(string html)
        => Regex.Replace(WebUtility.HtmlDecode(Regex.Replace(html, "<[^>]*>", " ")), @"\s+", " ").Replace(" .", ".");

    private async Task<string> TextAsync() => Words(await HtmlAsync());

    // Without the reviewer's banner where it is hidden.
    private async Task<string> VisibleAsync()
        => Words(Regex.Replace(await HtmlAsync(), @"<div[^>]*\shidden[\s>].*?</div>", "", RegexOptions.Singleline));

    private async Task<string> UntilAsync(Func<string, bool> holds)
    {
        var page = await TextAsync();
        for (var i = 0; i < 100 && !holds(page); i++)
        {
            await Task.Delay(20);
            page = await TextAsync();
        }
        Assert.True(holds(page), page);
        return page;
    }

    private Task SetAsync(string field, object? value) => _renderer.Dispatcher.InvokeAsync(() =>
    {
        typeof(Home).GetField(field, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(_home, value);
        Render();
    });

    private Task CallAsync(string method, params object[] args) => _renderer.Dispatcher.InvokeAsync(async () =>
    {
        await (Task)typeof(Home).GetMethod(method, BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(_home, args)!;
        Render();
    });

    private void Render()
        => typeof(ComponentBase).GetMethod("StateHasChanged", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(_home, null);

    IComponent IComponentActivator.CreateInstance(Type type)
    {
        var made = (IComponent)Activator.CreateInstance(type)!;
        if (made is Home home) _home = home;
        return made;
    }

    public async ValueTask DisposeAsync()
    {
        await _renderer.DisposeAsync();
        await _services.DisposeAsync();
    }

    private sealed class NoRoute : HttpMessageHandler
    {
        private int _asks;
        public int Asks => Volatile.Read(ref _asks);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref _asks);
            throw new HttpRequestException("no route");
        }
    }

    private sealed class StillNavigation : NavigationManager
    {
        public StillNavigation() => Initialize("https://0.0.0.0/", "https://0.0.0.0/");

        protected override void NavigateToCore(string uri, NavigationOptions options)
        {
        }
    }
}

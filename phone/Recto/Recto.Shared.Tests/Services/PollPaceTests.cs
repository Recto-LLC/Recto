using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Recto.Shared.Models;
using Recto.Shared.Services;
using Xunit;

namespace Recto.Shared.Tests.Services;

/// <summary>How often a paired phone asks for its cards: quickly while something goes on, quietly once a wake is known to
/// reach it, and not at all while the app is behind.</summary>
[Collection("AppInFront")]
public sealed class PollPaceTests : IDisposable
{
    private sealed class Clock : TimeProvider
    {
        public TimeSpan Now = TimeSpan.FromHours(1);
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Now.Ticks;
    }

    private readonly Clock _clock = new();
    private readonly InMemoryAppInFront _front = new();
    private readonly List<TimeSpan> _asks = [];

    public PollPaceTests() => InMemoryAppInFront.SetGlobal(true);
    public void Dispose() => InMemoryAppInFront.SetGlobal(true);

    /// <summary>The loop itself, for a stretch of the clock's time; <paramref name="at"/> runs at each beat.</summary>
    private async Task RunAsync(PollPace pace, TimeSpan stretch, bool cards = false, Action<TimeSpan>? at = null, Action? ask = null)
    {
        var start = _clock.Now;
        using var end = new CancellationTokenSource();
        await PollLoop.RunAsync(
            _ => { pace.Asked(); _asks.Add(_clock.Now - start); ask?.Invoke(); return Task.CompletedTask; },
            () => cards, pace, _front,
            (wait, ct) =>
            {
                _clock.Now += wait;
                at?.Invoke(_clock.Now - start);
                if (_clock.Now - start >= stretch) end.Cancel();
                ct.ThrowIfCancellationRequested();
                return Task.CompletedTask;
            },
            end.Token).WaitAsync(TimeSpan.FromSeconds(10));
    }

    private PollPace Pace(bool proven)
    {
        var pace = new PollPace(_clock) { WakeProven = proven };
        pace.Stir();
        return pace;
    }

    [Fact]
    public async Task AfterAMinute_AWokenPhoneAsksEveryTwentySecondsOrSo()
    {
        await RunAsync(Pace(proven: true), TimeSpan.FromHours(1));
        Assert.Equal(20, _asks.FindAll(t => t < PollPace.StaysQuick).Count);
        for (var i = 21; i < _asks.Count; i++)
            Assert.InRange((_asks[i] - _asks[i - 1]).TotalSeconds, 19, 23);
        Assert.InRange(_asks.Count, 180, 200);      // it was 1,200
    }

    [Fact]
    public async Task APhoneNoWakeHasReached_KeepsTheQuickPace()
    {
        await RunAsync(Pace(proven: false), TimeSpan.FromMinutes(10));
        Assert.Equal(200, _asks.Count);
    }

    [Fact]
    public async Task WhileACardWaits_ThePaceIsQuick()
    {
        await RunAsync(Pace(proven: true), TimeSpan.FromMinutes(10), cards: true);
        Assert.Equal(200, _asks.Count);
    }

    [Fact]
    public async Task AStir_MakesItQuickAgain_WithinABeat()
    {
        var pace = Pace(proven: true);
        await RunAsync(pace, TimeSpan.FromMinutes(6), at: t => { if (t == TimeSpan.FromMinutes(5)) pace.Stir(); });
        Assert.Contains(TimeSpan.FromMinutes(5), _asks);
        Assert.Equal(20, _asks.FindAll(t => t >= TimeSpan.FromMinutes(5)).Count);
    }

    [Fact]
    public async Task AnOutage_IsAskedQuicklyForAMinute_AndThenQuietly()
    {
        var pace = Pace(proven: true);
        await RunAsync(pace, TimeSpan.FromMinutes(30), ask: pace.Failed);
        Assert.InRange(_asks.Count, 100, 115);

        _asks.Clear();
        pace.Answered();
        await RunAsync(pace, TimeSpan.FromMinutes(1), ask: pace.Failed);
        Assert.InRange(_asks.Count, 17, 20);        // a new outage is quick again
    }

    [Fact]
    public async Task BehindAnotherApp_NothingIsAsked_AndComingBackGoesOn()
    {
        InMemoryAppInFront.SetGlobal(false);
        using var end = new CancellationTokenSource();
        var asked = new TaskCompletionSource();
        var pace = new PollPace(_clock);
        var loop = PollLoop.RunAsync(
            _ => { asked.TrySetResult(); return Task.CompletedTask; }, () => true, pace, _front, Task.Delay, end.Token);

        await Task.Delay(100);
        Assert.False(asked.Task.IsCompleted);
        Assert.False(loop.IsCompleted);             // paused, not stopped

        InMemoryAppInFront.SetGlobal(true);
        await asked.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await end.CancelAsync();
        await loop.WaitAsync(TimeSpan.FromSeconds(5));
    }

    /// <summary>The host's side, read as it is written: no test runs a MAUI window.</summary>
    [Fact]
    public void AWindowIsBehind_UntilItIsActivated()
    {
        var dir = new System.IO.DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !System.IO.File.Exists(System.IO.Path.Combine(dir.FullName, "Recto", "App.xaml.cs"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var app = System.IO.File.ReadAllText(System.IO.Path.Combine(dir.FullName, "Recto", "App.xaml.cs"));
        Assert.True(app.IndexOf("InMemoryAppInFront.SetGlobal(false);", StringComparison.Ordinal)
            < app.IndexOf("window.Stopped +=", StringComparison.Ordinal));
        Assert.Contains("window.Activated += (_, _) => Recto.Shared.Services.InMemoryAppInFront.SetGlobal(true);", app);
        Assert.DoesNotContain("window.Created +=", app);
    }

    [Fact]
    public async Task APausedLoop_EndsWhenItIsCancelled()
    {
        InMemoryAppInFront.SetGlobal(false);
        using var end = new CancellationTokenSource();
        var loop = PollLoop.RunAsync(_ => Task.CompletedTask, () => false, new PollPace(_clock), _front, Task.Delay, end.Token);
        await end.CancelAsync();
        await loop.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task ANewPagesLoop_EndsTheOneLeftBehind_AndNotOneThatEndedItself()
    {
        var (old, gone, mine) = (new CancellationTokenSource(), new CancellationTokenSource(), new CancellationTokenSource());
        PollLoop.TakeOver(old);
        var left = PollLoop.RunAsync(_ => Task.CompletedTask, () => true, new PollPace(_clock), _front, Task.Delay, old.Token);
        PollLoop.TakeOver(gone);
        await left.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(gone.IsCancellationRequested);

        gone.Dispose();
        PollLoop.TakeOver(mine);
        Assert.False(mine.IsCancellationRequested);
    }

    [Fact]
    public async Task AnAskThatThrows_DoesNotEndTheLoop()
    {
        await RunAsync(Pace(proven: false), TimeSpan.FromSeconds(30), ask: () => throw new InvalidOperationException());
        Assert.Equal(10, _asks.Count);
    }

    // --- a wake that stopped coming ---------------------------------------------------

    [Theory]
    [InlineData(5, 5, true)]        // the wake came just before the ask that found the card
    [InlineData(20, 5, true)]       // a quiet beat before: a slow bootloader
    [InlineData(-5, 10, true)]      // after the phone had found it
    [InlineData(60, 5, false)]      // an older card's
    [InlineData(null, 10, false)]   // none
    public void ACardWithNoWake_IsToldFromOneThatHadIt(int? wokenBefore, int judgedAfter, bool came)
    {
        var pace = new PollPace(_clock) { WakeProven = true };
        pace.InFront();
        _clock.Now += TimeSpan.FromMinutes(5);
        if (wokenBefore is >= 0) pace.Woken();
        _clock.Now += TimeSpan.FromSeconds(Math.Max(0, wokenBefore ?? 0));
        var found = Assert.NotNull(pace.CardFound());
        if (wokenBefore is < 0) { _clock.Now += TimeSpan.FromSeconds(-wokenBefore.Value); pace.Woken(); }
        _clock.Now += TimeSpan.FromSeconds(judgedAfter);
        Assert.Equal(came, pace.WakeCameFor(found));
    }

    [Fact]
    public void ACardThatWaitedAsTheAppOpened_OrOnAnUnprovenPhone_IsNotJudged()
    {
        var pace = new PollPace(_clock) { WakeProven = true };
        _clock.Now += TimeSpan.FromHours(1);
        pace.InFront();
        _clock.Now += TimeSpan.FromSeconds(3);
        Assert.Null(pace.CardFound());
        _clock.Now += TimeSpan.FromMinutes(5);
        pace.WakeProven = false;
        Assert.Null(pace.CardFound());
    }

    // --- a wake that is known to arrive ---------------------------------------------

    private sealed class Store : IPushTokenSendStore
    {
        public readonly Dictionary<string, string> Kept = [];
        public bool Broken;
        public Task<string?> GetLastSentHashAsync(string key, CancellationToken ct)
            => Broken ? throw new InvalidOperationException() : Task.FromResult(Kept.GetValueOrDefault(key));
        public Task SetLastSentHashAsync(string key, string hash, CancellationToken ct) { Kept[key] = hash; return Task.CompletedTask; }
        public Task ForgetAsync(string key, CancellationToken ct) { Kept.Remove(key); return Task.CompletedTask; }
    }

    private static PairingState Paired(string bootloader) =>
        new("phone-1", bootloader, "https://b.example", Array.Empty<ManagedSecretRef>(), DateTimeOffset.UnixEpoch);

    [Fact]
    public async Task AWake_ProvesTheTokenTheBootloaderHolds_AndNoOther()
    {
        var store = new Store();
        var sync = new PushTokenSync(null!, null!, store);
        var (one, two, ct) = (Paired("rb1-one"), Paired("rb1-two"), CancellationToken.None);

        await sync.RecordWakeAsync(one, ct);
        Assert.False(await sync.WakeProvenAsync(one, ct));      // the bootloader holds no token

        await sync.RecordRegistrationAsync(one, new PushToken("a", PushPlatform.Apns), ct);
        await sync.RecordRegistrationAsync(two, new PushToken("a", PushPlatform.Apns), ct);
        Assert.False(await sync.WakeProvenAsync(one, ct));      // held, and no wake yet
        await sync.RecordWakeAsync(one, ct);
        Assert.True(await sync.WakeProvenAsync(one, ct));
        Assert.False(await sync.WakeProvenAsync(two, ct));      // another pairing

        await sync.ForgetWakeAsync(one, ct);
        Assert.False(await sync.WakeProvenAsync(one, ct));      // it stopped coming
        Assert.Null(await store.GetLastSentHashAsync(PushTokenSync.StoreKey(one), ct));     // and the token goes out again
        Assert.NotNull(await store.GetLastSentHashAsync(PushTokenSync.StoreKey(two), ct));

        await sync.RecordRegistrationAsync(one, new PushToken("b", PushPlatform.Apns), ct);
        Assert.False(await sync.WakeProvenAsync(one, ct));      // another token
        await sync.RecordRegistrationAsync(one, null, ct);
        Assert.False(await sync.WakeProvenAsync(one, ct));      // none
    }

    [Fact]
    public async Task WhatCannotBeRead_IsNotProven()
    {
        var sync = new PushTokenSync(null!, null!, new Store { Broken = true });
        await sync.RecordWakeAsync(Paired("rb1-one"), CancellationToken.None);
        Assert.False(await sync.WakeProvenAsync(Paired("rb1-one"), CancellationToken.None));
        Assert.False(await sync.WakeProvenAsync(null, CancellationToken.None));
    }
}

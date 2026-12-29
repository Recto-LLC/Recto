namespace Recto.Shared.Services;

/// <summary>
/// How often a paired phone asks its bootloader for cards while the app is in front of the person. Every
/// <see cref="Quick"/> while something is going on: a card waits, or it is less than <see cref="StaysQuick"/> since the
/// app opened or came back, a wake arrived, the cards changed or the bootloader stopped answering. Then every
/// <see cref="Quiet"/>, where a push wake brings a new card at once.
/// <para>
/// THE QUIET PACE IS EARNED. It holds only once a wake has reached this phone with the push token its bootloader holds
/// (<see cref="PushTokenSync.WakeProvenAsync"/>). A phone no wake has reached keeps the quick pace: its own asking is all
/// that finds a card. And it is lost again: a card the phone finds by asking, with no wake for it
/// (<see cref="CardFound"/>, <see cref="WakeCameFor"/>), says that wakes no longer come.
/// </para>
/// </summary>
public sealed class PollPace(TimeProvider? clock = null)
{
    public static readonly TimeSpan Quick = TimeSpan.FromSeconds(3);
    public static readonly TimeSpan Quiet = TimeSpan.FromSeconds(20);
    public static readonly TimeSpan StaysQuick = TimeSpan.FromMinutes(1);

    // A timer may end a little early; an ask is not put off a whole beat for it.
    private static readonly TimeSpan Slack = TimeSpan.FromMilliseconds(500);

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private long? _asked;
    private long? _stirred;
    private long? _wokenAt;
    private long _inFrontSince;
    private bool _failing;

    /// <summary>How long a wake for a card may take after the phone has found the card itself.</summary>
    public static readonly TimeSpan WakeGrace = TimeSpan.FromSeconds(10);

    // A card that was there before the app was opened had its wake then, drawn by the phone's system and not told to the
    // app. Only one that comes well after says anything.
    private static readonly TimeSpan Settled = TimeSpan.FromSeconds(30);

    /// <summary>A wake has reached this phone with the token its bootloader holds.</summary>
    public bool WakeProven { get; set; }

    /// <summary>Something happened: ask quickly for a while.</summary>
    public void Stir() => _stirred = _clock.GetTimestamp();

    /// <summary>The app opened or came back.</summary>
    public void InFront()
    {
        _inFrontSince = _clock.GetTimestamp();
        Stir();
    }

    /// <summary>A wake arrived.</summary>
    public void Woken()
    {
        _wokenAt = _clock.GetTimestamp();
        Stir();
    }

    /// <summary>A card came that was not here before. Answers when, if a wake was due for it: ask
    /// <see cref="WakeCameFor"/> with that, <see cref="WakeGrace"/> later.</summary>
    public long? CardFound()
    {
        Stir();
        return WakeProven && _clock.GetElapsedTime(_inFrontSince) >= Settled ? _clock.GetTimestamp() : null;
    }

    /// <summary>Whether a wake came with the card found then: at most a quiet beat before it, or since.</summary>
    public bool WakeCameFor(long found) => _wokenAt is { } woken && _clock.GetElapsedTime(woken, found) <= Quiet + Quick;

    /// <summary>The bootloader is being asked now, by the loop or by anything else.</summary>
    public void Asked() => _asked = _clock.GetTimestamp();

    /// <summary>It answered.</summary>
    public void Answered() => _failing = false;

    /// <summary>It did not. The first time after an answer it is asked quickly for a while, so a short outage ends soon;
    /// a long one is not asked quickly for ever.</summary>
    public void Failed()
    {
        if (!_failing) Stir();
        _failing = true;
    }

    /// <summary>Whether it is time to ask again.</summary>
    public bool IsDue(bool cardsWait)
        => _asked is not { } asked || _clock.GetElapsedTime(asked) >= Pace(cardsWait) - Slack;

    private TimeSpan Pace(bool cardsWait)
        => !WakeProven || cardsWait || (_stirred is { } stirred && _clock.GetElapsedTime(stirred) < StaysQuick)
            ? Quick
            : Quiet;
}

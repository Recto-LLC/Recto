namespace Recto.Shared.Services;

/// <summary>
/// Whether the person can see the app. While it is behind, or the screen is off, the bootloader is not asked for cards:
/// nothing found then would be shown, and the notification that tells of a card is the bootloader's wake, drawn by the
/// phone's own system. Coming back asks at once (<see cref="IAppResumeSignal"/>).
/// </summary>
public interface IAppInFront
{
    /// <summary>Whether it is now.</summary>
    bool IsInFront { get; }

    /// <summary>Ends when the app is in front: at once when it is now.</summary>
    Task UntilInFrontAsync(CancellationToken ct);
}

/// <summary>
/// Told by the host's window (<c>App.xaml.cs</c>). One state for the process, as a new window can take an old one's place,
/// and in front until told otherwise: a host that says nothing goes on asking. A phone's host says "behind" as it makes a
/// window and "in front" once the person sees it: a push can start the app behind a locked screen.
/// </summary>
public sealed class InMemoryAppInFront : IAppInFront
{
    private static readonly object s_gate = new();
    private static TaskCompletionSource? s_behind;   // null while in front

    public static void SetGlobal(bool inFront)
    {
        TaskCompletionSource? back = null;
        lock (s_gate)
        {
            if (inFront)
            {
                back = s_behind;
                s_behind = null;
            }
            else
            {
                s_behind ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
        }
        back?.TrySetResult();
    }

    public bool IsInFront
    {
        get { lock (s_gate) return s_behind is null; }
    }

    public Task UntilInFrontAsync(CancellationToken ct)
    {
        Task? back;
        lock (s_gate) back = s_behind?.Task;
        return back is null ? Task.CompletedTask : back.WaitAsync(ct);
    }
}

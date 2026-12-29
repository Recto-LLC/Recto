namespace Recto.Shared.Services;

/// <summary>
/// Asks for cards again and again until it is cancelled, at the pace <see cref="PollPace"/> sets, and not at all while the
/// app is behind (<see cref="IAppInFront"/>). A pause is not a stop: a page whose loop was cancelled has refused its
/// bootloader, and stays so until that is settled (<see cref="ResumePolicy"/>).
/// </summary>
public static class PollLoop
{
    private static CancellationTokenSource? s_newest;

    /// <summary>
    /// One loop in the process: the page that starts one ends the last page's. Android closes the app's window on Back and
    /// keeps the process, and the page of that window is never told; opened again, it went on asking beside the new one.
    /// </summary>
    public static void TakeOver(CancellationTokenSource mine)
    {
        try
        {
            Interlocked.Exchange(ref s_newest, mine)?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // That page ended its own.
        }
    }

    /// <param name="refresh">Asks once. What it throws ends that one ask, never the loop.</param>
    /// <param name="cardsWait">Whether a card is on the screen now.</param>
    /// <param name="pace">How often.</param>
    /// <param name="inFront">Whether the person can see the app.</param>
    /// <param name="delay">Waits; <see cref="Task.Delay(TimeSpan, CancellationToken)"/> outside a test.</param>
    /// <param name="ct">Ends the loop.</param>
    public static async Task RunAsync(
        Func<CancellationToken, Task> refresh, Func<bool> cardsWait, PollPace pace, IAppInFront inFront,
        Func<TimeSpan, CancellationToken, Task> delay, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await inFront.UntilInFrontAsync(ct);
                if (pace.IsDue(cardsWait()))
                {
                    try
                    {
                        await refresh(ct);
                    }
                    catch (Exception ex) when (!ct.IsCancellationRequested)
                    {
                        System.Diagnostics.Debug.WriteLine($"[Recto/DIAG] PollLoop: refresh threw {ex.GetType().Name}");
                    }
                }
                await delay(PollPace.Quick, ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // The loop's end.
        }
    }
}

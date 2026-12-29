namespace Recto;

public partial class App : Application
{
    private WeakReference<Window> _newest = new(null!);

    public App()
    {
        InitializeComponent();
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var window = new Window(new MainPage()) { Title = "Recto" };

        // Back from the background (not a cold launch): the paired page
        // re-sends a changed push token and fetches pending at once.
        window.Resumed += (_, _) =>
        {
            Recto.Shared.Services.InMemoryAppInFront.SetGlobal(true);
            Recto.Shared.Services.InMemoryAppResumeSignal.SignalResumedGlobal();
        };

        // Off the screen (behind another app, or the screen off) the bootloader is not asked for cards. A window made
        // while the last one was stopped is in front, and never "resumes": its creation says so. Only the newest window
        // says "behind": Android may stop the one it replaced after the new one is on the screen.
        _newest = new WeakReference<Window>(window);
        window.Stopped += (sender, _) =>
        {
            if (_newest.TryGetTarget(out var newest) && ReferenceEquals(sender, newest))
                Recto.Shared.Services.InMemoryAppInFront.SetGlobal(false);
        };
        window.Created += (_, _) => Recto.Shared.Services.InMemoryAppInFront.SetGlobal(true);
        window.Activated += (_, _) => Recto.Shared.Services.InMemoryAppInFront.SetGlobal(true);

#if WINDOWS
        // Set explicit dimensions + position on Windows so MAUI Blazor
        // doesn't open as a small default-sized window. Phone-shaped
        // viewport for parity with the iOS / Android target experience.
        window.Width = 1400;
        window.Height = 900;
        window.X = 100;
        window.Y = 50;
#endif

        return window;
    }
}

using Foundation;
using Recto.Platforms.iOSImpl;
using Recto.Shared.Services;
using UIKit;

namespace Recto;

[Register("AppDelegate")]
public class AppDelegate : MauiUIApplicationDelegate
{
    protected override MauiApp CreateMauiApp() => MauiProgram.CreateMauiApp();

    /// <summary>
    /// Registers for remote notifications on every launch, as Apple advises:
    /// the device token can change, and iOS hands the current one to
    /// <see cref="RegisteredForRemoteNotifications"/>, where it is kept and a
    /// changed one is sent to the paired bootloader. No permission prompt
    /// here: pairing asks for the alert permission once, and a wake still
    /// reaches a running app without it.
    /// </summary>
    public override bool FinishedLaunching(UIApplication application, NSDictionary? launchOptions)
    {
        var launched = base.FinishedLaunching(application, launchOptions!);
        IosApnsPushTokenService.RegisterAtLaunch();
        return launched;
    }

    /// <summary>
    /// Called by iOS after a successful APNs registration. Forwards the
    /// device token to <see cref="IosApnsPushTokenService"/>, which keeps it,
    /// resolves any pending fetch, and asks for a send when it changed.
    /// <para>
    /// Wired via <c>[Export]</c> selector rather than <c>override</c>
    /// because <see cref="MauiUIApplicationDelegate"/>'s base class doesn't
    /// expose this as a virtual method in modern .NET MAUI iOS bindings;
    /// the Objective-C runtime dispatches by selector regardless of CLR
    /// inheritance.
    /// </para>
    /// </summary>
    [Export("application:didRegisterForRemoteNotificationsWithDeviceToken:")]
    public void RegisteredForRemoteNotifications(UIApplication application, NSData deviceToken)
    {
        IosApnsPushTokenService.OnRegisteredForRemoteNotifications(deviceToken);
    }

    /// <summary>
    /// Called by iOS when APNs registration fails (typically: missing push
    /// entitlement on the provisioning profile, or the bundle ID isn't
    /// configured for push in the Apple Developer Program).
    /// </summary>
    [Export("application:didFailToRegisterForRemoteNotificationsWithError:")]
    public void FailedToRegisterForRemoteNotifications(UIApplication application, NSError error)
    {
        IosApnsPushTokenService.OnFailedToRegisterForRemoteNotifications(error);
    }

    /// <summary>
    /// Build 12 (2026-07-11, wave-C consumer) — receives push wakes
    /// from the bootloader on iOS. Since 1.2.5 the wake is an alert with one
    /// fixed sentence (<see cref="PushWakeNotice"/>) that iOS itself draws
    /// when the app is behind or closed; it keeps
    /// <c>content-available: 1</c>, so when a pending request
    /// lands iOS still calls this (even while backgrounded, given the
    /// <c>remote-notification</c> background mode + push entitlement), and we
    /// raise the process-wide wake signal so Home.razor fetches pending
    /// immediately instead of waiting out the poll interval.
    /// <para>
    /// Trust posture (Hard Rule #9): the push userInfo is NEVER trusted — we
    /// ignore it entirely and just nudge an authenticated fetch. Must call
    /// the completion handler promptly (iOS budgets ~30s and penalizes apps
    /// that don't); <see cref="UIBackgroundFetchResult.NewData"/> tells iOS
    /// the wake did useful work so it keeps granting background wakes.
    /// </para>
    /// <para>
    /// Wired via <c>[Export]</c> selector for the same reason as the APNs
    /// callbacks above — the base MAUI delegate doesn't surface this as a
    /// virtual method.
    /// </para>
    /// </summary>
    [Export("application:didReceiveRemoteNotification:fetchCompletionHandler:")]
    public void DidReceiveRemoteNotification(
        UIApplication application,
        NSDictionary userInfo,
        System.Action<UIBackgroundFetchResult> completionHandler)
    {
        InMemoryPushWakeSignal.SignalWakeGlobal();
        completionHandler(UIBackgroundFetchResult.NewData);
    }
}

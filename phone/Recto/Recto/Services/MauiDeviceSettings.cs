#if IOS || ANDROID
using System;
using System.Threading.Tasks;
using Microsoft.Maui.ApplicationModel;
using Recto.Shared.Services;

namespace Recto.Services;

/// <summary>
/// iOS lets an app open one page of Settings, its own, and that page holds the Face ID switch: it is offered for that
/// one state. Android opens its security settings, where a screen lock and a fingerprint are set.
/// </summary>
public sealed class MauiDeviceSettings : IDeviceSettings
{
    public bool CanOpenFor(BiometricsStatus status)
#if IOS
        => status == BiometricsStatus.PermissionOff;
#else
        => status is BiometricsStatus.NoneEnrolled or BiometricsStatus.NoPasscode;
#endif

    public Task<bool> OpenForAsync(BiometricsStatus status)
    {
        if (!CanOpenFor(status)) return Task.FromResult(false);
        try
        {
#if IOS
            AppInfo.Current.ShowSettingsUI();
#else
            using var intent = new global::Android.Content.Intent(global::Android.Provider.Settings.ActionSecuritySettings);
            intent.AddFlags(global::Android.Content.ActivityFlags.NewTask);
            global::Android.App.Application.Context.StartActivity(intent);
#endif
            return Task.FromResult(true);
        }
        catch (Exception)
        {
            return Task.FromResult(false);
        }
    }
}
#endif

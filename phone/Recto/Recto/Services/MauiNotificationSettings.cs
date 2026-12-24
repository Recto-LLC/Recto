#if IOS || ANDROID
using System;
using System.Threading.Tasks;
using Microsoft.Maui.ApplicationModel;
using Recto.Shared.Services;

namespace Recto.Services;

/// <summary>Reads the platform's own notification setting for this app. It asks nothing and changes nothing.</summary>
public sealed class MauiNotificationSettings : INotificationSettings
{
#if IOS
    public async Task<NotificationsStatus> ReadAsync()
    {
        try
        {
            var settings = await UserNotifications.UNUserNotificationCenter.Current.GetNotificationSettingsAsync();
            return settings.AuthorizationStatus switch
            {
                UserNotifications.UNAuthorizationStatus.NotDetermined => NotificationsStatus.NotAsked,
                UserNotifications.UNAuthorizationStatus.Denied => NotificationsStatus.Off,
                _ => NotificationsStatus.On,
            };
        }
        catch (Exception)
        {
            return NotificationsStatus.Unknown;
        }
    }

    public Task OpenAsync()
    {
        try
        {
            AppInfo.Current.ShowSettingsUI();
        }
        catch (Exception)
        {
            // The sentence on screen still says how to see what is waiting.
        }
        return Task.CompletedTask;
    }
#else
    public Task<NotificationsStatus> ReadAsync()
        => Task.FromResult(Recto.Platforms.AndroidImpl.AndroidPushWakeNotice.Status(
            global::Android.App.Application.Context));

    public Task OpenAsync()
    {
        try
        {
            var context = global::Android.App.Application.Context;
            if (!OperatingSystem.IsAndroidVersionAtLeast(26))
            {
                AppInfo.Current.ShowSettingsUI();
                return Task.CompletedTask;
            }
            using var intent = new global::Android.Content.Intent(
                global::Android.Provider.Settings.ActionAppNotificationSettings);
            intent.PutExtra(global::Android.Provider.Settings.ExtraAppPackage, context.PackageName);
            intent.AddFlags(global::Android.Content.ActivityFlags.NewTask);
            context.StartActivity(intent);
        }
        catch (Exception)
        {
            // The sentence on screen still says how to see what is waiting.
        }
        return Task.CompletedTask;
    }
#endif
}
#endif

using System;
using System.Threading;
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using AndroidX.Biometric;
using Recto.Shared.Services;

namespace Recto.Platforms.AndroidImpl;

/// <summary>
/// Asks AndroidX BiometricManager whether a strong (class 3) biometric can be used now, without a prompt. Strong is
/// what the identity key's prompt needs. The meaning of each answer is <see cref="EnclaveErrors.ReadAndroid"/>'s.
/// A lockout is not among them: Android reports it only when a prompt is asked.
/// </summary>
public sealed class AndroidBiometricsAvailability : IBiometricsAvailability
{
    public Task<BiometricsAnswer> CheckAsync(CancellationToken ct) => Task.FromResult(Read());

    internal static BiometricsAnswer Read()
    {
        try
        {
            var context = global::Android.App.Application.Context;
            using var manager = BiometricManager.From(context);
            var can = manager.CanAuthenticate(BiometricManager.Authenticators.BiometricStrong);
            // Not disposed: the system service object is the process's own. Unread, the lock is taken to be there.
            var hasScreenLock = context.GetSystemService(Context.KeyguardService) is not KeyguardManager keyguard
                || keyguard.IsDeviceSecure;
            return new BiometricsAnswer(EnclaveErrors.ReadAndroid(can, hasScreenLock), BiometricsKind.Android);
        }
        catch (Exception)
        {
            return new BiometricsAnswer(BiometricsStatus.Unknown, BiometricsKind.Android);
        }
    }
}

using System;
using System.Threading;
using System.Threading.Tasks;
using LocalAuthentication;
using Recto.Shared.Services;

namespace Recto.Platforms.iOSImpl;

/// <summary>
/// Asks LocalAuthentication whether this app can use Face ID / Touch ID now, without a prompt. The policy is the one
/// the identity key's access control demands: the biometric, never the passcode. The meaning of each answer is
/// <see cref="EnclaveErrors.ReadIos"/>'s.
/// </summary>
public sealed class IosBiometricsAvailability : IBiometricsAvailability
{
    public Task<BiometricsAnswer> CheckAsync(CancellationToken ct) => Task.FromResult(Read());

    internal static BiometricsAnswer Read()
    {
        try
        {
            using var context = new LAContext();
            var can = context.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthenticationWithBiometrics, out var error);
            // Set by the call above, whatever it answered: a phone whose Face ID is off for this app still names it.
            var kind = context.BiometryType switch
            {
                LABiometryType.FaceId => BiometricsKind.FaceId,
                LABiometryType.TouchId => BiometricsKind.TouchId,
                _ => BiometricsKind.IosUnnamed,
            };
            PlatformFault? fault = error is null ? null : new PlatformFault(error.Domain, (long)error.Code);
            return new BiometricsAnswer(EnclaveErrors.ReadIos(can, fault, kind), kind);
        }
        catch (Exception)
        {
            return new BiometricsAnswer(BiometricsStatus.Unknown, BiometricsKind.IosUnnamed);
        }
    }
}

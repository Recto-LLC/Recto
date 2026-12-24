using System.Threading;
using System.Threading.Tasks;

namespace Recto.Shared.Services;

/// <summary>What the device says of its biometric, for this app, now.</summary>
public enum BiometricsStatus
{
    /// <summary>The device could not say. Nothing is stopped on it: the key act answers for itself.</summary>
    Unknown,

    /// <summary>Enrolled, allowed and ready.</summary>
    Available,

    /// <summary>iOS: the person has Face ID turned off for this app.</summary>
    PermissionOff,

    /// <summary>The sensor is there and no face or fingerprint is enrolled.</summary>
    NoneEnrolled,

    /// <summary>The device has no passcode or screen lock.</summary>
    NoPasscode,

    /// <summary>Too many failed tries. The passcode opens it again.</summary>
    LockedOut,

    /// <summary>Android: the sensor waits for a system security update.</summary>
    UpdateRequired,

    /// <summary>The sensor is there and cannot be used just now.</summary>
    TemporarilyUnavailable,

    /// <summary>No biometric hardware this app can hold a key behind.</summary>
    NoHardware,
}

/// <summary>Which biometric the device has, so a sentence can name it and its place in Settings.</summary>
public enum BiometricsKind
{
    /// <summary>An iPhone that named none.</summary>
    IosUnnamed,
    FaceId,
    TouchId,
    Android,
}

/// <summary>The device's answer: its state, and the biometric it is about.</summary>
public readonly record struct BiometricsAnswer(BiometricsStatus Status, BiometricsKind Kind)
{
    /// <summary>
    /// True when the device has said the biometric cannot be used. An answer it could not give stops nothing.
    /// </summary>
    public bool Stops => Status is not (BiometricsStatus.Available or BiometricsStatus.Unknown);
}

/// <summary>
/// Asks the device whether this app can use its biometric now. It never prompts and is cheap. It decides only whether
/// a key act is worth starting; the key's own protection (hard rule 14) is not touched by any answer, and no answer
/// opens a way without the biometric.
/// </summary>
public interface IBiometricsAvailability
{
    Task<BiometricsAnswer> CheckAsync(CancellationToken ct);
}

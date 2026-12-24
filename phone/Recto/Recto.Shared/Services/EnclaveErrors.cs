using System;
using System.Collections.Generic;
using Recto.Shared.Common;

namespace Recto.Shared.Services;

/// <summary>What was being done with a key when it failed.</summary>
public enum KeyAct
{
    /// <summary>A key was being made.</summary>
    Make,

    /// <summary>A key was being used: an approval, a pairing, an unpairing.</summary>
    Sign,
}

/// <summary>One error the platform gave, by its domain and code. An iOS error wraps others; they come outermost first.</summary>
public readonly record struct PlatformFault(string Domain, long Code);

/// <summary>
/// The one place a failed key act is put into words. The platform key services call it where the platform's own codes
/// are in hand, so every screen shows the same true reason.
/// <para>
/// It reads codes, never the platform's sentences. Until 1.2.6 the words were chosen by searching the platform's text,
/// and "Biometry is not available for this app" (Face ID is off for the app) matched "not available" and was shown as
/// a phone with no Secure Enclave.
/// </para>
/// <para>
/// THE DEVICE IS ASKED FIRST. When it says now that the biometric cannot be used, that is the reason, whatever code
/// the key act ended with. Only then does the code speak.
/// </para>
/// </summary>
public static class EnclaveErrors
{
    /// <summary>LocalAuthentication's error domain (LAError).</summary>
    public const string LaDomain = "com.apple.LocalAuthentication";

    /// <summary>The Security framework's error domain (OSStatus).</summary>
    public const string OsStatusDomain = "NSOSStatusErrorDomain";

    /// <summary><see cref="Error.Method"/> of a key act's failure, before the reason's own name.</summary>
    public const string CodePrefix = "KeyAct.";

    // --- the device's state -------------------------------------------------

    /// <summary>
    /// iOS: what <c>canEvaluatePolicy</c> answered, read by LAError code. "Not available" (-6) has two meanings, told
    /// apart by the biometric the device names: a phone with Face ID answers it when the person has turned Face ID off
    /// for this app, and a phone that names none has no such hardware.
    /// </summary>
    public static BiometricsStatus ReadIos(bool canEvaluate, PlatformFault? fault, BiometricsKind kind)
    {
        if (canEvaluate) return BiometricsStatus.Available;
        if (fault is not { } f || f.Domain != LaDomain) return BiometricsStatus.Unknown;
        return f.Code switch
        {
            -5 => BiometricsStatus.NoPasscode,
            -6 => kind switch
            {
                BiometricsKind.FaceId => BiometricsStatus.PermissionOff,
                BiometricsKind.TouchId => BiometricsStatus.TemporarilyUnavailable,
                _ => BiometricsStatus.NoHardware,
            },
            -7 => BiometricsStatus.NoneEnrolled,
            -8 => BiometricsStatus.LockedOut,
            _ => BiometricsStatus.Unknown,
        };
    }

    /// <summary>
    /// Android: what <c>BiometricManager.canAuthenticate(BIOMETRIC_STRONG)</c> answered. It has no answer for a missing
    /// screen lock: it says "none enrolled", and <paramref name="hasScreenLock"/> tells the two apart.
    /// </summary>
    public static BiometricsStatus ReadAndroid(int canAuthenticate, bool hasScreenLock) => canAuthenticate switch
    {
        0 => BiometricsStatus.Available,                 // BIOMETRIC_SUCCESS
        1 => BiometricsStatus.TemporarilyUnavailable,    // BIOMETRIC_ERROR_HW_UNAVAILABLE
        11 => hasScreenLock ? BiometricsStatus.NoneEnrolled : BiometricsStatus.NoPasscode, // BIOMETRIC_ERROR_NONE_ENROLLED
        12 => BiometricsStatus.NoHardware,               // BIOMETRIC_ERROR_NO_HARDWARE
        15 => BiometricsStatus.UpdateRequired,           // BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED
        _ => BiometricsStatus.Unknown,
    };

    /// <summary>What is wrong and what to do about it, or null when the answer stops nothing.</summary>
    public static string? Words(BiometricsAnswer answer)
    {
        if (!answer.Stops) return null;
        if (answer.Kind == BiometricsKind.Android) return AndroidWords(answer.Status);

        var name = Name(answer.Kind);
        var page = answer.Kind switch
        {
            BiometricsKind.FaceId => "Settings > Face ID & Passcode",
            BiometricsKind.TouchId => "Settings > Touch ID & Passcode",
            _ => "Settings",
        };
        return answer.Status switch
        {
            BiometricsStatus.PermissionOff =>
                $"{name} is off for Recto. Turn it on in Settings > Recto Agentic > {name} "
                + "(from iOS 18, Recto Agentic is under Apps), then try again.",
            BiometricsStatus.NoneEnrolled =>
                $"{name} is not set up on this phone. Set it up in {page}, then try again.",
            BiometricsStatus.NoPasscode =>
                $"This phone has no passcode. Set a passcode and {name} in {page}, then try again.",
            BiometricsStatus.LockedOut =>
                $"{name} is locked after too many failed tries. Lock this phone, unlock it with your passcode, then try again.",
            BiometricsStatus.NoHardware =>
                "This phone has no Secure Enclave with Face ID or Touch ID. Recto keeps its key there and does not run "
                + "without it. Use another phone.",
            _ => $"{name} cannot be used just now. Restart this phone, then try again.",
        };
    }

    private static string AndroidWords(BiometricsStatus status) => status switch
    {
        BiometricsStatus.NoneEnrolled =>
            "This phone has no fingerprint set up, and no face unlock strong enough to hold a key. Add a fingerprint in "
            + "your phone's security settings, then try again.",
        BiometricsStatus.NoPasscode =>
            "This phone has no screen lock. Set a PIN, pattern or password and add a fingerprint in your phone's "
            + "security settings, then try again.",
        BiometricsStatus.LockedOut =>
            "The fingerprint sensor is locked after too many failed tries. Wait a minute, or lock this phone and unlock "
            + "it with your PIN, pattern or password. Then try again.",
        BiometricsStatus.UpdateRequired =>
            "This phone's fingerprint sensor needs a system security update before it can be used. Install the update, "
            + "then try again.",
        BiometricsStatus.NoHardware =>
            "This phone has no fingerprint or face sensor strong enough to hold a key. Recto does not run without one. "
            + "Use another phone.",
        _ => "The fingerprint sensor cannot be used just now. Restart this phone, then try again.",
    };

    private static string Name(BiometricsKind kind) => kind switch
    {
        BiometricsKind.FaceId => "Face ID",
        BiometricsKind.TouchId => "Touch ID",
        BiometricsKind.Android => "Your fingerprint or face unlock",
        _ => "Face ID or Touch ID",
    };

    // --- a failed key act ---------------------------------------------------

    /// <summary>iOS: a key act that failed with <paramref name="faults"/> (outermost first), on a device that says
    /// <paramref name="now"/> of its biometric.</summary>
    public static Error Ios(KeyAct act, IReadOnlyList<PlatformFault> faults, BiometricsAnswer now)
    {
        if (now.Stops) return Device(now);
        foreach (var fault in faults)
        {
            // The device says it is ready now, or cannot say; the code still names the state the act met.
            var met = new BiometricsAnswer(ReadIos(false, fault, now.Kind), now.Kind);
            if (met.Stops) return Device(met);
            switch (fault)
            {
                case { Domain: LaDomain, Code: -2 or -3 }:       // userCancel, userFallback
                case { Domain: OsStatusDomain, Code: -128 }:     // errSecUserCanceled
                    return Cancelled(act);
                case { Domain: LaDomain, Code: -4 or -9 }:       // systemCancel, appCancel
                    return Interrupted(act);
                case { Domain: LaDomain, Code: -1 }:             // authenticationFailed
                    return NotRecognised(act, now.Kind);
                case { Domain: LaDomain, Code: -1004 }:          // notInteractive
                case { Domain: OsStatusDomain, Code: -25308 }:   // errSecInteractionNotAllowed
                    return Locked(act);
                case { Domain: OsStatusDomain, Code: -25293 }:   // errSecAuthFailed
                    return Make("NotConfirmed",
                        $"{Name(now.Kind)} did not confirm it was you. {Nothing(act)} Try again."
                        + (act == KeyAct.Sign
                            ? $" If you changed {Name(now.Kind)} or the passcode since you paired, the key this phone "
                              + $"paired with no longer works. {PairAfresh}"
                            : string.Empty));
            }
        }
        return Other(act, faults.Count == 0 ? "no code" : $"{ShortDomain(faults[0].Domain)} {faults[0].Code}");
    }

    /// <summary>Android: the prompt ended with this BiometricPrompt error code.</summary>
    public static Error AndroidPrompt(int errorCode)
    {
        BiometricsStatus? met = errorCode switch
        {
            1 => BiometricsStatus.TemporarilyUnavailable,   // ERROR_HW_UNAVAILABLE
            7 or 9 => BiometricsStatus.LockedOut,           // ERROR_LOCKOUT, ERROR_LOCKOUT_PERMANENT
            11 => BiometricsStatus.NoneEnrolled,            // ERROR_NO_BIOMETRICS
            12 => BiometricsStatus.NoHardware,              // ERROR_HW_NOT_PRESENT
            14 => BiometricsStatus.NoPasscode,              // ERROR_NO_DEVICE_CREDENTIAL
            15 => BiometricsStatus.UpdateRequired,          // ERROR_SECURITY_UPDATE_REQUIRED
            _ => null,
        };
        if (met is { } status) return Device(new BiometricsAnswer(status, BiometricsKind.Android));
        return errorCode switch
        {
            10 or 13 => Cancelled(KeyAct.Sign),             // ERROR_USER_CANCELED, ERROR_NEGATIVE_BUTTON
            3 or 5 => Interrupted(KeyAct.Sign),             // ERROR_TIMEOUT, ERROR_CANCELED
            2 => NotRecognised(KeyAct.Sign, BiometricsKind.Android), // ERROR_UNABLE_TO_PROCESS
            _ => Other(KeyAct.Sign, $"prompt {errorCode}"),
        };
    }

    /// <summary>Android: a key act threw an exception of this type, on a device that says <paramref name="now"/> of its
    /// biometric. The type's name is read and shown; its message is not.</summary>
    public static Error AndroidException(KeyAct act, string exceptionType, BiometricsAnswer now)
    {
        // A key the system has ended stays ended, whatever the sensor says now.
        if (exceptionType == "KeyPermanentlyInvalidatedException")
        {
            return Make("KeyEnded",
                "The fingerprint, face unlock or screen lock on this phone was changed, so this phone's key no longer "
                + $"works. {PairAfresh}");
        }
        if (now.Stops) return Device(now);
        return exceptionType == "UserNotAuthenticatedException"
            ? NotRecognised(act, BiometricsKind.Android)
            : Other(act, exceptionType);
    }

    /// <summary>True when the person did not confirm the prompt: cancelled, let it close, or was not recognised. The key
    /// and the device are well, and what was asked can be asked again.</summary>
    public static bool PersonDidNotConfirm(Error refusal)
        => refusal.Method is CodePrefix + "Cancelled" or CodePrefix + "Interrupted" or CodePrefix + "NotRecognised";

    /// <summary>The key a pairing was made with is not on this phone. The next pairing makes a new one, so the unpairing
    /// that keeps the vault is enough. A bootloader does not take a member's new key in place of the old (hard rule
    /// 15.n), so the service is named.</summary>
    public static Error KeyMissing()
        => new("NotFound", "This phone no longer holds the key it paired with. Nothing was signed. To pair it again, "
            + "choose \"Unpair bootloader (keep vault)\" in Recto's Settings and use a new pairing code. If that code is "
            + "refused, contact the service: it still holds the old key.", string.Empty);

    /// <summary>
    /// iOS: the keychain did not hand the key over, and answered with this OSStatus. "Not found" alone means the key is
    /// gone. Any other answer says nothing of the key, so no unpairing is advised on it. Loading a key asks for no
    /// biometric, so none is blamed.
    /// </summary>
    public static Error IosKeyNotLoaded(KeyAct act, long status) => status switch
    {
        ItemNotFound => KeyMissing(),
        -25308 => Locked(act),                          // errSecInteractionNotAllowed
        _ => Other(act, $"{ShortDomain(OsStatusDomain)} {status}"),
    };

    /// <summary>
    /// iOS: whether the keychain holds the key, by the OSStatus its query ended with. An answer that is neither "here it
    /// is" nor "not found" is a failure and never a "no": making a key removes the one before it.
    /// </summary>
    public static Result<bool> IosKeyExists(bool loaded, long status)
    {
        if (loaded) return Result.Success(true);
        return status == ItemNotFound
            ? Result.Success(false)
            : Result.Failure<bool>(IosKeyNotLoaded(KeyAct.Make, status));
    }

    private const long ItemNotFound = -25300;            // errSecItemNotFound

    // A new key is a new phone to a bootloader, and a member's account moves to it only by the old key or by the
    // service (hard rule 15.n): the service comes first. A key that is here and dead is removed by the full wipe alone,
    // whose cost is said with it.
    private const string PairAfresh =
        "Contact the service to pair again. A new key needs \"Unpair all bootloaders\" in Recto's Settings, which also "
        + "erases the TOTP secrets on this phone, and its recovery phrase if you agree when it asks, so ask the service "
        + "first.";

    private static Error Device(BiometricsAnswer answer) => Make(answer.Status.ToString(), Words(answer)!);

    private static Error Locked(KeyAct act)
        => Make("Locked", $"This phone was locked. {Nothing(act)} Unlock it, open Recto and try again.");

    private static Error Cancelled(KeyAct act) => Make("Cancelled", $"You cancelled. {Nothing(act)}");

    private static Error Interrupted(KeyAct act)
        => Make("Interrupted", $"The prompt closed before it was answered. {Nothing(act)} Try again.");

    private static Error NotRecognised(KeyAct act, BiometricsKind kind)
        => Make("NotRecognised", $"{Name(kind)} did not recognise you. {Nothing(act)} Try again.");

    private static Error Other(KeyAct act, string code)
        => Make("Other", $"This phone could not {(act == KeyAct.Make ? "make" : "use")} its key ({code}). {Nothing(act)} "
            + "Try again; if it goes on, restart this phone.");

    private static string Nothing(KeyAct act) => act == KeyAct.Make ? "No key was made." : "Nothing was signed.";

    private static string ShortDomain(string domain) => domain switch
    {
        LaDomain => "LAError",
        OsStatusDomain => "OSStatus",
        _ => domain,
    };

    private static Error Make(string reason, string words) => new(CodePrefix + reason, words, string.Empty);
}

using System;
using Recto.Shared.Common;

namespace Recto.Shared.Services;

/// <summary>
/// What a person is told when an answer or a pairing failed: a title by the cause, and what to do. One place, so an
/// expired card, a phone with no connection and a refusal are never told as each other.
/// <para>
/// A key act that failed has its words already (<see cref="EnclaveErrors"/>) and passes through with them. The
/// bootloader's own words follow in brackets where they say more than the title does.
/// </para>
/// </summary>
public readonly record struct FailureWords(string Title, string Text)
{
    public const string Unreachable = "Couldn't reach the bootloader.";
    public const string Expired = "This request has expired.";
    public const string Gone = "This request is no longer waiting.";
    public const string NotApproved = "Not approved.";
    public const string NotPaired = "Not paired.";

    private const string CheckConnection = "Check this phone's connection, then try again.";
    private const string NewCode = "Get a new code from the service and scan it.";

    /// <summary>An answer to a card (an approval or a denial) that the bootloader did not take, or never got.</summary>
    public static FailureWords Answer(Error error)
    {
        if (BootloaderClient.IsNetworkUnreachable(error))
            return new(Unreachable, $"Your answer may not have arrived. If the request is still here, answer it again. ({error.Message})");
        if (BootloaderClient.IsRequestGone(error))
            // It says the same of all three, and an answer whose reply was lost was taken: never "ask again" outright.
            return new(Gone, "It expired, was withdrawn, or was already answered. If what you answered did not happen, ask for it again.");
        return new("The bootloader did not take your answer.", error.Message);
    }

    /// <summary>A card whose window closed on this phone's clock, before anything was signed.</summary>
    public static FailureWords WindowClosed(string closedAt)
        => new(Expired, $"It closed at {closedAt}. Nothing was sent. Ask for it again.");

    /// <summary>A card this phone would not or could not sign, for a reason that is not the key's.</summary>
    public static FailureWords Unsigned(string reason) => new(NotApproved, reason);

    /// <summary>A key act for a card that failed. The person's own "no" leaves the card where it was.</summary>
    public static FailureWords KeyAct(Error refusal) => EnclaveErrors.PersonDidNotConfirm(refusal)
        ? new(NotApproved, $"{refusal.Message} The request is still waiting.")
        : new("This phone did not sign.", refusal.Message);

    /// <summary>The title over a failed read of the queue.</summary>
    public static string PollTitle(string message)
        => BootloaderClient.IsNetworkUnreachable(Error.Failure(message))
            ? Unreachable
            : "The bootloader answered with an error.";

    /// <summary>A pairing that ended without one: with the bootloader, or with a service through it.</summary>
    public static FailureWords Pairing(Error error)
    {
        if (error.Method == EnclaveErrors.KeyMissing().Method
            || error.Method.StartsWith(EnclaveErrors.CodePrefix, StringComparison.Ordinal))
            return new(NotPaired, error.Message);
        if (BootloaderClient.IsNetworkUnreachable(error) || Says(error, "consumer_unreachable"))
            return new("Couldn't reach the service.", $"{CheckConnection} ({error.Message})");
        // The bootloader's refusals of a code (server.py, registration_challenge), and a service's of its own.
        if (Says(error, "already used"))
            return new("This code was already used.", NewCode);
        if (Says(error, "challenge expired"))
            return new("The pairing took too long.", NewCode);
        if (Says(error, "too_many_wrong_codes"))
            return new("Too many wrong codes.", error.Message);
        if (Says(error, "code") && !Says(error, "test_device") && (Says(error, "expired") || Says(error, "code_not_found")))
            return new("This code has expired or is wrong.", NewCode);
        // A member's key moves to a new one only by the phone that holds the old (hard rule 15.n).
        if (Says(error, "member_subject_bound"))
            return new("Your account is paired with another key.",
                "It may be another phone, or this phone before its key was made again. Contact the service to release it, "
                + "then pair with a new code.");
        return new("The pairing was refused.", error.Message);
    }

    /// <summary>What the person is told once a service has taken the pairing. A service may still wait for the person's
    /// own "yes" on its page; then the phone is not connected yet and is not said to be.</summary>
    public static FailureWords Paired(string service, System.Text.Json.JsonElement? answer)
        => answer is { ValueKind: System.Text.Json.JsonValueKind.Object } body
           && body.TryGetProperty("status", out var status)
           && status.ValueKind == System.Text.Json.JsonValueKind.String
           && status.GetString() == "pending_approval"
            ? new("One step left", $"Approve this phone on {service}'s page. Then it is connected.")
            : new("Connected", $"Your phone is connected to {service}.");

    private static bool Says(Error error, string part)
        => error.Message.Contains(part, StringComparison.OrdinalIgnoreCase);
}

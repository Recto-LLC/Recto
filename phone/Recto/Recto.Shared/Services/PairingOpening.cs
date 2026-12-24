using System;
using System.Threading;
using System.Threading.Tasks;
using Recto.Shared.Common;
using Recto.Shared.Models;
using Recto.Shared.Protocol.V04;

namespace Recto.Shared.Services;

/// <summary>What became of the one-use pairing code.</summary>
public enum PairingCodeFate
{
    /// <summary>It never left the phone.</summary>
    NotSent,

    /// <summary>It was sent and no challenge came back; the bootloader's own answer says what it was.</summary>
    Refused,

    /// <summary>It bought a challenge, and buys no other.</summary>
    Used,
}

/// <summary>What a registration is made of, once the phone has signed for it.</summary>
public sealed record PairingOpened(
    RegistrationChallengeResponse Challenge,
    EnclavePublicKey Identity,
    byte[] ChallengeSignature,
    byte[] PollPublicKey,
    byte[] PollDelegation,
    Task<DeviceEvidence?> Evidence);

/// <summary>An opening's end: <see cref="Opened"/>, or the reason and what became of the code.</summary>
public sealed record PairingOpeningResult(PairingOpened? Opened, Error? Refusal, PairingCodeFate Code);

/// <summary>
/// The first half of a pairing: everything up to the register call, in the order that spends the code last.
/// <para>
/// A pairing code buys one challenge and is gone. So the device is asked first whether its biometric can be used, and
/// every key and signature that does not need the challenge is made before the code is sent. The first biometric prompt
/// is among them: iOS asks the person to allow Face ID at the first prompt and not before, so a refusal there costs no
/// code either.
/// </para>
/// <para>
/// ONE KEY NEEDS THE CHALLENGE. A platform that attests a key at its creation (Android) makes a new identity key over
/// it (hard rule 14.8), so there the code goes first, after the device has been asked.
/// </para>
/// </summary>
public sealed class PairingOpening(
    IEnclaveKeyService keys, IBiometricsAvailability biometrics, IPairingStateService pairing)
{
    /// <param name="identityAlias">The identity key.</param>
    /// <param name="redeemCode">Sends the code and answers its challenge. Called at most once.</param>
    /// <param name="evidence">Reads what the device can show, for (challenge, identity key, poll key). Never faults.</param>
    /// <param name="say">Tells the person what is happening.</param>
    /// <param name="ct">Cancels the opening.</param>
    public async Task<PairingOpeningResult> RunAsync(
        string identityAlias,
        Func<Task<Result<RegistrationChallengeResponse>>> redeemCode,
        Func<string, string, string, Task<DeviceEvidence?>> evidence,
        Func<string, Task> say,
        CancellationToken ct)
    {
        var device = await biometrics.CheckAsync(ct);
        if (EnclaveErrors.Words(device) is { } words)
        {
            return Stop(new Error(EnclaveErrors.CodePrefix + device.Status, words, string.Empty), PairingCodeFate.NotSent);
        }

        // A key that was made for a try no bootloader ever had is made again, for this one's challenge; every other
        // key is reused. A keystore that cannot say whether it holds one is not taken to hold none: making a key
        // removes the one before it.
        var exists = await keys.KeyExistsAsync(identityAlias, ct);
        if (exists.IsFailure)
        {
            return Stop(exists.Error, PairingCodeFate.NotSent);
        }
        var remake = keys.AttestsAtCreation
            && IdentityKeyJournal.MayReplace(await pairing.GetIdentityKeyJournalAsync(ct));
        var reuse = exists.Value && !remake;
        var keyNeedsChallenge = keys.AttestsAtCreation && !reuse;

        Keys? made = null;
        if (!keyNeedsChallenge)
        {
            var before = await MakeAsync(identityAlias, reuse, challenge: null, say, ct);
            if (before.IsFailure)
            {
                return Stop(before.Error, PairingCodeFate.NotSent);
            }
            made = before.Value;
        }

        await say("Contacting bootloader...");
        var redeemed = await redeemCode();
        if (redeemed.IsFailure)
        {
            return Stop(redeemed.Error, PairingCodeFate.Refused);
        }
        var challenge = redeemed.Value;

        if (made is null)
        {
            var after = await MakeAsync(identityAlias, reuse, challenge.ChallengeB64u, say, ct);
            if (after.IsFailure)
            {
                return Stop(after.Error, PairingCodeFate.Used);
            }
            made = after.Value;
        }

        // Runs while the person answers the next prompt; the challenge's minute is short.
        var shown = evidence(challenge.ChallengeB64u, B64u(made.Identity.PublicKey), B64u(made.Poll));

        // The LITERAL ASCII BYTES of the base64url challenge are signed: the bootloader's verifier checks those
        // (payload=challenge.encode("ascii")). Never decode the challenge first.
        await say("Awaiting biometric approval...");
        var signed = await keys.SignAsync(
            identityAlias, System.Text.Encoding.ASCII.GetBytes(challenge.ChallengeB64u), ct);
        if (signed.IsFailure)
        {
            return Stop(signed.Error, PairingCodeFate.Used);
        }
        return new PairingOpeningResult(
            new PairingOpened(challenge, made.Identity, signed.Value, made.Poll, made.Delegation, shown),
            null, PairingCodeFate.Used);
    }

    /// <summary><paramref name="reason"/>, and what it means for the code. A code the bootloader refused is in the
    /// bootloader's own words already.</summary>
    public static string WithCode(string reason, PairingCodeFate fate) => fate switch
    {
        PairingCodeFate.NotSent => $"{reason} Your code was not used.",
        PairingCodeFate.Used => $"{reason} The pairing code has been used: get a new one before you pair again.",
        _ => reason,
    };

    private sealed record Keys(EnclavePublicKey Identity, byte[] Poll, byte[] Delegation);

    /// <summary>
    /// The identity key; the poll key; and the identity key's signature handing the poll key the reads (hard rule 14.2).
    /// The poll key is made again at every pairing, the one moment the person is present to delegate. The bootloader
    /// refuses a registration without it, so a phone that cannot make or delegate one stops here and says why.
    /// </summary>
    private async Task<Result<Keys>> MakeAsync(
        string identityAlias, bool reuse, string? challenge, Func<string, Task> say, CancellationToken ct)
    {
        await say("Preparing identity key...");
        Result<EnclavePublicKey> identity;
        if (reuse)
        {
            identity = await keys.GetPublicKeyAsync(identityAlias, ct);
        }
        else
        {
            await pairing.SetIdentityKeyJournalAsync(IdentityKeyJournal.New, ct);
            identity = challenge is null
                ? await keys.GenerateAsync(identityAlias, ct)
                : await keys.GenerateAttestedAsync(identityAlias, DeviceEvidence.AndroidChallenge(challenge), ct);
        }
        if (identity.IsFailure)
        {
            return Result.Failure<Keys>(identity.Error);
        }

        await say("Preparing poll key...");
        var poll = await keys.GenerateDeviceKeyAsync(PollSigning.PollKeyAlias, ct);
        if (poll.IsFailure)
        {
            return Result.Failure<Keys>(poll.Error);
        }

        await say("Awaiting biometric approval (poll key)...");
        var delegation = await keys.SignAsync(
            identityAlias,
            PollSigning.BuildDelegationPayload(B64u(identity.Value.PublicKey), B64u(poll.Value.PublicKey)),
            ct);
        return delegation.IsFailure
            ? Result.Failure<Keys>(delegation.Error)
            : Result.Success(new Keys(identity.Value, poll.Value.PublicKey, delegation.Value));
    }

    private static PairingOpeningResult Stop(Error refusal, PairingCodeFate fate) => new(null, refusal, fate);

    private static string B64u(byte[] raw) => Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

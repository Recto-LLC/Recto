using System;
using System.Collections.Generic;

namespace Recto.Shared.Models;

/// <summary>
/// A consumer service the phone has been authorized to receive signing
/// requests from. Derived from the <see cref="Recto.Shared.Protocol.V04.AppContext"/>
/// metadata that bootloader-side rendering injects into every pending
/// request — when a request with a new <c>AppId</c> first arrives,
/// the registry creates a record; subsequent requests update the
/// last-seen timestamp + request count.
///
/// <para>
/// This is the phone-side model of "services the user has connected
/// to" — the Authy-analog list view at the top of the vault home.
/// Persisted to <c>SecureStorage</c> under
/// <c>recto.phone.connected-services</c> so the list survives app
/// launches + bootloader restarts.
/// </para>
///
/// <para>
/// All fields after <see cref="AppId"/> + <see cref="AppName"/> are
/// optional (the consumer may not have populated them at AppContext-
/// registration time). The vault-home row renders progressively:
/// always shows the name; description + icon URL appear when present.
/// </para>
/// </summary>
/// <param name="AppId">
/// Canonical service identifier (matches <c>AppContext.AppId</c>).
/// Primary key for upsert.
/// </param>
/// <param name="AppName">Display name for the service.</param>
/// <param name="AppDescription">One-line description shown below the name.</param>
/// <param name="AppUrl">Service homepage URL (https://...).</param>
/// <param name="AppIconUrl">Service icon URL (https://...).</param>
/// <param name="FirstSeenUtc">UTC timestamp when this service first sent a request to this phone.</param>
/// <param name="LastSeenUtc">UTC timestamp of the most recent request observed from this service.</param>
/// <param name="RequestCount">Total number of requests observed from this service since first-pair.</param>
/// <param name="PairedUtc">
/// When this app last paired the service with the phone's signature on the pairing, which is what lets the service ask
/// for this person's approval. Null for a service paired by an app that kept no such date (before 1.2.6), and for one
/// that has only sent requests.
/// </param>
public sealed record ConnectedService(
    string AppId,
    string AppName,
    string AppDescription,
    string? AppUrl,
    string? AppIconUrl,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    int RequestCount,
    DateTimeOffset? PairedUtc = null)
{
    /// <summary>
    /// Whether the person should pair this service once more. True only for the service this build can pair
    /// (<paramref name="pairableAppId"/>), with no signed pairing on record since this phone paired its bootloader
    /// (<paramref name="bootloaderPairedAt"/>): the key a signed pairing leaves is kept by the bootloader it went
    /// through, so one from before says nothing of this one. Every other row is a caller this app never paired, the
    /// demo's among them.
    /// </summary>
    public bool NeedsPairingAgain(string? pairableAppId, DateTimeOffset bootloaderPairedAt)
        => !string.IsNullOrEmpty(pairableAppId) && AppId == pairableAppId
           && (PairedUtc is not { } paired || paired < bootloaderPairedAt);

    /// <summary>The list after a request from, or (with <paramref name="paired"/>) a signed pairing with, this app. A
    /// request never sets or takes back the pairing's date.</summary>
    public static List<ConnectedService> Seen(
        IReadOnlyList<ConnectedService> services, Protocol.V04.AppContext app, DateTimeOffset now, bool paired)
    {
        var list = new List<ConnectedService>(services);
        var at = list.FindIndex(s => s.AppId == app.AppId);
        var before = at < 0
            ? new ConnectedService(app.AppId, app.AppName, string.Empty, null, null, now, now, 0)
            : list[at];
        var after = before with
        {
            // The consumer may have changed how it shows itself since it was last seen.
            AppName = app.AppName,
            AppDescription = app.AppDescription ?? string.Empty,
            AppUrl = app.AppUrl,
            AppIconUrl = app.AppIconUrl,
            LastSeenUtc = now,
            RequestCount = before.RequestCount + 1,
            PairedUtc = paired ? now : before.PairedUtc,
        };
        if (at < 0) list.Add(after); else list[at] = after;
        return list;
    }
}

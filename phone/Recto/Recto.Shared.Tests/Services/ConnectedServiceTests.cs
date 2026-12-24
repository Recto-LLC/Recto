using System;
using System.Collections.Generic;
using System.Text.Json;
using Recto.Shared.Models;
using Xunit;
using AppContext = Recto.Shared.Protocol.V04.AppContext;

namespace Recto.Shared.Tests.Services;

/// <summary>Which rows ask for one more pairing, and what a request or a pairing writes in the list.</summary>
public class ConnectedServiceTests
{
    private static readonly DateTimeOffset Then = new(2026, 10, 1, 0, 0, 0, TimeSpan.Zero);

    private static AppContext App(string id = "svc") => new(id, "Service", "What it is", "https://service.example", null, null);

    // The list as an earlier app stored it: no date of a signed pairing.
    private static List<ConnectedService> Stored() => JsonSerializer.Deserialize<List<ConnectedService>>(
        """[{"AppId":"svc","AppName":"Service","AppDescription":"","AppUrl":"https://service.example","AppIconUrl":null,"FirstSeenUtc":"2026-10-01T00:00:00+00:00","LastSeenUtc":"2026-10-01T00:00:00+00:00","RequestCount":4}]""")!;

    [Fact]
    public void AnOldRecord_AsksOnce_AndAPairingEndsIt()
    {
        var old = Stored();
        Assert.True(old[0].NeedsPairingAgain("svc", Then));

        // A request is no pairing.
        var asked = ConnectedService.Seen(old, App(), Then.AddDays(1), paired: false);
        Assert.True(asked[0].NeedsPairingAgain("svc", Then));

        var paired = Assert.Single(ConnectedService.Seen(asked, App(), Then.AddDays(2), paired: true));
        Assert.False(paired.NeedsPairingAgain("svc", Then));
        Assert.Equal((Then, 6), (paired.FirstSeenUtc, paired.RequestCount));

        // The date is kept through storage and through later requests.
        var stored = JsonSerializer.Deserialize<List<ConnectedService>>(JsonSerializer.Serialize(new[] { paired }))!;
        var later = Assert.Single(ConnectedService.Seen(stored, App(), Then.AddDays(9), paired: false));
        Assert.Equal(Then.AddDays(2), later.PairedUtc);
        Assert.False(later.NeedsPairingAgain("svc", Then));
    }

    [Fact]
    public void OnlyTheServiceThisBuildPairs_IsAskedFor()
    {
        var demo = Assert.Single(ConnectedService.Seen([], App("demo-service"), Then, paired: false));
        Assert.Equal(1, demo.RequestCount);
        Assert.False(demo.NeedsPairingAgain("svc", Then));
        Assert.False(demo.NeedsPairingAgain("", Then));      // a build that carries no service
        Assert.False(demo.NeedsPairingAgain(null, Then));
    }

    [Fact]
    public void ADateFromBeforeThisBootloader_DoesNotCount()
    {
        var paired = Assert.Single(ConnectedService.Seen([], App(), Then.AddDays(2), paired: true));
        Assert.False(paired.NeedsPairingAgain("svc", Then.AddDays(1)));   // the bootloader, then the service through it
        Assert.True(paired.NeedsPairingAgain("svc", Then.AddDays(3)));    // unpaired and paired again since

        var again = Assert.Single(ConnectedService.Seen([paired], App(), Then.AddDays(4), paired: true));
        Assert.False(again.NeedsPairingAgain("svc", Then.AddDays(3)));
    }
}

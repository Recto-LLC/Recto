using System;
using System.Linq;
using Recto.Shared.Services;
using Xunit;

namespace Recto.Shared.Tests.Services;

/// <summary>A failed key act is told by the platform's codes and the device's own state, never by its sentences.</summary>
public class EnclaveErrorsTests
{
    private static PlatformFault La(long code) => new(EnclaveErrors.LaDomain, code);

    private static PlatformFault Os(long code) => new(EnclaveErrors.OsStatusDomain, code);

    private static BiometricsAnswer Now(BiometricsStatus status, BiometricsKind kind = BiometricsKind.FaceId) => new(status, kind);

    private static string Reason(Recto.Shared.Common.Error error) => error.Method;

    [Theory]
    [InlineData(-5, BiometricsKind.FaceId, BiometricsStatus.NoPasscode)]
    [InlineData(-6, BiometricsKind.FaceId, BiometricsStatus.PermissionOff)]
    [InlineData(-6, BiometricsKind.TouchId, BiometricsStatus.TemporarilyUnavailable)]
    [InlineData(-6, BiometricsKind.IosUnnamed, BiometricsStatus.NoHardware)]
    [InlineData(-7, BiometricsKind.FaceId, BiometricsStatus.NoneEnrolled)]
    [InlineData(-8, BiometricsKind.TouchId, BiometricsStatus.LockedOut)]
    [InlineData(-9, BiometricsKind.FaceId, BiometricsStatus.Unknown)]
    public void Ios_EachAnswer_IsItsOwnState(long code, BiometricsKind kind, BiometricsStatus expected)
        => Assert.Equal(expected, EnclaveErrors.ReadIos(false, La(code), kind));

    [Fact]
    public void Ios_ACodeOfAnotherDomain_OrNone_IsNotReadAsAState()
    {
        Assert.Equal(BiometricsStatus.Unknown, EnclaveErrors.ReadIos(false, Os(-6), BiometricsKind.FaceId));
        Assert.Equal(BiometricsStatus.Unknown, EnclaveErrors.ReadIos(false, null, BiometricsKind.FaceId));
        Assert.Equal(BiometricsStatus.Available, EnclaveErrors.ReadIos(true, null, BiometricsKind.FaceId));
    }

    [Theory]
    [InlineData(0, true, BiometricsStatus.Available)]
    [InlineData(1, true, BiometricsStatus.TemporarilyUnavailable)]
    [InlineData(11, true, BiometricsStatus.NoneEnrolled)]
    [InlineData(11, false, BiometricsStatus.NoPasscode)]
    [InlineData(12, true, BiometricsStatus.NoHardware)]
    [InlineData(15, true, BiometricsStatus.UpdateRequired)]
    [InlineData(-1, true, BiometricsStatus.Unknown)]
    public void Android_EachAnswer_IsItsOwnState(int code, bool screenLock, BiometricsStatus expected)
        => Assert.Equal(expected, EnclaveErrors.ReadAndroid(code, screenLock));

    [Theory]
    [InlineData(BiometricsKind.FaceId)]
    [InlineData(BiometricsKind.TouchId)]
    [InlineData(BiometricsKind.IosUnnamed)]
    [InlineData(BiometricsKind.Android)]
    public void EveryStateThatStops_HasWords_AndNoTwoStatesShareThem(BiometricsKind kind)
    {
        var stops = Enum.GetValues<BiometricsStatus>().Where(s => Now(s, kind).Stops).ToList();
        Assert.Equal(Enum.GetValues<BiometricsStatus>().Length - 2, stops.Count);
        // iOS has no "update required" and Android no "permission off": those fall to "cannot be used just now".
        var own = stops.Where(s => s != (kind == BiometricsKind.Android
            ? BiometricsStatus.PermissionOff : BiometricsStatus.UpdateRequired)).ToList();
        Assert.Equal(own.Count, own.Select(s => EnclaveErrors.Words(Now(s, kind))).Distinct().Count());
        Assert.All(stops, s => Assert.False(string.IsNullOrWhiteSpace(EnclaveErrors.Words(Now(s, kind)))));
        Assert.Null(EnclaveErrors.Words(Now(BiometricsStatus.Available, kind)));
        Assert.Null(EnclaveErrors.Words(Now(BiometricsStatus.Unknown, kind)));
    }

    /// <summary>The failure of 2026-12-23: Face ID off for the app, told as a phone with no Secure Enclave.</summary>
    [Theory]
    [InlineData(BiometricsStatus.PermissionOff)]   // the device is asked and says so
    [InlineData(BiometricsStatus.Unknown)]         // the device cannot say; the code does
    [InlineData(BiometricsStatus.Available)]       // it was allowed again in between
    public void FaceIdOffForTheApp_IsNeverToldAsMissingHardware(BiometricsStatus now)
    {
        var error = EnclaveErrors.Ios(KeyAct.Make, new[] { La(-6) }, Now(now));
        Assert.Equal("KeyAct.PermissionOff", Reason(error));
        Assert.Equal(EnclaveErrors.Words(Now(BiometricsStatus.PermissionOff)), error.Message);
    }

    [Fact]
    public void TheDevicesState_IsTheReason_WhateverCodeTheActEndedWith()
    {
        // "Don't Allow" at the first prompt can end the act as a cancel.
        Assert.Equal("KeyAct.PermissionOff",
            Reason(EnclaveErrors.Ios(KeyAct.Sign, new[] { La(-2) }, Now(BiometricsStatus.PermissionOff))));
        Assert.Equal("KeyAct.NoPasscode",
            Reason(EnclaveErrors.Ios(KeyAct.Make, new[] { Os(-25293) }, Now(BiometricsStatus.NoPasscode))));
        Assert.Equal("KeyAct.NoneEnrolled", Reason(EnclaveErrors.AndroidException(
            KeyAct.Make, "InvalidAlgorithmParameterException", Now(BiometricsStatus.NoneEnrolled, BiometricsKind.Android))));
    }

    [Theory]
    [InlineData(-1, "NotRecognised")]
    [InlineData(-2, "Cancelled")]
    [InlineData(-3, "Cancelled")]
    [InlineData(-4, "Interrupted")]
    [InlineData(-9, "Interrupted")]
    [InlineData(-8, "LockedOut")]
    [InlineData(-1004, "Locked")]
    [InlineData(-77, "Other")]
    public void Ios_OnAReadyDevice_TheCodeSpeaks(long code, string reason)
        => Assert.Equal("KeyAct." + reason,
            Reason(EnclaveErrors.Ios(KeyAct.Sign, new[] { La(code) }, Now(BiometricsStatus.Available))));

    [Fact]
    public void Ios_TheKeychainsCodes_AreReadAsTheirOwn_AndAWrappedErrorIsFound()
    {
        var ready = Now(BiometricsStatus.Available);
        Assert.Equal("KeyAct.NotConfirmed", Reason(EnclaveErrors.Ios(KeyAct.Sign, new[] { Os(-25293) }, ready)));
        Assert.Equal("KeyAct.Locked", Reason(EnclaveErrors.Ios(KeyAct.Sign, new[] { Os(-25308) }, ready)));
        Assert.Equal("KeyAct.Cancelled", Reason(EnclaveErrors.Ios(KeyAct.Sign, new[] { Os(-128) }, ready)));
        // -1 and -2 are LocalAuthentication's only in its own domain.
        Assert.Equal("KeyAct.Other", Reason(EnclaveErrors.Ios(KeyAct.Sign, new[] { Os(-2) }, ready)));
        Assert.Equal("KeyAct.LockedOut",
            Reason(EnclaveErrors.Ios(KeyAct.Sign, new[] { new PlatformFault("CryptoTokenKit", -3), La(-8) }, ready)));
        Assert.Equal("KeyAct.Other", Reason(EnclaveErrors.Ios(KeyAct.Sign, Array.Empty<PlatformFault>(), ready)));
    }

    [Fact]
    public void Ios_OnlyNotFound_IsTheKeyBeingGone()
    {
        Assert.Equal(EnclaveErrors.KeyMissing(), EnclaveErrors.IosKeyNotLoaded(KeyAct.Sign, -25300));
        Assert.Equal("KeyAct.Locked", Reason(EnclaveErrors.IosKeyNotLoaded(KeyAct.Sign, -25308)));
        // A status that says nothing of the key, and a query that "succeeded" with nothing in it.
        foreach (var status in new long[] { -25293, -25291, -34018, 0 })
        {
            Assert.Equal("KeyAct.Other", Reason(EnclaveErrors.IosKeyNotLoaded(KeyAct.Sign, status)));
        }
    }

    [Fact]
    public void Ios_AKeychainThatCannotSay_IsNotTakenToHoldNoKey()
    {
        Assert.True(EnclaveErrors.IosKeyExists(loaded: true, 0).Value);
        Assert.False(EnclaveErrors.IosKeyExists(loaded: false, -25300).Value);
        foreach (var status in new long[] { -25308, -25291, -34018, 0 })
        {
            Assert.True(EnclaveErrors.IosKeyExists(loaded: false, status).IsFailure);
        }
    }

    [Theory]
    [InlineData(1, "TemporarilyUnavailable")]
    [InlineData(2, "NotRecognised")]
    [InlineData(3, "Interrupted")]
    [InlineData(5, "Interrupted")]
    [InlineData(7, "LockedOut")]
    [InlineData(8, "Other")]
    [InlineData(9, "LockedOut")]
    [InlineData(10, "Cancelled")]
    [InlineData(11, "NoneEnrolled")]
    [InlineData(12, "NoHardware")]
    [InlineData(13, "Cancelled")]
    [InlineData(14, "NoPasscode")]
    [InlineData(15, "UpdateRequired")]
    public void Android_EachPromptEnding_HasItsReason(int code, string reason)
        => Assert.Equal("KeyAct." + reason, Reason(EnclaveErrors.AndroidPrompt(code)));

    [Fact]
    public void Android_AKeyTheSystemEnded_IsToldAsThat_WhateverTheSensorSaysNow()
    {
        foreach (var status in new[] { BiometricsStatus.Available, BiometricsStatus.NoneEnrolled })
        {
            Assert.Equal("KeyAct.KeyEnded", Reason(EnclaveErrors.AndroidException(
                KeyAct.Sign, "KeyPermanentlyInvalidatedException", Now(status, BiometricsKind.Android))));
        }
    }

    [Fact]
    public void AKeyWithNoBiometric_IsNotBlamedOnOne()
    {
        // The poll key's callers pass "unknown": the device's state is not its reason.
        var error = EnclaveErrors.AndroidException(
            KeyAct.Make, "ProviderException", Now(BiometricsStatus.Unknown, BiometricsKind.Android));
        Assert.Equal("KeyAct.Other", Reason(error));
        Assert.Contains("ProviderException", error.Message);
    }
}

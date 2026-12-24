using Recto.Shared.Services;
using Xunit;

namespace Recto.Shared.Tests.Services;

/// <summary>How long "This phone did not sign" stands: until it is read, or until the device's state it named has gone.</summary>
public class KeyRefusalNoticeTests
{
    private static readonly PlatformFault[] FaceIdOff = { new(EnclaveErrors.LaDomain, -6) };
    private static readonly PlatformFault[] Cancel = { new(EnclaveErrors.LaDomain, -2) };

    private static BiometricsAnswer Now(BiometricsStatus status) => new(status, BiometricsKind.FaceId);

    private static KeyRefusalNotice Showing(PlatformFault[] faults, BiometricsStatus now)
    {
        var notice = new KeyRefusalNotice();
        notice.Show(EnclaveErrors.Ios(KeyAct.Sign, faults, Now(now)));
        return notice;
    }

    [Fact]
    public void ADevicesState_StandsWhileItLasts_AndGoesWhenTheDeviceIsReady()
    {
        var notice = Showing(FaceIdOff, BiometricsStatus.PermissionOff);
        var words = EnclaveErrors.Words(Now(BiometricsStatus.PermissionOff));

        notice.DeviceSays(Now(BiometricsStatus.PermissionOff));
        Assert.Equal(words, notice.Text);
        notice.DeviceSays(Now(BiometricsStatus.Unknown));   // the device could not say: nothing is taken back
        Assert.Equal(words, notice.Text);
        notice.DeviceSays(Now(BiometricsStatus.Available));
        Assert.Null(notice.Text);
    }

    [Fact]
    public void ADevicesState_ThatBecameAnother_IsToldAsTheNewOne()
    {
        var notice = Showing(FaceIdOff, BiometricsStatus.PermissionOff);
        notice.DeviceSays(Now(BiometricsStatus.NoneEnrolled));
        Assert.Equal(EnclaveErrors.Words(Now(BiometricsStatus.NoneEnrolled)), notice.Text);
        notice.DeviceSays(Now(BiometricsStatus.Available));
        Assert.Null(notice.Text);
    }

    [Fact]
    public void AnyOtherReason_IsNotTheDevicesToTakeBack()
    {
        foreach (var notice in new[] { Showing(Cancel, BiometricsStatus.Available), Missing() })
        {
            var words = notice.Text;
            Assert.NotNull(words);
            notice.DeviceSays(Now(BiometricsStatus.Available));
            notice.DeviceSays(Now(BiometricsStatus.LockedOut));
            Assert.Equal(words, notice.Text);
            notice.Clear();
            Assert.Null(notice.Text);
            notice.DeviceSays(Now(BiometricsStatus.LockedOut));   // nothing is shown that no card met
            Assert.Null(notice.Text);
        }
    }

    [Fact]
    public void AnAnswerTheBootloaderDidNotTake_ReplacesADevicesState_AndIsNotTheDevices()
    {
        var notice = Showing(FaceIdOff, BiometricsStatus.PermissionOff);
        notice.Show(FailureWords.WindowClosed("12:00"));
        notice.DeviceSays(Now(BiometricsStatus.Available));
        Assert.Equal(FailureWords.Expired, notice.Title);
        notice.Clear();
        Assert.Equal((null, null), (notice.Title, notice.Text));
    }

    private static KeyRefusalNotice Missing()
    {
        var notice = new KeyRefusalNotice();
        notice.Show(EnclaveErrors.KeyMissing());
        return notice;
    }
}

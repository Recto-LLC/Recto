using System.Threading.Tasks;

namespace Recto.Shared.Services;

/// <summary>Opens the page of the device's Settings where a stopped biometric is put right, where the platform has one
/// an app may open.</summary>
public interface IDeviceSettings
{
    bool CanOpenFor(BiometricsStatus status);

    /// <summary>False when the page could not be opened; the sentence on screen still says where to go.</summary>
    Task<bool> OpenForAsync(BiometricsStatus status);
}

/// <summary>A host with no such page.</summary>
public sealed class NullDeviceSettings : IDeviceSettings
{
    public bool CanOpenFor(BiometricsStatus status) => false;

    public Task<bool> OpenForAsync(BiometricsStatus status) => Task.FromResult(false);
}

using System.Threading;
using System.Threading.Tasks;

namespace Recto.Shared.Services;

/// <summary>
/// Windows and Mac Catalyst. A DEBUG build signs with the software key service, which has no biometric; a release
/// build registers <see cref="NoHardwareKeyService"/>, and pairing refuses by name.
/// </summary>
public sealed class NullBiometricsAvailability : IBiometricsAvailability
{
    public Task<BiometricsAnswer> CheckAsync(CancellationToken ct) =>
        Task.FromResult(new BiometricsAnswer(BiometricsStatus.Available, BiometricsKind.IosUnnamed));
}

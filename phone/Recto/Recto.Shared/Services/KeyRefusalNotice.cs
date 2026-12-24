using System;
using Recto.Shared.Common;

namespace Recto.Shared.Services;

/// <summary>
/// Why the last card was not answered, held until it is read: this phone did not sign it, or the bootloader did not take
/// the answer. A good poll says nothing of either, so it does not clear this as it clears a poll's own error. It ends
/// when the person dismisses it or answers another card, or when the device says the biometric it was about can be used
/// again.
/// </summary>
public sealed class KeyRefusalNotice
{
    private bool _ofTheDevice;

    /// <summary>The reason, or null when there is none to show.</summary>
    public string? Text { get; private set; }

    /// <summary>The cause in a few words, over <see cref="Text"/>.</summary>
    public string? Title { get; private set; }

    public void Show(FailureWords words)
    {
        (Title, Text) = words;
        _ofTheDevice = false;
    }

    public void Show(Error refusal)
    {
        Show(FailureWords.KeyAct(refusal));
        _ofTheDevice = refusal.Method.StartsWith(EnclaveErrors.CodePrefix, StringComparison.Ordinal)
            && Enum.TryParse<BiometricsStatus>(refusal.Method[EnclaveErrors.CodePrefix.Length..], out var status)
            && new BiometricsAnswer(status, default).Stops;
    }

    public void Clear() => Title = Text = null;

    /// <summary>The device was asked again. A reason that was its state follows it; any other stands.</summary>
    public void DeviceSays(BiometricsAnswer now)
    {
        if (Text is null || !_ofTheDevice) return;
        if (now.Status == BiometricsStatus.Available) Clear();
        else if (EnclaveErrors.Words(now) is { } words) Text = words;
    }
}

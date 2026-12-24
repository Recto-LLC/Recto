using System;

namespace Recto.Shared.Services;

/// <summary>
/// An address as a person can check it: the name the phone will really ask for, and whatever about it is not ordinary. A
/// name with letters of another alphabet is shown in its encoded form (xn--...), so it cannot pass for the one it
/// imitates; a port other than the scheme's own and a scheme other than https are shown. A path is not: it does not say
/// whose address it is.
/// </summary>
public static class AddressToCheck
{
    /// <summary>The address, or null when <paramref name="url"/> names no host.</summary>
    public static string? Of(string? url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.IdnHost)) return null;
        var scheme = uri.Scheme == Uri.UriSchemeHttps ? string.Empty : $"{uri.Scheme}://";
        var host = uri.HostNameType == UriHostNameType.IPv6 ? $"[{uri.IdnHost}]" : uri.IdnHost;
        return $"{scheme}{host}{(uri.IsDefaultPort ? string.Empty : $":{uri.Port}")}";
    }
}

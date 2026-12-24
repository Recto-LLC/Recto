using Recto.Shared.Services;
using Xunit;

namespace Recto.Shared.Tests.Services;

/// <summary>An address shown for checking hides nothing that would tell it from the one it imitates.</summary>
public class AddressToCheckTests
{
    [Theory]
    [InlineData("https://b.example.com/", "b.example.com")]
    [InlineData("https://b.example.com:443/x?y", "b.example.com")]
    [InlineData("https://b.example.com:8443/", "b.example.com:8443")]
    [InlineData("http://b.example.com", "http://b.example.com")]
    [InlineData("https://b.example.com@evil.example/", "evil.example")]
    [InlineData("https://bootl\u043eader.example.com:8443/", "xn--bootlader-42h.example.com:8443")]
    [InlineData("https://[::1]:8443/", "[::1]:8443")]
    [InlineData("not an address", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void TheNameAskedFor_AndWhatIsNotOrdinary(string? url, string? shown)
        => Assert.Equal(shown, AddressToCheck.Of(url));
}

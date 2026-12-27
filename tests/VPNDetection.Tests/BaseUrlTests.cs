using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// A base URL no call could reach the API through is refused as the client is built, never left to
/// fail every call, and a login in it is not repeated.
/// </summary>
public class BaseUrlTests
{
    private const string Ip = "146.70.116.130";

    [Theory]
    [InlineData("")]
    [InlineData("api.vpndetection.io")]
    [InlineData("127.0.0.1")]
    [InlineData("localhost:8080")]
    [InlineData("/relative")]
    [InlineData("http://")]
    [InlineData("http:/127.0.0.1")]
    [InlineData("://x")]
    [InlineData("ftp://127.0.0.1")]
    [InlineData("https://[bad")]
    [InlineData("http://ex ample")]
    [InlineData("http://%zz")]
    [InlineData("http://127.0.0.1:99999")]
    [InlineData("http://127.0.0.1:8080\n")]
    [InlineData("http://user:SECRET@127.0.0.1:99999")]
    [InlineData("http://user:p@SECRET@127.0.0.1")]
    // A path appended to these lands in the query or the fragment.
    [InlineData("https://api.example.test?key=SECRET")]
    [InlineData("https://api.example.test/prefix?")]
    [InlineData("https://api.example.test#SECRET")]
    [InlineData("https://api.example.test/#")]
    public void ABaseUrlNoRequestCanBeBuiltFromIsRefused(string baseUrl)
    {
        var error = Assert.ThrowsAny<ArgumentException>(
            () => new VpnDetectionClient(new VpnDetectionClientOptions { BaseUrl = baseUrl }));

        Assert.Equal("BaseUrl", error.ParamName);
        Assert.DoesNotContain("SECRET", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void ANullBaseUrlIsRefused()
        => Assert.Equal("BaseUrl", Assert.Throws<ArgumentNullException>(
            () => new VpnDetectionClient(new VpnDetectionClientOptions { BaseUrl = null! })).ParamName);

    [Theory]
    [InlineData("http://127.0.0.1:8080")]
    [InlineData("HTTPS://api.example.test/")]
    [InlineData("https://api.example.test/prefix//")]
    [InlineData("http://[::1]:8080")]
    [InlineData("http://user:pass@api.example.test")]
    [InlineData(" https://api.example.test")]
    public void AUsableBaseUrlIsTaken(string baseUrl)
    {
        using var client = new VpnDetectionClient(new VpnDetectionClientOptions { BaseUrl = baseUrl });
    }

    // A borrowed client may resolve a relative one against its own BaseAddress, or send a scheme its
    // handler knows, and both work today.
    [Theory]
    [InlineData("", "http://origin.test/", "/" + Ip)]
    [InlineData("/prefix", "http://origin.test/", "/prefix/" + Ip)]
    [InlineData("https+http://service", null, "/" + Ip)]
    public async Task ABorrowedClientsOwnResolutionStillWorks(string baseUrl, string? baseAddress, string path)
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route(Stub.LookupBody(Ip))));
        var http = new HttpClient(handler) { BaseAddress = baseAddress is null ? null : new Uri(baseAddress) };
        using var client = new VpnDetectionClient(http, new VpnDetectionClientOptions { BaseUrl = baseUrl });

        await client.LookupAsync(Ip);

        Assert.Equal(path, Assert.Single(handler.Calls));
    }

    // The link is for a person's browser, so a login in the base URL never goes into it.
    [Theory]
    [InlineData("http://user:SECRET@127.0.0.1:8080", "http://127.0.0.1:8080/oauth/authorize?")]
    [InlineData("http://SECRET@origin.test/prefix", "http://origin.test/prefix/oauth/authorize?")]
    [InlineData("https://user:SE CRET@api.vpndetection.io", "https://api.vpndetection.io/oauth/authorize?")]
    [InlineData("https://origin.test/a@b", "https://origin.test/a@b/oauth/authorize?")]
    [InlineData(@"https:\\user:SECRET@origin.test", "https://origin.test/oauth/authorize?")]
    [InlineData(@"http:/\SECRET@origin.test/prefix", "http://origin.test/prefix/oauth/authorize?")]
    public void ALoginInTheBaseUrlStaysOutOfTheAuthorizationUrl(string baseUrl, string starts)
    {
        using var client = new VpnDetectionClient(new VpnDetectionClientOptions { BaseUrl = baseUrl });

        var url = client.Oauth.AuthorizationUrl("id", "http://127.0.0.1/callback", client.Oauth.CreatePkce().Challenge);

        Assert.StartsWith(starts, url, StringComparison.Ordinal);
        Assert.DoesNotContain("SECRET", url, StringComparison.Ordinal);
    }

    // A relative one is the borrowed client's to resolve, but not with a fragment in it.
    [Fact]
    public void ABorrowedClientsRelativeOneWithAFragmentIsRefused()
    {
        var http = new HttpClient(new StubHandler(_ => new HttpResponseMessage()))
        {
            BaseAddress = new Uri("http://origin.test/"),
        };

        Assert.Throws<ArgumentException>(
            () => new VpnDetectionClient(http, new VpnDetectionClientOptions { BaseUrl = "/prefix#top" }));
    }

    [Theory]
    [InlineData("")]
    [InlineData("localhost:8080")]
    [InlineData("https://[bad")]
    [InlineData("https://origin.test?x=1")]
    public void ABorrowedClientIsRefusedOneItCannotSendEither(string baseUrl)
    {
        var http = new HttpClient(new StubHandler(_ => new HttpResponseMessage()));

        Assert.Throws<ArgumentException>(
            () => new VpnDetectionClient(http, new VpnDetectionClientOptions { BaseUrl = baseUrl }));
    }
}

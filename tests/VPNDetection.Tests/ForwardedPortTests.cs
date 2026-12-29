using System.Text.Json;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// An address a proxy wrote with its port is read without it, whichever selector answered it.
/// </summary>
public class ForwardedPortTests
{
    private static readonly JsonElement Section =
        Corpus.Data.GetProperty("middleware").GetProperty("forwardedPort");

    private sealed record Req(string Header, string Peer);

    private static readonly Selectors<Req> Select = new(request => new RequestView(
        _ => request.Header, () => request.Peer));

    [Theory]
    [InlineData("header")]
    [InlineData("forwardedFor")]
    [InlineData("framework")]
    [InlineData("callers own")]
    public async Task CorpusForwardedPort(string through)
    {
        Assert.True(Section.GetProperty("condition").GetProperty("is_vpn").GetBoolean());
        var expect = Section.GetProperty("expect");
        foreach (var c in Section.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            var address = c.GetProperty("address").GetString()!;
            var asked = c.GetProperty("asked").GetString()!;
            var handler = Answering();

            var lookup = await CoreFor(handler, through, []).EvaluateAsync(Sent(through, address));

            Assert.True(expect.GetProperty("blocked").GetBoolean() == lookup!.Blocked, $"{name} (blocked)");
            Assert.Equal(expect.GetProperty("requests").GetInt32(), handler.Calls.Count);
            Assert.Equal(asked, Uri.UnescapeDataString(handler.Calls[0].TrimStart('/')));
            Assert.Equal(asked, lookup.Ip);
        }
    }

    [Theory]
    [InlineData("header")]
    [InlineData("framework")]
    public async Task CorpusForwardedPortOnAPrivateAddress(string through)
    {
        var c = Section.GetProperty("private");
        var handler = Answering();
        var warnings = new List<string>();

        await CoreFor(handler, through, warnings).EvaluateAsync(Sent(through, c.GetProperty("address").GetString()!));

        Assert.Equal(c.GetProperty("requests").GetInt32(), handler.Calls.Count);
        Assert.Equal(c.GetProperty("warnings").GetInt32(), warnings.Count);
        Assert.Contains($"as {c.GetProperty("names").GetString()},", warnings[0], StringComparison.Ordinal);
    }

    // Only the shapes a proxy writes are cut. Any other text is read as it stands.
    [Theory]
    [InlineData("45.83.91.1:")]
    [InlineData("45.83.91.1:123456")]
    [InlineData("45.83.91.1:80a")]
    [InlineData("45.83.91.1:\u0661")]
    [InlineData("45.83.91.1:80:80")]
    [InlineData("example.test:80")]
    [InlineData("[45.83.91.1]:80")]
    [InlineData("[2001:4860:4860::8888]443")]
    [InlineData("[2001:4860:4860::8888]:")]
    [InlineData("[2001:4860:4860::8888")]
    public async Task AnythingElseIsReadAsItStands(string address)
    {
        var lookup = await CoreFor(Answering(), "framework", []).EvaluateAsync(new Req("", address));

        Assert.Equal(address, lookup!.Ip);
    }

    // The client's own lookup still refuses one, since only a proxy writes it.
    [Theory]
    [InlineData("45.83.91.1:51234")]
    [InlineData("[2001:4860:4860::8888]:443")]
    public async Task TheClientsOwnLookupStillRefusesAPort(string address)
    {
        var handler = Answering();

        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => Stub.Client(handler).LookupAsync(address));

        Assert.Equal(ErrorKind.BadRequest, error.Kind);
        Assert.Empty(handler.Calls);
        Assert.False(Bogon.IsBogon("10.0.0.5:443"));
    }

    private static StubHandler Answering() => new(request => StubHandler.Json(new Route(Stub.LookupBody(
        Uri.UnescapeDataString(request.RequestUri!.AbsolutePath.TrimStart('/')), isVpn: true))));

    private static Req Sent(string through, string address)
        => through == "framework" ? new Req("", address) : new Req(address, "127.0.0.1");

    private static Core<Req> CoreFor(StubHandler handler, string through, List<string> warnings)
        => new(
            new MiddlewareOptions<Req>
            {
                Client = Stub.Client(handler, new VpnDetectionClientOptions { CacheEnabled = false, Retries = 0 }),
                BlockCondition = [new Condition { ["is_vpn"] = true }],
                OnWarn = warnings.Add,
                IpSelector = through switch
                {
                    "header" => Select.Header("X-Client-IP"),
                    "forwardedFor" => Select.ForwardedFor(),
                    "callers own" => request => request.Header,
                    _ => null,
                },
            },
            Select.Default);
}

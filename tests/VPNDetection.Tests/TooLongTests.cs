using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// A caller's text too long for a URL is this library's own <c>bad_request</c>, with nothing sent, on
/// every runtime: .NET 8 cannot build a URL past 65,519 characters, where .NET 10 builds any length.
/// </summary>
public class TooLongTests : IDisposable
{
    private const int LongestUrl = 65_519;
    private const string Before = "https://api.vpndetection.io/8.8.8.8?user_agent=";

    // Past 65,519 characters once escaped, a quote, a letter and an emoji taking 3, 1 and 12 each.
    private static readonly string Quotes = new('"', 22_004);
    private static readonly string Letters = new('a', 70_000);
    private static readonly string Emoji = string.Concat(Enumerable.Repeat("\U0001F600", 6_000));

    private readonly StubHandler handler = new(_ => StubHandler.Json(new Route(Stub.LookupBody("8.8.8.8"))));
    private readonly VpnDetectionClient client;
    private readonly string path = Path.Combine(Path.GetTempPath(), "too-long-" + Guid.NewGuid().ToString("N"));

    public TooLongTests() => client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 2 });

    public void Dispose() => client.Dispose();

    public static TheoryData<string> Agents() => new() { Quotes, Letters, Emoji };

    [Theory]
    [MemberData(nameof(Agents), DisableDiscoveryEnumeration = true)]
    public async Task AUserAgentTooLongForAUrlIsABadRequestAndNothingIsSent(string agent)
    {
        var options = new LookupOptions { UserAgent = agent };

        await Refused("user agent", agent, () => client.LookupAsync("8.8.8.8", options));
        await Refused("user agent", agent, () => client.MyIpAsync(options));
    }

    [Fact]
    public async Task ADatabaseIdOrBuildTooLongForAUrlIsABadRequestAndNothingIsSent()
    {
        var database = client.Database;
        var format = DatabaseFormat.Mmdb;
        var calls = new Func<Task>[]
        {
            () => database.MetadataAsync(Quotes),
            () => database.ChecksumsAsync(Quotes, format),
            () => database.DownloadUrlAsync(Quotes, format),
            () => database.DownloadUrlAsync("vpn_ip_v1", format, new DownloadOptions { Build = Quotes }),
            () => database.DownloadAsync("vpn_ip_v1", format, path, new DownloadOptions { Build = Quotes }),
            () => database.DownloadBytesAsync("vpn_ip_v1", format, new DownloadOptions { Build = Quotes }),
        };

        foreach (var call in calls)
        {
            await Refused("database ID or build", Quotes, call);
        }
        Assert.False(File.Exists(path));
        Assert.False(File.Exists(path + ".part"));
    }

    [Fact]
    public async Task AnAddressWithAZoneTooLongForAUrlIsABadRequestAndNothingIsSent()
    {
        var address = "2606:4700:4700::1111%" + new string('é', 30_000);

        await Refused("address", new string('é', 30_000), () => client.LookupAsync(address));
    }

    [Fact]
    public async Task TheLongestUrlEveryRuntimeBuildsIsSentWholeAndOneCharacterMoreIsNot()
    {
        var agent = new string('a', LongestUrl - Before.Length);

        await client.LookupAsync("8.8.8.8", new LookupOptions { UserAgent = agent });
        var sent = Assert.Single(handler.Calls);
        Assert.Equal("/8.8.8.8?user_agent=" + agent, sent);

        var refused = await Assert.ThrowsAsync<VpnDetectionException>(
            () => client.LookupAsync("8.8.8.8", new LookupOptions { UserAgent = agent + "a" }));
        Assert.Equal(ErrorKind.BadRequest, refused.Kind);
        Assert.Single(handler.Calls);
    }

    // The message names what is too long and never repeats it.
    private async Task Refused(string what, string value, Func<Task> call)
    {
        var refused = await Assert.ThrowsAsync<VpnDetectionException>(call);

        Assert.Equal(ErrorKind.BadRequest, refused.Kind);
        Assert.False(refused.Retryable);
        Assert.Null(refused.StatusCode);
        Assert.Equal($"the {what} is too long to send", refused.Message);
        Assert.DoesNotContain(value[..20], refused.ToString(), StringComparison.Ordinal);
        Assert.Empty(handler.Calls);
    }
}

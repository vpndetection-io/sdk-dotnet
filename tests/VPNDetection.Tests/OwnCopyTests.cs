using System.Text.Json;
using System.Text.Json.Nodes;

using Xunit;

namespace VPNDetection.Tests;

public class OwnCopyTests
{
    private const string Ip = "45.83.91.1";

    [Theory]
    [InlineData(true, "8.8.8.8")]
    [InlineData(false, "8.8.8.8")]
    [InlineData(true, "10.0.0.1")]
    [InlineData(false, "10.0.0.1")]
    public async Task EachSpellingInABatchGetsItsOwnAnswer(bool cache, string ip)
    {
        var mapped = "::ffff:" + ip;
        var handler = StubHandler.Lookups(Stub.Route(ip, Stub.LookupBody(ip)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { CacheEnabled = cache });

        var batch = await client.LookupBatchAsync([ip, mapped]);
        batch[ip].Result!.Raw.IsVpn = true;

        Assert.False(batch[mapped].Result!.IsVpn);
        Assert.Equal(ip.StartsWith("10.", StringComparison.Ordinal) ? 0 : 1, handler.Calls.Count);
    }

    [Fact]
    public async Task APrivateAddressKeepsItsZoneEvenWhenTheZoneCannotBeSent()
    {
        const string ip = "fe80::1%\ud800";
        var handler = StubHandler.Lookups(Stub.Route(Ip, Stub.LookupBody(Ip)));
        using var client = Stub.Client(handler);
        var single = await client.LookupAsync(ip);
        var entry = (await client.LookupBatchAsync([ip]))[ip];

        Assert.True(single.IsBogon);
        Assert.True(entry.Result?.IsBogon);
        Assert.Equal(single.Ip, entry.Result!.Ip);
        Assert.Empty(handler.Calls);
    }

    [Theory]
    [InlineData("overflow")]
    [InlineData("extra")]
    public async Task AFieldThatIsHardToCopyDoesNotLoseTheRestOfABatch(string field)
    {
        const string good = "8.8.8.8";
        var value = field == "extra"
            ? "\"extra\":\"\\ud800\""
            : """
              "location":{"continent":"EU","continent_name":"Europe","country":"AT","country_name":"Austria",
              "timezone":"Europe/Vienna","currency_code":"EUR","currency_name":"Euro","currency_symbol":"EUR",
              "flag_emoji":"AT","flag_unicode":"AT","latitude":1e999}
              """;
        var body = "{\"ip\":\"" + Ip + "\"," + value + "}";
        var answer = "{\"results\":{\"" + good + "\":" + Stub.LookupBody(good) + ",\"" + Ip + "\":" + body + "},\"errors\":{}}";
        var handler = new StubHandler(r => StubHandler.Json(new Route(r.Method == HttpMethod.Post ? answer : body)));
        using var client = Stub.Client(handler);
        var batch = await client.LookupBatchAsync([Ip, good]);

        Assert.True(batch[good].IsSuccess);
        Assert.True(batch[Ip].IsSuccess);
        var cached = await client.LookupAsync(Ip);
        Assert.NotSame(batch[Ip].Result, cached);
        if (field == "extra")
        {
            var extra = Assert.IsType<JsonElement>(cached.Raw.AdditionalProperties["extra"]);
            Assert.Equal("\"\\ud800\"", extra.GetRawText());
        }
        else
        {
            Assert.Equal(double.PositiveInfinity, cached.Location!.Latitude);
        }
        Assert.Single(handler.Calls);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EditingAnAnswerLeavesTheCachedAnswerAlone(bool batchFirst)
    {
        var body = JsonNode.Parse(Corpus.Case("lookup", "max-full-shape").GetProperty("body").GetRawText())!;
        body["later"] = JsonNode.Parse("""{"number":12345678901234567890,"values":[1,null]}""");
        var handler = StubHandler.Lookups(Stub.Route(Ip, body.ToJsonString()));
        using var client = Stub.Client(handler);

        var first = batchFirst ? (await client.LookupBatchAsync([Ip]))[Ip].Result! : await client.LookupAsync(Ip);
        var original = JsonSerializer.Serialize(first.Raw);
        first.Raw.IsVpn = false;
        first.Vpn!.ProviderName = "edited";
        first.Raw.AdditionalProperties.Clear();

        var next = await client.LookupAsync(Ip);
        Assert.Equal(original, JsonSerializer.Serialize(next.Raw));
        Assert.Contains("12345678901234567890", original, StringComparison.Ordinal);
        next.Vpn!.ProviderName = "edited again";
        var batch = await client.LookupBatchAsync([Ip]);
        Assert.Equal(original, JsonSerializer.Serialize(batch[Ip].Result!.Raw));
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task LookupsAndABatchSharingOneRequestGetSeparateAnswers()
    {
        var origin = new GateHandler();
        using var client = Stub.Client(origin);
        var first = client.LookupAsync(Ip);
        await origin.ArrivedAsync(1);
        var second = client.LookupAsync(Ip);
        var batch = client.LookupBatchAsync([Ip]);
        origin.Release();

        var answer = await first;
        Assert.NotSame(answer.Raw, (await second).Raw);
        Assert.NotSame(answer.Raw, (await batch)[Ip].Result!.Raw);
        Assert.Single(origin.Calls);
    }

    [Fact]
    public async Task EditingACappedAnswerDoesNotChangeTheErrorOnTheNextCall()
    {
        var body = Corpus.Case("lookup", "cap-reached-answer").GetProperty("body");
        var ip = body.GetProperty("ip").GetString()!;
        var handler = StubHandler.Lookups(Stub.Route(ip, body.GetRawText()));
        using var client = Stub.Client(handler);

        var first = await Assert.ThrowsAsync<CappedAnswerException>(() => client.LookupAsync(ip));
        first.Result!.Raw.CapReached = false;
        var entry = (await client.LookupBatchAsync([ip]))[ip];
        var failed = Assert.IsType<CappedAnswerException>(entry.Error);
        failed.Result!.Raw.CapReached = false;
        await Assert.ThrowsAsync<CappedAnswerException>(() => client.LookupAsync(ip));
        Assert.Single(handler.Calls);
    }
}

using System.Text.Json;
using System.Text.Json.Nodes;

using Xunit;

namespace VPNDetection.Tests;

public class OwnCopyTests
{
    private const string Ip = "45.83.91.1";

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

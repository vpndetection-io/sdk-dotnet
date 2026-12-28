using System.Text.Json.Nodes;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>How an address matched in the residential and mobile proxy details.</summary>
public class ProxyMatchTests
{
    private const string Ip = "2a02:8388:1a02:9d80::7a";

    [Theory]
    [InlineData("address", true)]
    [InlineData("block", true)]
    [InlineData("range", false)]
    public async Task AMatchReadsAsServed(string served, bool known)
    {
        var result = await Read(JsonValue.Create(served));

        Assert.Equal(served, result.Resproxy!.Match!.Value);
        Assert.Equal(known, result.Resproxy.Match.IsKnown);
        Assert.Equal(served, result.Mobproxy!.Match!.Value);
        Assert.Equal(served == "block", result.Resproxy.Match == ProxyDetailMatch.Block);
        Assert.Null(result.Dcproxy!.Match);
    }

    [Theory]
    [InlineData("1")]
    [InlineData("null")]
    public async Task AMatchThatIsNoStringIsRefused(string served)
    {
        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => Read(JsonNode.Parse(served)));

        Assert.Equal(ErrorKind.ServerError, error.Kind);
    }

    [Fact]
    public void ADetailIsStillBuiltByHandWithoutOne()
        => Assert.Null(new ProxyDetail { Provider = "oxylabs" }.Match);

    private static async Task<Result> Read(JsonNode? match)
    {
        var shared = Corpus.Data.GetProperty("lookup").EnumerateArray()
            .Single(c => c.GetProperty("name").GetString() == "max-proxy-match");
        var body = JsonNode.Parse(shared.GetProperty("body").GetRawText())!.AsObject();
        foreach (var detail in new[] { "resproxy", "mobproxy" })
        {
            body[detail]!.AsObject()["match"] = match?.DeepClone();
        }
        using var client = Stub.Client(
            new StubHandler(_ => StubHandler.Json(new Route(body.ToJsonString()))),
            new VpnDetectionClientOptions { Retries = 0 });
        return await client.LookupAsync(Ip);
    }
}

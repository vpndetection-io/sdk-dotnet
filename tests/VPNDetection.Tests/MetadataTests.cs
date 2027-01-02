using System.Text.Json.Nodes;

using Xunit;

namespace VPNDetection.Tests;

public class MetadataTests
{
    private static readonly string Body = Corpus.Data.GetProperty("databaseMetadata").GetRawText();

    [Fact]
    public async Task AColumnCanListItsPossibleValues()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route(Body)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k" });

        var metadata = await client.Database.MetadataAsync("vpn_provider_v3");
        var columns = metadata.Schema["csvgz"];
        Assert.Equal("id", columns[0].Name);
        Assert.Null(columns[0].Values);
        Assert.Equal("features", columns[1].Name);
        var choices = columns[1].Values!;
        Assert.Equal(2, choices.Count);
        Assert.Equal("no_logging_policy", choices[0].Value);
        Assert.Equal("kill_switch", choices[1].Value);
        Assert.Equal("Kill Switch", choices[1].Label);
        Assert.Equal("Offers a kill switch that blocks traffic if the tunnel drops.", choices[1].Description);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("[null]")]
    [InlineData("[42]")]
    [InlineData("""[{"label":"L","description":"D"}]""")]
    [InlineData("""[{"value":"v","description":"D"}]""")]
    [InlineData("""[{"value":"v","label":"L"}]""")]
    [InlineData("""[{"value":null,"label":"L","description":"D"}]""")]
    [InlineData("""[{"value":"v","label":false,"description":"D"}]""")]
    [InlineData("""[{"value":"v","label":"L","description":null}]""")]
    public async Task AnUnreadableChoiceIsARetriedServerError(string values)
    {
        var metadata = JsonNode.Parse(Body)!;
        metadata["schema"]!["csvgz"]![1]!["values"] = JsonNode.Parse(values);
        var handler = new StubHandler(_ => StubHandler.Json(new Route(metadata.ToJsonString())));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k", Retries = 1 });

        var error = await Assert.ThrowsAsync<VpnDetectionException>(
            () => client.Database.MetadataAsync("vpn_provider_v3"));

        Assert.Equal(ErrorKind.ServerError, error.Kind);
        Assert.Equal(200, error.StatusCode);
        Assert.Equal(2, handler.Calls.Count);
    }
}

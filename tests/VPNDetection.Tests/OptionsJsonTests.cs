using System.Text.Json;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>Options written as JSON, say to a log or a diagnostics page, never hold the key.</summary>
public class OptionsJsonTests
{
    private const string Key = "vpnd_5ec2e7";

    [Fact]
    public void SerializingTheClientsOptionsLeavesTheKeyOut()
    {
        var json = JsonSerializer.Serialize(new VpnDetectionClientOptions { ApiKey = Key });

        Assert.DoesNotContain("5ec2e7", json, StringComparison.Ordinal);
    }

    [Fact]
    public void SerializingTheMiddlewaresOptionsLeavesTheKeyOut()
    {
        var json = JsonSerializer.Serialize(new MiddlewareOptions<string> { ApiKey = Key });

        Assert.DoesNotContain("5ec2e7", json, StringComparison.Ordinal);
    }

    [Fact]
    public void AKeyWrittenInJsonIsStillRead()
    {
        var json = $$"""{"ApiKey":"{{Key}}"}""";

        Assert.Equal(Key, JsonSerializer.Deserialize<VpnDetectionClientOptions>(json)!.ApiKey);
        Assert.Equal(Key, JsonSerializer.Deserialize<MiddlewareOptions<string>>(json)!.ApiKey);
    }
}

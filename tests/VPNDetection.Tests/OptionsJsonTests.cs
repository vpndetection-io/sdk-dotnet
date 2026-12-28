using System.Text.Json;
using System.Text.Json.Serialization;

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

    // A source generator drops a converter the app's assembly cannot reach, and writes the key. This
    // suite sees the library's internals, so only the type's visibility shows it.
    [Fact]
    public void TheConverterIsOneAnAppsOwnSerializerCanReach()
    {
        foreach (var options in new[] { typeof(VpnDetectionClientOptions), typeof(MiddlewareOptions<string>) })
        {
            var converter = options.GetProperty("ApiKey")!
                .GetCustomAttributes(typeof(JsonConverterAttribute), inherit: true)
                .Cast<JsonConverterAttribute>().Single().ConverterType!;

            Assert.True(converter.IsVisible, $"{converter.Name} is not public");
        }
    }

    [Fact]
    public void AKeyWrittenInJsonIsStillRead()
    {
        var json = $$"""{"ApiKey":"{{Key}}"}""";

        Assert.Equal(Key, JsonSerializer.Deserialize<VpnDetectionClientOptions>(json)!.ApiKey);
        Assert.Equal(Key, JsonSerializer.Deserialize<MiddlewareOptions<string>>(json)!.ApiKey);
    }
}

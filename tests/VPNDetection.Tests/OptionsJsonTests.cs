using System.Text.Json;
using System.Text.Json.Serialization;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>Options written as JSON, say to a log or a diagnostics page, never hold a secret.</summary>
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
    public void SerializingTheMiddlewaresOptionsKeepsConditionsAndOmitsCallbacks()
    {
        var options = new MiddlewareOptions<string>
        {
            ApiKey = Key,
            IpSelector = ip => ip,
            Skip = _ => false,
            OnWarn = _ => { },
            OnError = _ => { },
            BlockCondition = [new Condition { ["is_tor"] = true }],
        };

        var json = JsonSerializer.Serialize(options);

        Assert.DoesNotContain(Key, json, StringComparison.Ordinal);
        Assert.Contains("\"is_tor\":true", json, StringComparison.Ordinal);
        foreach (var name in new[] { "IpSelector", "Skip", "OnWarn", "OnError" })
        {
            Assert.DoesNotContain(name, json, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("https://alice:5ec2e7@proxy.example.test/v1", "https://proxy.example.test/v1")]
    [InlineData("https://5ec2e7@proxy.example.test", "https://proxy.example.test")]
    [InlineData("http://alice:p@5ec2e7@proxy.example.test", "http://proxy.example.test")]
    // One the client refuses is not written at all, since its password cannot be told from the rest.
    [InlineData("https://alice:123/5ec2e7@api.vpndetection.io", null)]
    [InlineData("https://alice:123?5ec2e7@api.vpndetection.io", null)]
    [InlineData("https://alice:123#5ec2e7@api.vpndetection.io", null)]
    [InlineData("http://alice:p@5ec2e7/word@proxy", null)]
    [InlineData("alice:5ec2e7@proxy.example.test", null)]
    [InlineData(@"https:\\alice:5ec2e7@proxy.example.test", null)]
    [InlineData(@"https:\\alice:5ec2e7://x@proxy.example.test", null)]
    [InlineData("alice:5ec2e7://x@proxy.example.test", null)]
    // One with no login is written as it is.
    [InlineData("https://proxy.example.test/v1", "https://proxy.example.test/v1")]
    [InlineData("https://proxy.example.test/v1/%40edge", "https://proxy.example.test/v1/%40edge")]
    public void ALoginInTheBaseUrlIsLeftOut(string baseUrl, string? written)
    {
        foreach (var json in new[]
        {
            JsonSerializer.Serialize(new VpnDetectionClientOptions { BaseUrl = baseUrl }),
            JsonSerializer.Serialize(new MiddlewareOptions<string> { BaseUrl = baseUrl }),
        })
        {
            Assert.DoesNotContain("5ec2e7", json, StringComparison.Ordinal);
            using var parsed = JsonDocument.Parse(json);
            Assert.Equal(written, parsed.RootElement.GetProperty("BaseUrl").GetString());
        }
    }

    [Fact]
    public void ASuppliedHttpClientIsNotWritten()
    {
        using var http = new HttpClient { BaseAddress = new Uri("https://u:5ec2e7@base.example.test/") };
        http.DefaultRequestHeaders.Add("Authorization", "Bearer 5ec2e7");

        var json = JsonSerializer.Serialize(new VpnDetectionClientOptions { HttpClient = http });

        Assert.DoesNotContain("5ec2e7", json, StringComparison.Ordinal);
    }

    // A source generator drops a converter the app's assembly cannot reach, and writes the secret.
    // This suite sees the library's internals, so only the type's visibility shows it.
    [Theory]
    [InlineData("ApiKey")]
    [InlineData("BaseUrl")]
    public void TheConverterIsOneAnAppsOwnSerializerCanReach(string name)
    {
        foreach (var options in new[] { typeof(VpnDetectionClientOptions), typeof(MiddlewareOptions<string>) })
        {
            var converter = options.GetProperty(name)!
                .GetCustomAttributes(typeof(JsonConverterAttribute), inherit: true)
                .Cast<JsonConverterAttribute>().Single().ConverterType!;

            Assert.True(converter.IsVisible, $"{converter.Name} is not public");
        }
    }

    [Fact]
    public void WhatIsWrittenInJsonIsStillRead()
    {
        var json = $$"""{"ApiKey":"{{Key}}","BaseUrl":"https://alice:pass@proxy.example.test"}""";

        var client = JsonSerializer.Deserialize<VpnDetectionClientOptions>(json)!;
        var middleware = JsonSerializer.Deserialize<MiddlewareOptions<string>>(json)!;

        Assert.Equal(Key, client.ApiKey);
        Assert.Equal(Key, middleware.ApiKey);
        Assert.Equal("https://alice:pass@proxy.example.test", client.BaseUrl);
        Assert.Equal("https://alice:pass@proxy.example.test", middleware.BaseUrl);
    }
}

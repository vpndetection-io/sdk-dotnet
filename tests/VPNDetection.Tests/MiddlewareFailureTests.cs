using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

using Microsoft.Extensions.Internal;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// What a middleware does when something is wrong: a lookup that fails, no key, an agent too long to
/// send, a condition that can never match, and a connection cut while the answer is read.
/// </summary>
public class MiddlewareFailureTests
{
    private static readonly JsonElement Middleware = Corpus.Data.GetProperty("middleware");

    private sealed class MovableClock : ISystemClock
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 24, 0, 0, 0, TimeSpan.Zero);
    }

    private static VpnDetectionClient Uncached(HttpMessageHandler handler)
        => Stub.Client(handler, new VpnDetectionClientOptions { CacheEnabled = false, Retries = 0 });

    private static StubHandler Answering(int status, string body, IReadOnlyDictionary<string, string>? headers = null)
        => new(_ => StubHandler.Json(new Route(body, status, headers)));

    [Fact]
    public async Task TheCorpusZonedAddressIsNamedWithoutItsZone()
    {
        var zoned = Middleware.GetProperty("bogonWarning").GetProperty("zoned");
        var warnings = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Uncached(Answering(500, "")),
                OnWarn = warnings.Add,
            },
            ip => ip);

        await core.EvaluateAsync(zoned.GetProperty("ip").GetString()!);

        var warning = Assert.Single(warnings);
        Assert.Contains($"as {zoned.GetProperty("names").GetString()}, which is not a public address", warning);
        Assert.DoesNotContain("forged", warning, StringComparison.Ordinal);
    }
}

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
    public async Task ALongAgentIsCutToWhatTheApiReadsAndTheVisitorStaysRefused()
    {
        var c = Middleware.GetProperty("longAgent");
        var ip = c.GetProperty("ip").GetString()!;
        var agents = c.GetProperty("agents").EnumerateArray()
            .Select(a => (
                Agent: a.GetProperty("prefix").GetString()!
                    + string.Concat(Enumerable.Repeat(a.GetProperty("repeat").GetString()!, a.GetProperty("times").GetInt32())),
                Sent: a.GetProperty("sentBytes").GetInt32()))
            .ToList();
        // Longer than .NET will escape into a URL at all, and a character of two UTF-16 halves.
        agents.Add(("Googlebot/2.1 " + new string('"', 22_000), 1024));
        agents.Add(("Googlebot/2.1 " + string.Concat(Enumerable.Repeat("\U0001F916", 4_000)), 1022));

        foreach (var (agent, sentBytes) in agents)
        {
            var seen = new List<string>();
            var handler = new StubHandler(request =>
            {
                var query = request.RequestUri!.Query.TrimStart('?').Split('&')
                    .FirstOrDefault(pair => pair.StartsWith("user_agent=", StringComparison.Ordinal));
                if (query is not null)
                {
                    seen.Add(Uri.UnescapeDataString(query["user_agent=".Length..]));
                }
                // What a server does with a URL past its limit.
                return request.RequestUri!.AbsoluteUri.Length > 16_384
                    ? StubHandler.Json(new Route("too long", 414))
                    : StubHandler.Json(new Route(Stub.LookupBody(ip, isVpn: true)));
            });
            var core = new Core<string>(
                new MiddlewareOptions<string>
                {
                    Client = Uncached(handler),
                    AllowBots = true,
                    BlockCondition = [new Condition { ["is_vpn"] = true }],
                    OnWarn = _ => { },
                },
                address => address);

            var lookup = await core.EvaluateAsync(ip, agent);

            Assert.True(lookup!.Blocked, $"{agent.Length} characters passed: {lookup.Error?.Message}");
            Assert.Equal(c.GetProperty("expect").GetProperty("requests").GetInt32(), handler.Calls.Count);
            var sent = Assert.Single(seen);
            Assert.Equal(sentBytes, Encoding.UTF8.GetByteCount(sent));
            Assert.StartsWith(sent, agent, StringComparison.Ordinal);
            Assert.DoesNotContain('\uFFFD', sent);
        }
    }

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

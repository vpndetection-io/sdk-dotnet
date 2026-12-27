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

    // A zoned address is sent with its zone, free text a visitor may write, so its 404 is said
    // nowhere and does not spend the minute of the line a wrong base URL raises.
    [Fact]
    public async Task A404ToAZonedAddressIsSaidNowhere()
    {
        const string Address = "2606:4700:4700::1111";
        var errors = new List<string>();
        var warnings = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Uncached(Answering(404, """{"error":"not found"}""")),
                OnError = errors.Add,
                OnWarn = warnings.Add,
            },
            address => address);

        var zoned = await core.EvaluateAsync(Address + "%x/y");

        Assert.Equal(404, Assert.IsType<VpnDetectionException>(zoned!.Error).StatusCode);
        Assert.Empty(errors);
        Assert.Empty(warnings);

        await core.EvaluateAsync(Address);

        Assert.Single(errors);
        Assert.Empty(warnings);
    }

    [Fact]
    public async Task EachFailedLookupTheCorpusNamesIsToldOnceAMinuteAtItsLevel()
    {
        var failed = Middleware.GetProperty("failedLookups");
        foreach (var c in failed.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var headers = c.GetProperty("headers").EnumerateObject()
                .ToDictionary(header => header.Name, header => header.Value.GetString()!);
            var body = c.GetProperty("body").GetRawText();
            var status = c.GetProperty("status").GetInt32();
            foreach (var failClosed in new[] { false, true })
            {
                var errors = new List<string>();
                var warnings = new List<string>();
                var clock = new MovableClock();
                var core = new Core<string>(
                    new MiddlewareOptions<string>
                    {
                        Client = Uncached(Answering(status, body, headers)),
                        BlockCondition = [new Condition { ["is_vpn"] = true }],
                        FailClosed = failClosed,
                        OnError = errors.Add,
                        OnWarn = warnings.Add,
                    },
                    address => address,
                    clock);

                for (var i = 0; i < 5; i++)
                {
                    var lookup = await core.EvaluateAsync("146.70.116.130");
                    Assert.Equal(failClosed, lookup!.Blocked);
                    Assert.Null(lookup.Result);
                }

                if (c.GetProperty("log").ValueKind == JsonValueKind.Null)
                {
                    Assert.True(errors.Count == 0 && warnings.Count == 0, name);
                    continue;
                }
                var log = c.GetProperty("log");
                var (told, silent) = log.GetProperty("level").GetString() == "error"
                    ? (errors, warnings)
                    : (warnings, errors);
                Assert.True(told.Count == 1 && silent.Count == 0, $"{name}: {errors.Count} errors, {warnings.Count} warnings");
                Assert.Contains($"failed with {log.GetProperty("names").GetString()}", told[0]);
                Assert.Contains(failClosed ? "refused, as FailClosed asks" : "passes with nothing attached", told[0]);
                foreach (var member in c.GetProperty("body").EnumerateObject())
                {
                    Assert.DoesNotContain(member.Value.GetString()!, told[0]);
                }
                Assert.DoesNotContain("146.70.116.130", told[0]);

                clock.UtcNow += TimeSpan.FromSeconds(log.GetProperty("atMostPerSeconds").GetInt32() - 1);
                await core.EvaluateAsync("146.70.116.130");
                Assert.Single(told);
                clock.UtcNow += TimeSpan.FromSeconds(1);
                await core.EvaluateAsync("146.70.116.130");
                Assert.Equal(2, told.Count);
            }
        }
    }

    // A spent quota, a refused key and a passing failure each keep a minute of their own.
    [Fact]
    public async Task ThreeKindsOfFailureInOneMinuteAreThreeLines()
    {
        var status = 429;
        var handler = new StubHandler(request =>
        {
            if (status == 0)
            {
                throw new HttpRequestException("no route to host");
            }
            return StubHandler.Json(new Route("""{"error":"refused"}""", status));
        });
        var errors = new List<string>();
        var warnings = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Uncached(handler),
                OnError = errors.Add,
                OnWarn = warnings.Add,
            },
            address => address,
            new MovableClock());

        foreach (var next in new[] { 429, 401, 0, 429, 403, 500 })
        {
            status = next;
            await core.EvaluateAsync("146.70.116.130");
        }

        Assert.Equal(2, errors.Count);
        Assert.Contains("quota_exceeded", errors[0]);
        Assert.Contains("unauthorized", errors[1]);
        Assert.Contains("lookup failed with network", Assert.Single(warnings));
    }

    [Fact]
    public void AMiddlewareWithNoKeySaysSoOnceWhenBuilt()
    {
        var c = Middleware.GetProperty("noKey");
        foreach (var key in c.GetProperty("keys").EnumerateArray())
        {
            var warnings = new List<string>();
            _ = new Core<string>(
                new MiddlewareOptions<string> { ApiKey = key.GetString(), OnWarn = warnings.Add }, ip => ip);

            var warning = Assert.Single(warnings);
            Assert.Contains(c.GetProperty("names").GetString()!, warning);
            Assert.Contains("ApiKey", warning);
            Assert.Contains("https://app.vpndetection.io", warning);
            Assert.Contains("block condition may never match", warning);
        }

        var quiet = new List<string>();
        _ = new Core<string>(new MiddlewareOptions<string> { ApiKey = "a-key", OnWarn = quiet.Add }, ip => ip);
        _ = new Core<string>(
            new MiddlewareOptions<string> { Client = new VpnDetectionClient(), OnWarn = quiet.Add }, ip => ip);
        Assert.Empty(quiet);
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

    // The answer of a plan with vpn but not its confidence, and location but not its city.
    private static Core<string> LowerPlan(
        Condition condition,
        List<string>? warnings = null,
        MiddlewareOptions<string>.MissingField onMissing = MiddlewareOptions<string>.MissingField.Warn)
    {
        const string Body = """
            {"ip":"45.83.91.1","is_vpn":true,"is_relay":false,"is_tor":false,"relay":{},"tor":{},
             "vpn":{"provider":"mullvad","last_seen":"2026-09-02"},
             "location":{"continent":"EU","continent_name":"Europe","country":"AT","country_name":"Austria",
              "timezone":"Europe/Vienna","currency_code":"EUR","currency_name":"Euro","currency_symbol":"E",
              "flag_emoji":"AT","flag_unicode":"U+1F1E6 U+1F1F9"},
             "asn":{"asn":9009,"name":"M247","domain":"m247global.com","prefix":"45.83.91.0/24",
              "country":"US","rpki_status":"valid"}}
            """;
        return new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Uncached(Answering(200, Body)),
                BlockCondition = [condition],
                OnMissingField = onMissing,
                OnWarn = message => warnings?.Add(message),
            },
            ip => ip);
    }

    private static Condition Under(string member, string name, object? value)
        => new() { [member] = new Condition { [name] = value } };

    [Fact]
    public async Task AMemberTheAnswerLeftOutOfAnObjectIsReportedByItsPath()
    {
        var gaps = new Dictionary<string, Condition>
        {
            ["vpn.confidence"] = Under("vpn", "confidence", new[] { "high", "medium" }),
            ["location.city"] = Under("location", "city", "Vienna"),
            ["asn.type"] = Under("asn", "type", "hosting"),
        };

        foreach (var (path, condition) in gaps)
        {
            var warnings = new List<string>();
            var lookup = await LowerPlan(condition, warnings).EvaluateAsync("45.83.91.1");

            Assert.False(lookup!.Blocked, path);
            Assert.Contains($"names {path},", Assert.Single(warnings));
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => LowerPlan(condition, onMissing: MiddlewareOptions<string>.MissingField.Throw)
                    .EvaluateAsync("45.83.91.1"));
        }
    }

    // A number, a string or a flag holds no members, so a nested condition inside one never matches.
    [Fact]
    public async Task ANestedConditionInsideAScalarMemberIsReportedByItsPath()
    {
        var nested = new Dictionary<string, Condition>
        {
            ["asn.asn.gtee"] = Under("asn", "asn", new Condition { ["gtee"] = 5 }),
            ["ip.foo"] = Under("ip", "foo", "x"),
            ["is_vpn.foo"] = Under("is_vpn", "foo", true),
        };

        foreach (var (path, condition) in nested)
        {
            var warnings = new List<string>();
            var lookup = await LowerPlan(condition, warnings).EvaluateAsync("45.83.91.1");

            Assert.False(lookup!.Blocked, path);
            Assert.Contains($"names {path},", Assert.Single(warnings));
        }
    }

    [Fact]
    public async Task ABoundWrittenAsAPlainMapIsRefusedWhenTheMiddlewareIsBuilt()
    {
        object[] written =
        [
            new Dictionary<string, object?> { ["gte"] = 5 },
            new Dictionary<string, object?> { ["gt"] = 5 },
            new Dictionary<string, int> { ["lte"] = 5 },
            new Dictionary<string, int> { ["lt"] = 5 },
            new Condition { ["gte"] = 1, ["lt"] = 100 },
        ];
        foreach (var bound in written)
        {
            var refused = Assert.Throws<ArgumentException>(() => LowerPlan(Under("asn", "asn", bound)));
            Assert.Contains("block condition asn.asn has a bound written as a plain map", refused.Message);
            Assert.Contains("Bound.Gte", refused.Message);
        }

        // One alternative of an any-of, in a second condition of the list, is walked too.
        IReadOnlyList<Condition> inAnyOf =
        [
            new() { ["is_vpn"] = true },
            Under("web", "port", new object[] { 80, new Dictionary<string, object?> { ["gte"] = 8000 } }),
        ];
        var nested = Assert.Throws<ArgumentException>(() => Condition.Validate(inAnyOf));
        Assert.Contains("block condition web.port has a bound", nested.Message);

        var lookup = await LowerPlan(Under("asn", "asn", Bound.Gte(5))).EvaluateAsync("45.83.91.1");
        Assert.True(lookup!.Blocked);
    }

    // Half a body and then a reset, which .NET raises as the socket's plain IOException.
    [Fact]
    public async Task AConnectionResetWhileTheBodyIsReadIsARetriedNetworkError()
    {
        using var origin = new TcpListener(IPAddress.Loopback, 0);
        origin.Start();
        var connections = 0;
        var cancel = TestContext.Current.CancellationToken;
        var serving = Task.Run(
            async () =>
            {
                while (true)
                {
                    using var socket = await origin.AcceptSocketAsync(cancel);
                    Interlocked.Increment(ref connections);
                    var request = new byte[8192];
                    var got = 0;
                    while (!Encoding.ASCII.GetString(request, 0, got).Contains("\r\n\r\n", StringComparison.Ordinal))
                    {
                        got += await socket.ReceiveAsync(request.AsMemory(got), SocketFlags.None, cancel);
                    }
                    await socket.SendAsync(
                        Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                            + "Content-Length: 100\r\n\r\n{\"ip\":\"45.83.91.1\","),
                        SocketFlags.None, cancel);
                    await Task.Delay(200, cancel);
                    socket.LingerState = new LingerOption(true, 0);
                }
            }, cancel);
        using var client = new VpnDetectionClient(new VpnDetectionClientOptions
        {
            BaseUrl = $"http://127.0.0.1:{((IPEndPoint)origin.LocalEndpoint).Port}",
            CacheEnabled = false,
            Retries = 1,
        });

        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync("45.83.91.1"));
        Assert.Equal(ErrorKind.Network, error.Kind);
        Assert.Equal(2, connections);

        var core = new Core<string>(
            new MiddlewareOptions<string> { Client = client, OnWarn = _ => { } }, ip => ip);
        var lookup = await core.EvaluateAsync("45.83.91.1");
        Assert.False(lookup!.Blocked);
        Assert.Equal(ErrorKind.Network, lookup.Error!.Kind);
    }

    // .NET's parser takes each of these for an address. They are none, so the client refuses them.
    [Theory]
    [InlineData("9009")]
    [InlineData("10.1")]
    [InlineData("10.0.1")]
    [InlineData("010.0.0.1")]
    [InlineData("10.0.0.01")]
    public async Task TextThatIsNoAddressIsRefusedWithNothingSent(string text)
    {
        var handler = StubHandler.Lookups(new Dictionary<string, Route>());
        using var client = Uncached(handler);

        Assert.False(client.IsBogon(text));
        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(text));

        Assert.Equal(ErrorKind.BadRequest, error.Kind);
        Assert.Empty(handler.Calls);
    }

    // The trimmer keeps the whole library for an app published with PublishTrimmed.
    [Fact]
    public void ThePackageCarriesItsOwnTrimmerDescriptor()
    {
        var assembly = typeof(VpnDetectionClient).Assembly;
        using var stream = assembly.GetManifestResourceStream("ILLink.Descriptors.xml");

        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        Assert.Contains("<assembly fullname=\"VPNDetection\" preserve=\"all\"", reader.ReadToEnd());
    }
}

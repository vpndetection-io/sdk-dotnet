using System.Text.Json;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

// The middleware half of the shared conformance corpus, plus the .NET-specific parts of it.
//
// The corpus is language-neutral JSON, so a bound arrives as an object with gte/gt/lte/lt keys and
// an any-of as an array. Rebuilding them into the .NET types here is what keeps the corpus
// readable by twelve languages instead of carrying one language's spelling.
public class MiddlewareTests
{
    private const string PublicIp = "45.83.91.1";
    private static readonly JsonElement Middleware = Corpus.Data.GetProperty("middleware");

    /// <summary>The least a framework can offer, so the core is exercised without one.</summary>
    private sealed record Req(Dictionary<string, string> Headers, string Ip)
    {
        internal static Req Of(string ip = "127.0.0.1", Dictionary<string, string>? headers = null)
            => new(headers ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), ip);
    }

    private static readonly Selectors<Req> Select = new(request => new RequestView(
        name => request.Headers.TryGetValue(name, out var value) ? value : null,
        () => request.Ip));

    private static Core<Req> CoreFor(MiddlewareOptions<Req> options)
        => new(options, Select.Default);

    private static VpnDetectionClient Serving(string ip, string body, int status = 200)
        => Stub.Client(StubHandler.Lookups(Stub.Route(ip, body, status)),
            new VpnDetectionClientOptions { CacheEnabled = false, Retries = 0 });

    [Fact]
    public async Task AConditionCanNameTheBogonFlag()
    {
        using var client = Serving(PublicIp, Stub.LookupBody(PublicIp));
        var conditions = new[] { new Condition { ["is_bogon"] = true } };
        var local = await client.LookupAsync("127.0.0.1");

        Assert.True(Condition.Matches(conditions, local));
        Assert.Empty(Condition.MissingMembers(conditions, local));
        Assert.False(Condition.Matches(conditions, await client.LookupAsync(PublicIp)));
    }

    [Fact]
    public async Task CorpusConditions()
    {
        // Every case runs before anything is asserted, so a red run names each case it failed.
        var failures = new List<string>();
        foreach (var c in Middleware.GetProperty("conditions").EnumerateArray())
        {
            var why = $"{c.GetProperty("name").GetString()}: {c.GetProperty("why").GetString()}";
            var result = await ResultFor(c);
            var conditions = ToConditions(c.GetProperty("condition"));

            bool blocked = c.GetProperty("expect").GetProperty("blocked").GetBoolean();
            if (Condition.Matches(conditions, result) != blocked)
            {
                failures.Add($"{why} (want blocked={blocked})");
            }

            var missing = Condition.MissingMembers(conditions, result).OrderBy(m => m).ToList();
            var want = c.GetProperty("expect").GetProperty("missing").EnumerateArray()
                .Select(m => m.GetString()!).OrderBy(m => m).ToList();
            if (!want.SequenceEqual(missing))
            {
                failures.Add($"{why} (got missing {string.Join(",", missing)})");
            }
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    // A condition is written in the shape of a result, so it reaches every member an answer serves:
    // each new flag and detail, the web rows, the company, abuse contact and hostname, matched and
    // never reported missing.
    [Theory]
    [InlineData("paid-carrier-ssh-smtp-bittorrent", """{"is_carrier":true}""")]
    [InlineData("paid-carrier-ssh-smtp-bittorrent", """{"carrier":{"mcc":"310"}}""")]
    [InlineData("paid-carrier-ssh-smtp-bittorrent", """{"ssh":{"port":{"gte":22}}}""")]
    [InlineData("paid-carrier-ssh-smtp-bittorrent", """{"is_smtp":true,"smtp":{"port":25}}""")]
    [InlineData("paid-carrier-ssh-smtp-bittorrent", """{"bittorrent":{"verified":true}}""")]
    [InlineData("paid-carrier-ssh-smtp-bittorrent", """{"company":{"name":"t-mobile usa, inc."}}""")]
    [InlineData("paid-carrier-ssh-smtp-bittorrent", """{"abuse":{"email":"abuse@t-mobile.com"}}""")]
    [InlineData("paid-anycast-web-dns-resolver", """{"is_anycast":true,"is_web":true}""")]
    [InlineData("paid-anycast-web-dns-resolver", """{"dns_resolver":{"port":53}}""")]
    [InlineData("paid-satellite", """{"is_satellite":true}""")]
    [InlineData("free-anycast-hostname", """{"hostname":["dns.google","one.one.one.one"]}""")]
    [InlineData("paid-verified-bot", """{"is_bot":true}""")]
    [InlineData("paid-verified-bot", """{"bot":{"verified":true,"provider":"google"}}""")]
    [InlineData("max-full-shape", """{"is_ispproxy":true}""")]
    [InlineData("max-full-shape", """{"ispproxy":{"confidence":"medium"}}""")]
    [InlineData("max-full-shape", """{"ispproxy":{"provider":"brightdata","first_seen":"2026-08-11"}}""")]
    public async Task AConditionReachesEveryMemberAnAnswerServes(string corpusCase, string condition)
    {
        var c = Corpus.Data.GetProperty("lookup").EnumerateArray()
            .Single(one => one.GetProperty("name").GetString() == corpusCase);
        var body = c.GetProperty("body");
        var ip = body.GetProperty("ip").GetString()!;
        var result = await Serving(ip, body.GetRawText()).LookupAsync(ip);
        var conditions = ToConditions(JsonDocument.Parse(condition).RootElement);

        Assert.Empty(Condition.MissingMembers(conditions, result));
        Assert.True(Condition.Matches(conditions, result), $"{corpusCase}: {condition}");
    }

    // Every comparison with NaN is false, so Gte(NaN) held for every answer and blocked them all.
    [Fact]
    public void ABoundWithANaNLimitIsRefusedWhenBuilt()
    {
        Func<Bound>[] builds =
        {
            () => Bound.Gte(double.NaN),
            () => Bound.Gt(double.NaN),
            () => Bound.Lte(double.NaN),
            () => Bound.Lt(double.NaN),
            () => Bound.Gte(1).AndGte(double.NaN),
            () => Bound.Gte(1).AndGt(double.NaN),
            () => Bound.Gte(1).AndLte(double.NaN),
            () => Bound.Gte(1).AndLt(double.NaN),
        };

        foreach (var build in builds)
        {
            var refused = Assert.Throws<ArgumentException>(build);
            Assert.Contains("NaN", refused.Message);
        }
        Assert.True(Bound.Gte(double.NegativeInfinity).AndLt(double.PositiveInfinity).Matches(5));
    }

    [Fact]
    public void CorpusRefusesAConditionThatConstrainsNothing()
    {
        foreach (var c in Middleware.GetProperty("invalidConditions").EnumerateArray())
        {
            var why = $"{c.GetProperty("name").GetString()}: {c.GetProperty("why").GetString()}";
            var error = Assert.Throws<ArgumentException>(
                () => Condition.Validate(ToConditions(c.GetProperty("condition"))));
            Assert.Contains("constrains nothing", error.Message);
        }
    }

    // A condition on the bot flag, a paid plan's, under an answer that carries it: a crawler's
    // public address is refused and another visitor's is not, and a private address answered
    // locally carries the flag false, so a strict core neither blocks it nor reports the member
    // missing.
    [Fact]
    public async Task ABotConditionMatchesFromAPublicPeerAndAPrivateAddressCarriesTheFlag()
    {
        const string Crawler = "66.249.66.1";
        var handler = StubHandler.Lookups(new Dictionary<string, Route>
        {
            [Crawler] = new Route($$"""{"ip":"{{Crawler}}","is_vpn":false,"is_bot":true}""", 200),
            [PublicIp] = new Route($$"""{"ip":"{{PublicIp}}","is_vpn":false,"is_bot":false}""", 200),
        });
        var client = Stub.Client(handler, new VpnDetectionClientOptions { CacheEnabled = false, Retries = 0 });
        var conditions = new[] { new Condition { ["is_bot"] = true } };
        string? peer = null;
        var core = CoreFor(new MiddlewareOptions<Req>
        {
            Client = client,
            IpSelector = _ => peer!,
            BlockCondition = conditions,
            OnMissingField = MiddlewareOptions<Req>.MissingField.Throw,
        });

        peer = Crawler;
        var crawler = await core.EvaluateAsync(Req.Of());
        Assert.True(crawler!.Blocked);
        Assert.True(crawler.Result!.IsBot);

        peer = PublicIp;
        var visitor = await core.EvaluateAsync(Req.Of());
        Assert.False(visitor!.Blocked);
        Assert.False(visitor.Result!.IsBot);

        var calls = handler.Calls.Count;
        var bogon = await client.LookupAsync("10.0.0.7");
        Assert.False(bogon.IsBot);
        Assert.False(Condition.Matches(conditions, bogon));
        Assert.Empty(Condition.MissingMembers(conditions, bogon));
        Assert.Equal(calls, handler.Calls.Count);
    }

    [Fact]
    public async Task EnrichesWithoutBlockingWhenNoConditionIsConfigured()
    {
        var core = CoreFor(new MiddlewareOptions<Req>
        {
            Client = Serving(PublicIp, Stub.LookupBody(PublicIp, isVpn: true)),
            IpSelector = _ => PublicIp,
        });

        var lookup = await core.EvaluateAsync(Req.Of());

        Assert.NotNull(lookup);
        Assert.False(lookup!.Blocked);
        Assert.True(lookup.Result!.IsVpn);
        Assert.Equal(PublicIp, lookup.Ip);
    }

    [Fact]
    public async Task SkipClaimsTheRequest()
    {
        var core = CoreFor(new MiddlewareOptions<Req>
        {
            Client = Serving(PublicIp, Stub.LookupBody(PublicIp)),
            Skip = _ => true,
        });

        Assert.Null(await core.EvaluateAsync(Req.Of()));
    }

    [Fact]
    public async Task FailsOpenOnALookupErrorAndClosedOnlyWhenAsked()
    {
        var failing = Serving(PublicIp, """{"error":"boom"}""", 500);
        var opened = CoreFor(new MiddlewareOptions<Req>
        {
            Client = failing,
            IpSelector = _ => PublicIp,
            BlockCondition = new[] { new Condition { ["is_vpn"] = true } },
        });

        var lookup = await opened.EvaluateAsync(Req.Of());
        Assert.False(lookup!.Blocked);
        Assert.NotNull(lookup.Error);
        Assert.Null(lookup.Result);

        var closed = CoreFor(new MiddlewareOptions<Req>
        {
            Client = failing,
            IpSelector = _ => PublicIp,
            BlockCondition = new[] { new Condition { ["is_vpn"] = true } },
            FailClosed = true,
        });
        Assert.True((await closed.EvaluateAsync(Req.Of()))!.Blocked);
    }

    [Fact]
    public async Task APrivateClientAddressWarnsOnceAndNeverReachesTheNetwork()
    {
        var handler = StubHandler.Lookups(Stub.Route(PublicIp, Stub.LookupBody(PublicIp)));
        var warnings = new List<string>();
        var core = CoreFor(new MiddlewareOptions<Req>
        {
            Client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 0 }),
            BlockCondition = new[] { new Condition { ["is_vpn"] = true } },
            OnWarn = warnings.Add,
        });

        for (var i = 0; i < 2; i++)
        {
            var lookup = await core.EvaluateAsync(Req.Of("10.0.0.7"));
            Assert.False(lookup!.Blocked);
            Assert.True(lookup.Result!.IsBogon);
        }

        Assert.Empty(handler.Calls);
        Assert.Single(warnings);
        Assert.Contains("not a public address", warnings[0]);
    }

    // A header a visitor writes can name a new private address on every request, so the warning is
    // said once for its kind rather than once an address.
    [Fact]
    public async Task ThePrivateAddressWarningIsSaidOnceWhateverTheAddress()
    {
        var corpus = Middleware.GetProperty("bogonWarning");
        var ips = corpus.GetProperty("ips").EnumerateArray().Select(e => e.GetString()!).ToList();
        var handler = StubHandler.Lookups(Stub.Route(PublicIp, Stub.LookupBody(PublicIp)));
        var warnings = new List<string>();
        var core = CoreFor(new MiddlewareOptions<Req>
        {
            Client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 0 }),
            IpSelector = Select.Header("CF-Connecting-IP"),
            BlockCondition = new[] { new Condition { ["is_hosting"] = true } },
            OnWarn = warnings.Add,
        });
        static Req From(string ip) => Req.Of(headers: new() { ["CF-Connecting-IP"] = ip });

        foreach (var ip in ips)
        {
            var lookup = await core.EvaluateAsync(From(ip));
            Assert.True(lookup!.Result!.IsBogon, ip);
        }

        Assert.Equal(corpus.GetProperty("warnings").GetInt32(), warnings.Count);
        Assert.Contains($"as {ips[0]}, which is not a public address", warnings[0]);
        Assert.Empty(handler.Calls);

        // A warning of another kind is still said.
        await core.EvaluateAsync(From(PublicIp));
        Assert.Equal(corpus.GetProperty("warnings").GetInt32() + 1, warnings.Count);
        Assert.Contains("is_hosting", warnings[^1]);
    }

    // Any text may follow a zone's %, and a visitor can write the header it is in.
    [Theory]
    [InlineData("fe80::1%\u001b[2J forged log text", "fe80::1%\u001b[2J forged log text", "fe80::1")]
    [InlineData("[fe80::1%\u001b[2J forged log text]:443", "fe80::1%\u001b[2J forged log text", "fe80::1")]
    [InlineData("::ffff:10.0.0.1%\u001b[2J forged log text", "::ffff:10.0.0.1%\u001b[2J forged log text",
        "::ffff:10.0.0.1")]
    public async Task ThePrivateAddressWarningNamesTheAddressWithoutItsZone(string zoned, string read, string named)
    {
        var handler = StubHandler.Lookups(Stub.Route(PublicIp, Stub.LookupBody(PublicIp)));
        var warnings = new List<string>();
        var core = CoreFor(new MiddlewareOptions<Req>
        {
            Client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 0 }),
            IpSelector = Select.Header("CF-Connecting-IP"),
            OnWarn = warnings.Add,
        });

        var lookup = await core.EvaluateAsync(Req.Of(headers: new() { ["CF-Connecting-IP"] = zoned }));

        var warning = Assert.Single(warnings);
        Assert.Contains($"as {named}, which is not a public address", warning, StringComparison.Ordinal);
        Assert.DoesNotContain("forged", warning, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", warning, StringComparison.Ordinal);
        // The answer keeps the text as read: as passed, less any brackets and port.
        Assert.Equal(read, lookup!.Result!.Ip);
        Assert.Empty(handler.Calls);
    }

    [Fact]
    public async Task AMissingMemberWarnsOnceOrThrowsOnRequest()
    {
        var free = Serving(PublicIp, Stub.LookupBody(PublicIp, isVpn: true));
        var warnings = new List<string>();
        var warned = CoreFor(new MiddlewareOptions<Req>
        {
            Client = free,
            IpSelector = _ => PublicIp,
            BlockCondition = new[] { new Condition { ["is_hosting"] = true } },
            OnWarn = warnings.Add,
        });

        await warned.EvaluateAsync(Req.Of());
        await warned.EvaluateAsync(Req.Of());
        Assert.Single(warnings);
        Assert.Contains("is_hosting", warnings[0]);

        var strict = CoreFor(new MiddlewareOptions<Req>
        {
            Client = free,
            IpSelector = _ => PublicIp,
            BlockCondition = new[] { new Condition { ["is_hosting"] = true } },
            OnMissingField = MiddlewareOptions<Req>.MissingField.Throw,
        });
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => strict.EvaluateAsync(Req.Of()));
    }

    [Fact]
    public void SelectorsReadWhatTheySayTheyRead()
    {
        var chained = Req.Of("10.0.0.1", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Forwarded-For"] = "203.0.113.9, 70.41.3.18, 150.172.238.178",
        });

        Assert.Equal("10.0.0.1", Select.Default(chained));
        Assert.Equal("203.0.113.9", Select.ForwardedFor()(chained));
        Assert.Equal("150.172.238.178", Select.ForwardedFor(1)(chained));
        Assert.Equal("70.41.3.18", Select.ForwardedFor(2)(chained));
        Assert.Equal("10.0.0.1", Select.Header("CF-Connecting-IP")(chained));

        var cloudflared = Req.Of("10.0.0.1", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["CF-Connecting-IP"] = "198.51.100.4",
        });
        Assert.Equal("198.51.100.4", Select.Header("CF-Connecting-IP")(cloudflared));
        Assert.Equal("10.0.0.1", Select.ForwardedFor()(Req.Of("10.0.0.1")));
    }

    [Fact]
    public async Task AnUnresolvableAddressWarnsAndDoesNotBlock()
    {
        var warnings = new List<string>();
        var core = new Core<Req>(
            new MiddlewareOptions<Req>
            {
                ApiKey = "a-key",
                BlockCondition = new[] { new Condition { ["is_vpn"] = true } },
                OnWarn = warnings.Add,
            },
            _ => null);

        var lookup = await core.EvaluateAsync(Req.Of());
        Assert.False(lookup!.Blocked);
        Assert.NotNull(lookup.Error);
        Assert.Contains("could not resolve a client address", warnings[0]);
    }

    private static async Task<Result> ResultFor(JsonElement c)
    {
        if (c.TryGetProperty("bogon", out var bogon))
        {
            // Answered locally, so this needs no transport and pins the synthesized shape rather
            // than a fixture's idea of it.
            var client = Stub.Client(StubHandler.Lookups(new Dictionary<string, Route>()));
            return await client.LookupAsync(bogon.GetString()!);
        }
        var body = c.GetProperty("body");
        var ip = body.GetProperty("ip").GetString()!;
        return await Serving(ip, body.GetRawText()).LookupAsync(ip);
    }

    private static readonly HashSet<string> BoundKeys = new() { "gte", "gt", "lte", "lt" };

    private static IReadOnlyList<Condition> ToConditions(JsonElement raw)
    {
        if (raw.ValueKind == JsonValueKind.Array)
        {
            return raw.EnumerateArray().Select(ToCondition).ToList();
        }
        return new[] { ToCondition(raw) };
    }

    private static Condition ToCondition(JsonElement raw)
    {
        var condition = new Condition();
        foreach (var property in raw.EnumerateObject())
        {
            condition[property.Name] = ToValue(property.Value);
        }
        return condition;
    }

    private static object? ToValue(JsonElement raw) => raw.ValueKind switch
    {
        JsonValueKind.Array => raw.EnumerateArray().Select(ToValue).ToList(),
        JsonValueKind.Object => IsBound(raw) ? ToBound(raw) : ToCondition(raw),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Number => raw.GetDouble(),
        JsonValueKind.Null => null,
        _ => raw.GetString(),
    };

    private static Bound ToBound(JsonElement raw)
    {
        Bound? bound = null;
        foreach (var property in raw.EnumerateObject())
        {
            var value = property.Value.GetDouble();
            bound = property.Name switch
            {
                "gte" => bound is null ? Bound.Gte(value) : bound.AndGte(value),
                "gt" => bound is null ? Bound.Gt(value) : bound.AndGt(value),
                "lte" => bound is null ? Bound.Lte(value) : bound.AndLte(value),
                _ => bound is null ? Bound.Lt(value) : bound.AndLt(value),
            };
        }
        return bound!;
    }

    private static bool IsBound(JsonElement raw)
        => raw.EnumerateObject().Any() && raw.EnumerateObject().All(p => BoundKeys.Contains(p.Name));
}

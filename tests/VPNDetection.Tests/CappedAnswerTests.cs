using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;

using Microsoft.Extensions.Internal;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// An answer carrying <c>cap_reached</c> true is raised as <see cref="ErrorKind.QuotaExceeded"/>,
/// never returned: the address lookup, <c>MyIpAsync</c> with a key and every batch entry, fresh or
/// from the cache, with the basics as the error's <see cref="VpnDetectionException.Result"/>.
/// </summary>
public class CappedAnswerTests
{
    private const string Ip = "146.70.116.130";

    private const string Message =
        "the organization's lookups with every field are used; this answer has the basics";

    private static string Capped(string ip = Ip) => $$"""
        {"ip":"{{ip}}","is_relay":false,"is_tor":false,"relay":{},"tor":{},
         "location":{"continent":"EU","continent_name":"Europe","country":"AT","country_name":"Austria","timezone":"Europe/Vienna","currency_code":"EUR","currency_name":"Euro","currency_symbol":"€","flag_emoji":"🇦🇹","flag_unicode":"U+1F1E6 U+1F1F9"},
         "asn":{"asn":9009,"name":"M247 Europe SRL","domain":"m247global.com","prefix":"146.70.116.0/24","country":"US","rpki_status":"valid"},
         "cap_reached":true}
        """;

    private static void AssertCapped(VpnDetectionException error, string ip = Ip)
    {
        Assert.Equal(ErrorKind.QuotaExceeded, error.Kind);
        Assert.False(error.Retryable);
        Assert.Equal(200, error.StatusCode);
        Assert.Equal(Message, error.Message);
        Assert.Null(error.RetryAfter);
        var basics = error.Result ?? throw new Xunit.Sdk.XunitException("the error carries no result");
        Assert.Equal(ip, basics.Ip);
        Assert.True(basics.CapReached);
        Assert.Null(basics.IsVpn);
        Assert.Null(basics.Asn!.Type);
        Assert.Equal("AT", basics.Location!.Country);
    }

    [Fact]
    public async Task ACappedLookupIsRaisedWithTheBasicsAndSentOnceWhateverTheRetries()
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Capped()));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 3 });

        var error = await Assert.ThrowsAsync<CappedAnswerException>(() => client.LookupAsync(Ip));

        AssertCapped(error);
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task ACappedLookupRaisesAgainFromTheCacheWithoutARequest()
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Capped()));
        using var client = Stub.Client(handler);

        for (var i = 0; i < 3; i++)
        {
            AssertCapped(await Assert.ThrowsAsync<CappedAnswerException>(() => client.LookupAsync(Ip)));
        }

        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task ACappedMyIpIsRaisedAndANeverCachedAnswerIsAskedForEachTime()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route(Capped())));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k" });

        AssertCapped(await Assert.ThrowsAsync<CappedAnswerException>(() => client.MyIpAsync()));
        AssertCapped(await Assert.ThrowsAsync<CappedAnswerException>(() => client.MyIpAsync()));

        Assert.Equal(2, handler.Calls.Count);
    }

    [Fact]
    public async Task AnAnswerWithCapReachedFalseOrNoFlagIsReturned()
    {
        var handler = StubHandler.Lookups(new Dictionary<string, Route>
        {
            ["8.8.8.8"] = new Route("""{"ip":"8.8.8.8","is_vpn":false,"cap_reached":false}"""),
            ["1.1.1.1"] = new Route("""{"ip":"1.1.1.1","is_vpn":true}"""),
        });
        using var client = Stub.Client(handler);

        Assert.False((await client.LookupAsync("8.8.8.8")).CapReached);
        Assert.Null((await client.LookupAsync("1.1.1.1")).CapReached);
        Assert.False((await client.LookupAsync("10.0.0.1")).IsVpn);
    }

    // Each waiter of one request gets the raise, never a returned answer.
    [Fact]
    public async Task EveryConcurrentWaiterOfACappedAnswerRaises()
    {
        var origin = new CappedGate();
        using var client = Stub.Client(origin);

        var lookups = Enumerable.Range(0, 5).Select(_ => client.LookupAsync(Ip)).ToArray();
        await origin.ArrivedAsync();
        origin.Release();
        foreach (var lookup in lookups)
        {
            AssertCapped(await Assert.ThrowsAsync<CappedAnswerException>(() => lookup));
        }

        Assert.Equal(1, origin.Requests);
    }

    [Fact]
    public async Task ACappedEntryIsThatEntrysErrorAndTheBatchReturns()
    {
        var c = Corpus.Case("batch", "a-capped-entry-is-that-entrys-error");
        var handler = StubHandler.Lookups(Served(c));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 3 });

        var got = await client.LookupBatchAsync(Strings(c, "input"));

        var expect = c.GetProperty("expect");
        Assert.Equal(Strings(expect, "keys"), got.Keys.ToArray());
        Assert.Equal(expect.GetProperty("httpRequests").GetInt32(), handler.Calls.Count);
        var errorKeys = Strings(expect, "errorKeys");
        foreach (var ip in Strings(expect, "keys"))
        {
            if (!errorKeys.Contains(ip))
            {
                Assert.True(got[ip].IsSuccess, $"{ip} is answered");
                Assert.False(got[ip].Result!.CapReached ?? false);
                continue;
            }
            var error = got[ip].Error ?? throw new Xunit.Sdk.XunitException($"{ip} carries its error");
            Assert.Null(got[ip].Result);
            Assert.Equal(expect.GetProperty("errorKinds").GetProperty(ip).GetString(), ConformanceTests.Wire(error.Kind));
            Assert.Equal(expect.GetProperty("errorRetryable").GetProperty(ip).GetBoolean(), error.Retryable);
            Assert.Equal(expect.GetProperty("errorStatus").GetProperty(ip).GetInt32(), error.StatusCode);
            Assert.Equal(expect.GetProperty("errorResultIp").GetProperty(ip).GetString(), error.Result?.Ip);
            AssertCapped(error, ip);
        }
    }

    [Fact]
    public async Task ACappedAnswerRaisesAgainFromTheCacheForALookupAndABatchEntry()
    {
        var c = Corpus.Case("batch", "a-capped-answer-raises-again-from-cache");
        var expect = c.GetProperty("expect");
        var handler = StubHandler.Lookups(Served(c));
        using var client = Stub.Client(handler);
        var ip = Strings(c, "input")[0];

        for (var i = 0; i < c.GetProperty("repeat").GetInt32(); i++)
        {
            var error = await Assert.ThrowsAsync<CappedAnswerException>(() => client.LookupAsync(ip));
            Assert.Equal(expect.GetProperty("errorKinds").GetProperty(ip).GetString(), ConformanceTests.Wire(error.Kind));
            AssertCapped(error, ip);
        }
        var entry = (await client.LookupBatchAsync([ip]))[ip];

        Assert.True(expect.GetProperty("everyCallRaises").GetBoolean());
        AssertCapped(entry.Error ?? throw new Xunit.Sdk.XunitException("the cached entry raised"), ip);
        Assert.Equal(expect.GetProperty("httpRequests").GetInt32(), handler.Calls.Count);
    }

    [Fact]
    public async Task ACappedBatchEntrySharedWithALookupInFlightRaisesForBoth()
    {
        var origin = new CappedGate();
        using var client = Stub.Client(origin);

        var batch = client.LookupBatchAsync([Ip, "1.1.1.1"]);
        await origin.ArrivedAsync();
        var lookup = client.LookupAsync(Ip);
        origin.Release();
        var got = await batch;

        AssertCapped(await Assert.ThrowsAsync<CappedAnswerException>(() => lookup));
        AssertCapped(got[Ip].Error!);
        Assert.Equal(1, origin.Requests);
    }

    private static Dictionary<string, Route> Served(JsonElement batchCase)
        => batchCase.GetProperty("served").EnumerateObject()
            .ToDictionary(entry => entry.Name, entry => new Route(entry.Value.GetRawText()));

    private static string[] Strings(JsonElement parent, string name)
        => parent.GetProperty(name).EnumerateArray().Select(v => v.GetString()!).ToArray();

    // The shape of the answers, which a re-pin or a refactor must not move back.
    [Fact]
    public void IsVpnAndTheAsTypeAreNullable()
    {
        var nullability = new NullabilityInfoContext();
        Assert.Equal(typeof(bool?), typeof(Result).GetProperty("IsVpn")!.PropertyType);
        Assert.Equal(typeof(bool?), typeof(LookupResponse).GetProperty("IsVpn")!.PropertyType);
        Assert.Equal(NullabilityState.Nullable, nullability.Create(typeof(Asn).GetProperty("Type")!).ReadState);
    }

    [Fact]
    public void TrialExpiredIsGoneFromTheResultAndTheWireAnswer()
    {
        Assert.Null(typeof(Result).GetProperty("TrialExpired"));
        Assert.Null(typeof(LookupResponse).GetProperty("TrialExpired"));
    }

    [Fact]
    public void VpnMethodIsGoneFromTheDetail()
    {
        Assert.Null(typeof(VpnDetail).GetProperty("Method"));
    }

    [Fact]
    public async Task AVpnDetailsMethodIsNoTypedMemberAndDoesNotFailTheAnswer()
    {
        const string body = """{"ip":"9.9.9.9","is_vpn":true,"vpn":{"provider":"mullvad","confidence":"high","method":"scan"}}""";
        using var client = Stub.Client(StubHandler.Lookups(Stub.Route("9.9.9.9", body)));

        var result = await client.LookupAsync("9.9.9.9");

        Assert.Equal("high", result.Vpn!.Confidence);
        Assert.Equal("mullvad", result.Vpn.Provider);
    }

    // The middleware half: a capped lookup is a failed lookup.
    private static Core<string> CoreFor(
        string body, Action<string> onError, bool failClosed = false, ISystemClock? clock = null,
        IReadOnlyList<Condition>? block = null)
        => new(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(
                    StubHandler.Lookups(Stub.Route(Ip, body)), new VpnDetectionClientOptions { CacheEnabled = false }),
                BlockCondition = block ?? [new Condition { ["is_vpn"] = true }],
                FailClosed = failClosed,
                OnError = onError,
                OnWarn = _ => { },
            },
            request => request,
            clock);

    [Fact]
    public async Task AMiddlewareFailsOpenOnACappedLookupWithNothingAttachedAndNoConditionRun()
    {
        var logged = new List<string>();
        // The basics satisfy this condition, so a block would show it had been evaluated.
        var core = CoreFor(Capped(), logged.Add, block: [new Condition { ["location"] = new Condition { ["country"] = "AT" } }]);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.False(lookup!.Blocked);
        Assert.Null(lookup.Result);
        Assert.Equal(ErrorKind.QuotaExceeded, lookup.Error!.Kind);
    }

    [Fact]
    public async Task AFailClosedMiddlewareRefusesACappedLookupAsAnyFailedOne()
    {
        var core = CoreFor(Capped(), _ => { }, failClosed: true);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.True(lookup!.Blocked);
        Assert.Null(lookup.Result);
        Assert.Equal(ErrorKind.QuotaExceeded, lookup.Error!.Kind);
    }

    [Fact]
    public async Task ACappedLookupIsLoggedAtErrorLevelNamingQuotaExceededOnceAMinute()
    {
        var logged = new List<string>();
        var clock = new MovableClock();
        var core = CoreFor(Capped(), logged.Add, clock: clock);

        for (var i = 0; i < 5; i++)
        {
            await core.EvaluateAsync(Ip);
        }
        Assert.Single(logged);
        Assert.Contains("quota_exceeded", logged[0]);

        clock.UtcNow += TimeSpan.FromSeconds(59);
        await core.EvaluateAsync(Ip);
        Assert.Single(logged);

        clock.UtcNow += TimeSpan.FromSeconds(1);
        await core.EvaluateAsync(Ip);
        await core.EvaluateAsync(Ip);
        Assert.Equal(2, logged.Count);
        Assert.Contains("quota_exceeded", logged[1]);
    }

    [Fact]
    public async Task EachMiddlewareLogsItsOwnMinute()
    {
        var first = new List<string>();
        var second = new List<string>();
        var clock = new MovableClock();

        await CoreFor(Capped(), first.Add, clock: clock).EvaluateAsync(Ip);
        await CoreFor(Capped(), second.Add, clock: clock).EvaluateAsync(Ip);

        Assert.Single(first);
        Assert.Single(second);
    }

    [Fact]
    public async Task AnUncappedRequestLogsNothingAndAFailureThatIsNotQuotaExceededNeitherDoes()
    {
        var logged = new List<string>();
        var full = CoreFor($$"""{"ip":"{{Ip}}","is_vpn":true,"cap_reached":false}""", logged.Add);
        var failing = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(
                    new StubHandler(_ => StubHandler.Json(new Route("""{"error":"boom"}""", 500))),
                    new VpnDetectionClientOptions { Retries = 0 }),
                BlockCondition = [new Condition { ["is_vpn"] = true }],
                OnError = logged.Add,
            },
            request => request);

        var answered = await full.EvaluateAsync(Ip);
        var failed = await failing.EvaluateAsync(Ip);

        Assert.True(answered!.Blocked);
        Assert.NotNull(answered.Result);
        Assert.False(failed!.Blocked);
        Assert.Empty(logged);
    }

    [Fact]
    public async Task TheCorpusCappedCaseHoldsThroughTheCore()
    {
        var capped = Corpus.Data.GetProperty("middleware").GetProperty("capped");
        var body = capped.GetProperty("body").GetRawText();
        var ip = capped.GetProperty("body").GetProperty("ip").GetString()!;
        var expect = capped.GetProperty("expect");
        var condition = new Condition();
        foreach (var term in capped.GetProperty("condition").EnumerateObject())
        {
            condition[term.Name] = term.Value.GetBoolean();
        }
        var logged = new List<string>();
        var closed = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(StubHandler.Lookups(Stub.Route(ip, body)), new VpnDetectionClientOptions { CacheEnabled = false }),
                BlockCondition = [condition],
                FailClosed = true,
                OnError = logged.Add,
            },
            request => request);
        var open = CoreFor(body, logged.Add, block: [condition]);

        var passed = await open.EvaluateAsync(ip);
        var refused = await closed.EvaluateAsync(ip);

        Assert.Equal(expect.GetProperty("failOpen").GetProperty("passes").GetBoolean(), !passed!.Blocked);
        Assert.Equal(!expect.GetProperty("failOpen").GetProperty("attached").GetBoolean(), passed.Result is null);
        Assert.Equal(expect.GetProperty("failClosed").GetProperty("passes").GetBoolean(), !refused!.Blocked);
        Assert.Equal(expect.GetProperty("log").GetProperty("names").GetString(), "quota_exceeded");
        Assert.Equal(2, logged.Count);
        Assert.All(logged, line => Assert.Contains(expect.GetProperty("log").GetProperty("names").GetString()!, line));
    }

    private sealed class MovableClock : ISystemClock
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 11, 29, 0, 0, 0, TimeSpan.Zero);
    }

    // Holds each request until released, answering a capped lookup or, for a batch, one capped entry
    // beside an answered one, so waiters that overlap are known to.
    private sealed class CappedGate : HttpMessageHandler
    {
        private readonly TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly SemaphoreSlim arrived = new(0);
        private int requests;

        internal int Requests => Volatile.Read(ref requests);

        internal void Release() => release.TrySetResult();

        internal async Task ArrivedAsync()
            => Assert.True(await arrived.WaitAsync(TimeSpan.FromSeconds(10)), "no request arrived");

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref requests);
            var ips = StubHandler.Ips(request);
            arrived.Release();
            await release.Task.WaitAsync(cancellationToken);
            if (ips.Count == 0)
            {
                return StubHandler.Json(new Route(Capped()));
            }
            var results = new JsonObject();
            foreach (var ip in ips)
            {
                results[ip] = ip == Ip
                    ? JsonNode.Parse(Capped())
                    : JsonNode.Parse($$"""{"ip":"{{ip}}","is_vpn":false,"cap_reached":false}""");
            }
            return StubHandler.Json(new Route(new JsonObject { ["results"] = results, ["errors"] = new JsonObject() }.ToJsonString()));
        }
    }
}

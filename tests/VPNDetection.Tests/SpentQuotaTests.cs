using System.Net.Http;
using System.Text.Json;

using Microsoft.Extensions.Internal;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// A key past its quota gets a 429 <c>quota_exceeded</c> with no <c>Retry-After</c> and no answer.
/// The middleware logs it as it logs a capped answer: at error level, naming <c>quota_exceeded</c>,
/// at most once a minute per middleware instance, the one limiter shared by both, and every other
/// behavior unchanged.
/// </summary>
public class SpentQuotaTests
{
    private const string Ip = "146.70.116.130";

    private const string Spent = """{"error":"this organization's quota is used until it resets"}""";

    private const string Capped = """
        {"ip":"146.70.116.130","is_relay":false,"is_tor":false,"relay":{},"tor":{},"cap_reached":true}
        """;

    private sealed class MovableClock : ISystemClock
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 5, 0, 0, 0, TimeSpan.Zero);
    }

    private static Core<string> CoreFor(
        HttpMessageHandler handler, List<string> logged, bool failClosed = false, ISystemClock? clock = null)
        => new(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(handler, new VpnDetectionClientOptions { CacheEnabled = false, Retries = 0 }),
                BlockCondition = [new Condition { ["is_vpn"] = true }],
                FailClosed = failClosed,
                OnError = logged.Add,
                OnWarn = _ => { },
            },
            request => request,
            clock);

    private static StubHandler Answering(int status, string body, IReadOnlyDictionary<string, string>? headers = null)
        => new(_ => StubHandler.Json(new Route(body, status, headers)));

    [Fact]
    public async Task ASpentQuotaIsLoggedAtErrorLevelNamingQuotaExceededOnceAMinute()
    {
        var logged = new List<string>();
        var clock = new MovableClock();
        var core = CoreFor(Answering(429, Spent), logged, clock: clock);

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
    public async Task ASpentQuotaWritesToConsoleErrorWhenNoOnErrorIsSet()
    {
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(Answering(429, Spent), new VpnDetectionClientOptions { Retries = 0 }),
                BlockCondition = [new Condition { ["is_vpn"] = true }],
            },
            request => request);
        var original = Console.Error;
        using var captured = new StringWriter();
        Console.SetError(captured);
        try
        {
            await core.EvaluateAsync(Ip);
        }
        finally
        {
            Console.SetError(original);
        }

        Assert.Contains("[vpndetection] error:", captured.ToString());
        Assert.Contains("quota_exceeded", captured.ToString());
    }

    // The capped answer's limiter, shared: a capped answer and a spent quota in one minute are one
    // line, whichever came first.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACappedAnswerAndASpentQuotaShareOneLimiter(bool cappedFirst)
    {
        var logged = new List<string>();
        var clock = new MovableClock();
        var served = 0;
        var handler = new StubHandler(_ =>
        {
            var capped = (Interlocked.Increment(ref served) % 2 == 1) == cappedFirst;
            return capped ? StubHandler.Json(new Route(Capped)) : StubHandler.Json(new Route(Spent, 429));
        });
        var core = CoreFor(handler, logged, clock: clock);

        for (var i = 0; i < 6; i++)
        {
            await core.EvaluateAsync(Ip);
        }
        Assert.Single(logged);

        clock.UtcNow += TimeSpan.FromSeconds(60);
        await core.EvaluateAsync(Ip);
        await core.EvaluateAsync(Ip);
        Assert.Equal(2, logged.Count);
    }

    [Fact]
    public async Task EachMiddlewareLogsItsOwnMinuteForASpentQuota()
    {
        var first = new List<string>();
        var second = new List<string>();
        var clock = new MovableClock();

        await CoreFor(Answering(429, Spent), first, clock: clock).EvaluateAsync(Ip);
        await CoreFor(Answering(429, Spent), second, clock: clock).EvaluateAsync(Ip);

        Assert.Single(first);
        Assert.Single(second);
    }

    [Fact]
    public async Task ASpentQuotaPassesWithNothingAttachedAndFailClosedRefusesIt()
    {
        var open = await CoreFor(Answering(429, Spent), []).EvaluateAsync(Ip);
        var closed = await CoreFor(Answering(429, Spent), [], failClosed: true).EvaluateAsync(Ip);

        Assert.False(open!.Blocked);
        Assert.Null(open.Result);
        Assert.Equal(ErrorKind.QuotaExceeded, open.Error!.Kind);
        Assert.True(closed!.Blocked);
        Assert.Null(closed.Result);
        Assert.Equal(ErrorKind.QuotaExceeded, closed.Error!.Kind);
    }

    public static TheoryData<int, string, string?> NotASpentQuota() => new()
    {
        { 500, """{"error":"boom"}""", null },
        { 503, """{"error":"busy"}""", "7" },
        { 429, """{"error":"slow down"}""", "5" },
        { 401, """{"error":"unknown key"}""", null },
        { 403, """{"error":"not from this address"}""", null },
        { 400, """{"error":"not a valid IP address"}""", null },
        { 200, "[]", null },
    };

    [Theory]
    [MemberData(nameof(NotASpentQuota))]
    public async Task AFailureThatIsNotAQuotaExceededWritesNoSuchLine(int status, string body, string? retryAfter)
    {
        var logged = new List<string>();
        var headers = retryAfter is null ? null : new Dictionary<string, string> { ["Retry-After"] = retryAfter };
        var core = CoreFor(Answering(status, body, headers), logged);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.NotNull(lookup!.Error);
        Assert.NotEqual(ErrorKind.QuotaExceeded, lookup.Error!.Kind);
        // A refused key has an error line of its own, which is not the quota's.
        Assert.DoesNotContain(logged, line => line.Contains("quota_exceeded", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ALookupThatNeverReachedTheAPIWritesNoSuchLine()
    {
        var logged = new List<string>();
        var core = CoreFor(new StubHandler(_ => throw new HttpRequestException("no route to host")), logged);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.Equal(ErrorKind.Network, lookup!.Error!.Kind);
        Assert.Empty(logged);
    }

    [Fact]
    public async Task AnAnsweredLookupLogsNothing()
    {
        var logged = new List<string>();
        var core = CoreFor(StubHandler.Lookups(Stub.Route(Ip, Stub.LookupBody(Ip, isVpn: true))), logged);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.True(lookup!.Blocked);
        Assert.Empty(logged);
    }

    [Fact]
    public async Task TheCorpusSpentQuotaCaseHoldsThroughTheCore()
    {
        var spent = Corpus.Data.GetProperty("middleware").GetProperty("quotaSpent");
        var status = spent.GetProperty("status").GetInt32();
        var headers = spent.GetProperty("headers").EnumerateObject()
            .ToDictionary(header => header.Name, header => header.Value.GetString()!);
        var body = spent.GetProperty("body").GetRawText();
        var expect = spent.GetProperty("expect");
        var condition = new Condition();
        foreach (var term in spent.GetProperty("condition").EnumerateObject())
        {
            condition[term.Name] = term.Value.GetBoolean();
        }
        var seconds = expect.GetProperty("log").GetProperty("atMostPerSeconds").GetInt32();
        var logged = new List<string>();
        var clock = new MovableClock();
        MiddlewareOptions<string> Options(bool failClosed) => new()
        {
            Client = Stub.Client(Answering(status, body, headers), new VpnDetectionClientOptions { CacheEnabled = false, Retries = 0 }),
            BlockCondition = [condition],
            FailClosed = failClosed,
            OnError = logged.Add,
        };
        var open = new Core<string>(Options(false), request => request, clock);
        var closed = new Core<string>(Options(true), request => request, new MovableClock());

        var passed = await open.EvaluateAsync(Ip);
        var refused = await closed.EvaluateAsync(Ip);

        Assert.Equal(expect.GetProperty("failOpen").GetProperty("passes").GetBoolean(), !passed!.Blocked);
        Assert.Equal(!expect.GetProperty("failOpen").GetProperty("attached").GetBoolean(), passed.Result is null);
        Assert.Equal(expect.GetProperty("failClosed").GetProperty("passes").GetBoolean(), !refused!.Blocked);
        Assert.Equal("error", expect.GetProperty("log").GetProperty("level").GetString());
        var names = expect.GetProperty("log").GetProperty("names").GetString()!;
        Assert.Equal(2, logged.Count);
        Assert.All(logged, line => Assert.Contains(names, line));

        // However many it refuses inside the window, the open core logged once; the window's end is the next.
        logged.Clear();
        for (var i = 0; i < 20; i++)
        {
            await open.EvaluateAsync(Ip);
        }
        Assert.Empty(logged);
        clock.UtcNow += TimeSpan.FromSeconds(seconds);
        await open.EvaluateAsync(Ip);
        Assert.Single(logged);
    }
}

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// An answer carrying <c>cap_reached</c> true raises <see cref="CappedAnswerException"/>, a
/// <see cref="VpnDetectionException"/> of kind <see cref="ErrorKind.QuotaExceeded"/>: a lookup,
/// <c>MyIpAsync</c> with a key, a batch entry's value and a cache hit, while every other
/// <c>quota_exceeded</c> stays the base error.
/// </summary>
public class CappedAnswerExceptionTests
{
    private const string Ip = "146.70.116.130";

    private const string Other = "1.1.1.1";

    private static string Capped(string ip = Ip) => $$"""
        {"ip":"{{ip}}","is_relay":false,"is_tor":false,"relay":{},"tor":{},
         "location":{"continent":"EU","continent_name":"Europe","country":"AT","country_name":"Austria","timezone":"Europe/Vienna","currency_code":"EUR","currency_name":"Euro","currency_symbol":"€","flag_emoji":"🇦🇹","flag_unicode":"U+1F1E6 U+1F1F9"},
         "asn":{"asn":9009,"name":"M247 Europe SRL","domain":"m247global.com","prefix":"146.70.116.0/24","country":"US","rpki_status":"valid"},
         "cap_reached":true}
        """;

    private static void AssertCapped(VpnDetectionException? error, string ip = Ip)
    {
        var capped = Assert.IsType<CappedAnswerException>(error);
        Assert.IsAssignableFrom<VpnDetectionException>(capped);
        Assert.Equal(ErrorKind.QuotaExceeded, capped.Kind);
        Assert.False(capped.Retryable);
        Assert.Equal(200, capped.StatusCode);
        Assert.Null(capped.RetryAfter);
        var basics = capped.Result ?? throw new Xunit.Sdk.XunitException("the error carries no result");
        Assert.Equal(ip, basics.Ip);
        Assert.True(basics.CapReached);
        Assert.Null(basics.IsVpn);
        Assert.Equal("AT", basics.Location!.Country);
    }

    // What the README's sample writes: a catch of the base error on its kind.
    private static async Task<VpnDetectionException> CaughtByTheBaseErrorAsync(Func<Task> call)
    {
        try
        {
            await call();
        }
        catch (VpnDetectionException e) when (e.Kind == ErrorKind.QuotaExceeded)
        {
            return e;
        }
        throw new Xunit.Sdk.XunitException("the call did not raise");
    }

    [Fact]
    public async Task ACappedLookupRaisesTheSubclassAndABaseCatchReadsIt()
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Capped()));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 3 });

        var error = await CaughtByTheBaseErrorAsync(() => client.LookupAsync(Ip));

        AssertCapped(error);
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task ACappedLookupIsCaughtAsTheSubclassToo()
    {
        using var client = Stub.Client(StubHandler.Lookups(Stub.Route(Ip, Capped())));

        var error = await Assert.ThrowsAsync<CappedAnswerException>(() => client.LookupAsync(Ip));

        AssertCapped(error);
    }

    [Fact]
    public async Task ACappedMyIpWithAKeyRaisesTheSubclass()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route(Capped())));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k" });

        AssertCapped(await CaughtByTheBaseErrorAsync(() => client.MyIpAsync()));
        AssertCapped(await Assert.ThrowsAsync<CappedAnswerException>(() => client.MyIpAsync()));

        Assert.Equal(2, handler.Calls.Count);
    }

    [Fact]
    public async Task ACappedBatchEntrysValueIsTheSubclassAndTheOthersAreAnswered()
    {
        var handler = StubHandler.Lookups(new Dictionary<string, Route>
        {
            [Ip] = new Route(Capped()),
            [Other] = new Route("""{"ip":"1.1.1.1","is_vpn":false,"cap_reached":false}"""),
        });
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 3 });

        var got = await client.LookupBatchAsync([Ip, Other]);

        Assert.Equal([Ip, Other], got.Keys.ToArray());
        Assert.True(got[Other].IsSuccess);
        Assert.Null(got[Ip].Result);
        AssertCapped(got[Ip].Error);
        var raised = Assert.Throws<CappedAnswerException>(() => got[Ip].GetResultOrThrow());
        Assert.Same(got[Ip].Error, raised);
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task ACacheHitRaisesTheSubclassAgainWithoutARequest()
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Capped()));
        using var client = Stub.Client(handler);

        for (var i = 0; i < 3; i++)
        {
            AssertCapped(await CaughtByTheBaseErrorAsync(() => client.LookupAsync(Ip)));
        }
        var entry = (await client.LookupBatchAsync([Ip]))[Ip];

        AssertCapped(entry.Error);
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task ASpentQuotaThatCameAs429IsTheBaseErrorAlone()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route("""{"error":"spent"}""", 429)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 0 });

        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(Ip));

        Assert.IsNotType<CappedAnswerException>(error);
        Assert.Equal(typeof(VpnDetectionException), error.GetType());
        Assert.Equal(ErrorKind.QuotaExceeded, error.Kind);
        Assert.Equal(429, error.StatusCode);
        Assert.Null(error.Result);
    }
}

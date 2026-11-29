using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// A <c>429</c> without <c>Retry-After</c> is a lookup with no key past its address's daily
/// allowance: a spent allowance that a free API key answers past, so it is sent once and reaches the
/// caller as <see cref="ErrorKind.QuotaExceeded"/> with the API's own message, never as a throttle.
/// </summary>
public class SpentDayTests
{
    private const string Message =
        "lookups without an API key are used up for today; a free key answers on: https://app.vpndetection.io/auth/signup";

    private static readonly string Body = $$"""{"error":"{{Message}}"}""";

    private static StubHandler Origin() => new(_ => StubHandler.Json(new Route(Body, 429)));

    [Fact]
    public async Task ALookupWithNoKeyPastItsDayIsSentOnceAndIsQuotaExceeded()
    {
        var handler = Origin();
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 3 });

        var failure = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync("8.8.8.8"));

        Assert.Equal(ErrorKind.QuotaExceeded, failure.Kind);
        Assert.False(failure.Retryable);
        Assert.Equal(429, failure.StatusCode);
        Assert.Equal(Message, failure.Message);
        Assert.Null(failure.RetryAfter);
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task ABatchWithNoKeyPastItsDayIsSentOnceAndEveryAddressIsQuotaExceeded()
    {
        var handler = Origin();
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 3 });

        var answers = await client.LookupBatchAsync(["8.8.8.8", "1.1.1.1"]);

        Assert.Single(handler.Calls);
        Assert.Equal(["8.8.8.8", "1.1.1.1"], answers.Keys.ToArray());
        foreach (var answer in answers.Values)
        {
            var failure = answer.Error ?? throw new Xunit.Sdk.XunitException("the address was answered");
            Assert.Equal(ErrorKind.QuotaExceeded, failure.Kind);
            Assert.False(failure.Retryable);
            Assert.Equal(Message, failure.Message);
        }
    }

    // The header is what separates a throttle from a spent allowance: the same body with it is
    // waited out and sent again.
    [Fact]
    public async Task TheSameAnswerWithRetryAfterIsARateLimitAndIsRetried()
    {
        var handler = new StubHandler(_ => StubHandler.Json(
            new Route(Body, 429, new Dictionary<string, string> { ["Retry-After"] = "0" })));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 1 });

        var failure = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync("8.8.8.8"));

        Assert.Equal(ErrorKind.RateLimited, failure.Kind);
        Assert.Equal(2, handler.Calls.Count);
    }
}

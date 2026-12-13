using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// The cache options are checked when the client is built. MemoryCache checks an entry's life only
/// when an answer is stored, so through 7.2.0 a TTL of zero or below, or <see cref="TimeSpan.MaxValue"/>,
/// built a client whose every lookup and batch threw <see cref="ArgumentOutOfRangeException"/> after
/// its request, and a TTL under a millisecond or a size of zero kept nothing.
/// </summary>
public class CacheOptionTests
{
    private const string Ip = "8.8.8.8";

    public static TheoryData<TimeSpan> RefusedTtls() => new()
    {
        TimeSpan.Zero,
        TimeSpan.FromSeconds(-1),
        TimeSpan.FromMilliseconds(-2),
        TimeSpan.FromTicks(1),
        TimeSpan.FromMilliseconds(1) - TimeSpan.FromTicks(1),
        TimeSpan.MinValue,
    };

    [Theory]
    [MemberData(nameof(RefusedTtls))]
    public void ATtlUnderAMillisecondIsRefusedWhenTheClientIsBuilt(TimeSpan ttl)
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Stub.LookupBody(Ip)));

        var error = Assert.Throws<ArgumentOutOfRangeException>(
            () => Stub.Client(handler, new VpnDetectionClientOptions { CacheTtl = ttl }));

        Assert.Equal(nameof(VpnDetectionClientOptions.CacheTtl), error.ParamName);
        Assert.Empty(handler.Calls);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(long.MinValue)]
    public void ASizeBelowOneIsRefusedNamingItself(long size)
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Stub.LookupBody(Ip)));

        var error = Assert.Throws<ArgumentOutOfRangeException>(
            () => Stub.Client(handler, new VpnDetectionClientOptions { CacheSize = size }));

        Assert.Equal(nameof(VpnDetectionClientOptions.CacheSize), error.ParamName);
    }

    [Fact]
    public async Task NeitherIsCheckedWithTheCacheOff()
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Stub.LookupBody(Ip)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions
        {
            CacheEnabled = false,
            CacheTtl = TimeSpan.Zero,
            CacheSize = 0,
        });

        await client.LookupAsync(Ip);
        await client.LookupAsync(Ip);

        Assert.Equal(2, handler.Calls.Count);
    }

    public static TheoryData<TimeSpan> KeptTtls() => new()
    {
        TimeSpan.FromMilliseconds(1),
        TimeSpan.FromHours(1),
        Timeout.InfiniteTimeSpan,
        TimeSpan.FromDays(36_501),
        TimeSpan.MaxValue,
    };

    [Theory]
    [MemberData(nameof(KeptTtls))]
    public async Task AnyOtherTtlAnswersAndKeepsTheAnswer(TimeSpan ttl)
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Stub.LookupBody(Ip)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { CacheTtl = ttl, CacheSize = 1 });

        var first = await client.LookupAsync(Ip);
        var batch = await client.LookupBatchAsync(new[] { Ip });

        Assert.Equal(Ip, first.Ip);
        Assert.Equal(Ip, batch[Ip].Result!.Ip);
        if (ttl >= TimeSpan.FromSeconds(1))
        {
            Assert.Single(handler.Calls);
        }
    }
}

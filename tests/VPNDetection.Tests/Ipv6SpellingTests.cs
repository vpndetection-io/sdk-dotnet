using System.Text.Json;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// One IPv6 address has many spellings (zero groups written out, padded or partly compressed, upper
/// case), and a forwarded-for header can carry any of them. The cache, the shared requests, a batch
/// and the <c>AllowBots</c> bound count the address once, under the text the corpus's
/// <c>carries</c> names, which the API answers as <c>ip</c> whatever it was sent.
/// </summary>
public class Ipv6SpellingTests
{
    private sealed record Group(string Carries, string[] Ips, string Why);

    private static IEnumerable<Group> Groups()
        => Corpus.Data.GetProperty("ipv6Spellings").EnumerateArray().Select(c => new Group(
            c.GetProperty("carries").GetString()!,
            c.GetProperty("ips").EnumerateArray().Select(ip => ip.GetString()!).ToArray(),
            c.GetProperty("why").GetString()!));

    // The addresses a lookup path asked for, in arrival order.
    private static string[] Asked(AgentOrigin origin)
        => origin.Seen.Where(seen => seen.Body is null)
            .Select(seen => Uri.UnescapeDataString(seen.Path.TrimStart('/'))).ToArray();

    private static void NoFailures(List<string> failures)
        => Assert.True(failures.Count == 0, string.Join("\n", failures));

    [Fact]
    public async Task EverySpellingOfAnAddressLooksUpAsOneRequest()
    {
        var failures = new List<string>();
        foreach (var group in Groups())
        {
            var origin = new AgentOrigin();
            using var client = Stub.Client(origin, new VpnDetectionClientOptions { Retries = 0 });

            foreach (var ip in group.Ips)
            {
                await client.LookupAsync(ip);
            }

            var asked = Asked(origin);
            if (!asked.SequenceEqual([group.Carries]))
            {
                failures.Add($"{group.Carries} ({group.Why}): {asked.Length} requests for {group.Ips.Length} "
                    + $"spellings, asking {string.Join(" ", asked)}");
            }
        }
        NoFailures(failures);
    }

    [Fact]
    public async Task SpellingsLookedUpAtOnceShareOneRequest()
    {
        var failures = new List<string>();
        foreach (var group in Groups())
        {
            var origin = new AgentOrigin { Gated = true };
            using var client = Stub.Client(origin, new VpnDetectionClientOptions { Retries = 0 });

            var lookups = group.Ips.Select(ip => client.LookupAsync(ip)).ToArray();
            await origin.ArrivedAsync(1);
            origin.Release();
            await Task.WhenAll(lookups);

            var asked = Asked(origin);
            if (!asked.SequenceEqual([group.Carries]))
            {
                failures.Add($"{group.Carries}: {asked.Length} requests for {group.Ips.Length} spellings");
            }
        }
        NoFailures(failures);
    }

    [Fact]
    public async Task ABatchOfSpellingsSendsTheAddressOnceAndAnswersEachSpelling()
    {
        var failures = new List<string>();
        foreach (var group in Groups())
        {
            var origin = new AgentOrigin();
            using var client = Stub.Client(origin, new VpnDetectionClientOptions { Retries = 0 });

            var got = await client.LookupBatchAsync(group.Ips);

            var sent = origin.Seen
                .SelectMany(seen => seen.Body?["ips"]?.AsArray().Select(n => n!.GetValue<string>()) ?? [])
                .ToArray();
            if (!sent.SequenceEqual([group.Carries]))
            {
                failures.Add($"{group.Carries}: the batch sent {string.Join(" ", sent)} "
                    + $"for {group.Ips.Length} spellings");
            }
            if (!got.Keys.SequenceEqual(group.Ips))
            {
                failures.Add($"{group.Carries}: the answer is keyed {string.Join(" ", got.Keys)}, "
                    + "want each spelling as passed");
            }
            foreach (var ip in group.Ips)
            {
                if (!got.TryGetValue(ip, out var answer) || answer.Result?.Ip != group.Carries)
                {
                    failures.Add($"{ip}: answered {answer?.Result?.Ip ?? "nothing"}, want {group.Carries}");
                }
            }
        }
        NoFailures(failures);
    }

    [Fact]
    public async Task ABatchNamesTheAgentUnderTheAddressItSends()
    {
        var failures = new List<string>();
        foreach (var group in Groups())
        {
            var origin = new AgentOrigin();
            using var client = Stub.Client(origin, new VpnDetectionClientOptions { Retries = 0 });
            var spelled = group.Ips[^1];

            var got = await client.LookupBatchAsync(
                group.Ips,
                new BatchOptions { UserAgents = new Dictionary<string, string> { [spelled] = "Googlebot" } });

            var named = origin.Seen.Select(seen => seen.Agents).OfType<Dictionary<string, string>>().ToArray();
            if (named.Length != 1 || !named[0].Keys.SequenceEqual([group.Carries]))
            {
                failures.Add(
                    $"{group.Carries}: user_agents keyed {string.Join(" ", named.SelectMany(n => n.Keys))}");
            }
            if (got[spelled].Result?.UserAgent?.Agent != "Googlebot")
            {
                failures.Add($"{spelled}: the answer carries no verdict for the agent named under it");
            }
        }
        NoFailures(failures);
    }

    [Fact]
    public async Task ABogonIsAnsweredLocallyWithTheAddressAsPassed()
    {
        const string Spelled = "FD00:0:0:0:0:0:0:1";
        var origin = new AgentOrigin();
        using var client = Stub.Client(origin, new VpnDetectionClientOptions { Retries = 0 });

        var result = await client.LookupAsync(Spelled);
        var batch = await client.LookupBatchAsync([Spelled]);

        Assert.Empty(origin.Seen);
        Assert.True(result.IsBogon);
        Assert.Equal(Spelled, result.Ip);
        Assert.Equal(Spelled, batch[Spelled].Result?.Ip);
    }

    [Fact]
    public async Task AZonedAddressIsSentAsItIsAndOtherTextNotAtAll()
    {
        const string Zoned = "2606:4700:4700:0:0:0:0:1111%eth0";
        var origin = new AgentOrigin();
        using var client = Stub.Client(origin, new VpnDetectionClientOptions { Retries = 0 });

        await client.LookupAsync(Zoned);
        foreach (var text in new[]
        {
            "[2606:4700:4700:0:0:0:0:1111]",
            "2606:4700:4700:0:0:0:0:1111/64",
            "2606:4700:4700:0:0:0:0:gggg",
        })
        {
            await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(text));
        }

        Assert.Equal([Zoned], Asked(origin));
    }

    private sealed record Req(string ForwardedFor);

    private static readonly Selectors<Req> Select = new(request => new RequestView(
        name => name == "X-Forwarded-For" ? request.ForwardedFor : null, () => "198.51.100.7"));

    [Fact]
    public async Task EverySpellingOfAnAddressSharesOneBoundOfFourAgents()
    {
        var failures = new List<string>();
        foreach (var group in Groups())
        {
            var origin = new AgentOrigin();
            var core = new Core<Req>(new MiddlewareOptions<Req>
            {
                Client = Stub.Client(origin, new VpnDetectionClientOptions { Retries = 0 }),
                BlockCondition = [new Condition { ["is_vpn"] = true }],
                AllowBots = true,
                OnMissingField = MiddlewareOptions<Req>.MissingField.Ignore,
                OnWarn = _ => { },
            }, Select.ForwardedFor());

            // An agent of its own for each spelling, so only the bound, never the cache, holds one back.
            for (var spelling = 0; spelling < group.Ips.Length; spelling++)
            {
                for (var n = 1; n <= 5; n++)
                {
                    await core.EvaluateAsync(
                        new Req(group.Ips[spelling]), $"Mozilla/5.0 (compatible; Examplebot/{spelling}.{n})");
                }
            }

            var sent = origin.Seen.Count(seen => seen.Agent is not null);
            if (sent != CrawlerAgents.MaxAgentsPerAddress)
            {
                failures.Add($"{group.Carries}: {sent} agents reached the origin from {group.Ips.Length} spellings, "
                    + $"want {CrawlerAgents.MaxAgentsPerAddress}");
            }
        }
        NoFailures(failures);
    }
}

using System.Reflection;
using System.Text.Json.Nodes;

using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Internal;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// <c>AllowBots</c> sends a crawler's <c>User-Agent</c> with its lookup, at most four an address, and
/// a request whose answer's verdict is <c>verified</c> is never refused, whatever its condition
/// matches. Every request but a bogon test's comes from a public peer, since a bogon is answered
/// locally and passes vacuously.
/// </summary>
public class AllowBotsTests
{
    private const string PublicIp = "45.83.91.1";
    private const string Peer = "66.249.66.1";
    private const string Googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    private const string Chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";

    private static string Crawler(int n) => $"Mozilla/5.0 (compatible; Examplebot/{n}.0)";

    private sealed record Req(string Ip);

    // Answers each peer as a VPN and a bot, with the verdict the test names for the agent that
    // arrived (`any` for an agent the table does not name), or no verdict at all when there is none
    // to give. `vouched` adds the operator's own word for the address, `bot.verified`. Records each
    // agent as it arrived.
    private sealed class Origin(Dictionary<string, string?> verdicts, string? any = null, bool vouched = false)
    {
        internal List<string?> Agents { get; } = new();

        internal StubHandler Handler() => new(request =>
        {
            var query = request.RequestUri!.GetComponents(UriComponents.Query | UriComponents.KeepDelimiter, UriFormat.UriEscaped);
            var agent = AgentOrigin.QueryValue(query, "user_agent");
            lock (Agents)
            {
                Agents.Add(agent);
            }
            var ip = Uri.UnescapeDataString(request.RequestUri!.AbsolutePath.Split('/').Last());
            var answer = new JsonObject { ["ip"] = ip, ["is_vpn"] = true, ["is_bot"] = true };
            if (vouched)
            {
                answer["bot"] = new JsonObject
                {
                    ["provider"] = "google",
                    ["provider_name"] = "Google",
                    ["agents"] = new JsonArray("Googlebot"),
                    ["categories"] = new JsonArray("search_engine"),
                    ["verified"] = true,
                    ["identity"] = "verified",
                    ["verified_by"] = "list",
                    ["confidence"] = "high",
                    ["first_seen"] = "2026-11-21",
                    ["last_seen"] = "2026-11-21",
                };
            }
            string? verdict = null;
            if (agent is not null && (verdicts.TryGetValue(agent, out verdict) ? verdict : any) is { } given)
            {
                answer["user_agent"] = new JsonObject { ["agent"] = "Googlebot", ["kind"] = "bot", ["verdict"] = given };
            }
            return StubHandler.Json(new Route(answer.ToJsonString()));
        });
    }

    private static Core<Req> CoreFor(Origin origin, bool allowBots, List<string>? warnings = null,
        MiddlewareOptions<Req>.MissingField onMissing = MiddlewareOptions<Req>.MissingField.Warn,
        IReadOnlyList<Condition>? condition = null, ISystemClock? clock = null)
        => new(new MiddlewareOptions<Req>
        {
            Client = Stub.Client(origin.Handler(), new VpnDetectionClientOptions { CacheEnabled = false, Retries = 0 }),
            BlockCondition = condition ?? [new Condition { ["is_vpn"] = true }],
            AllowBots = allowBots,
            OnMissingField = onMissing,
            OnWarn = message => warnings?.Add(message),
        }, request => request.Ip, clock);

    private static readonly IReadOnlyList<Condition> IsBot = [new Condition { ["is_bot"] = true }];

    private sealed class MovableClock : ISystemClock
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 11, 26, 0, 0, 0, TimeSpan.Zero);
    }

    [Fact]
    public async Task AVerifiedCrawlerPassesAConditionItMeetsWithTheRequestsOwnAgent()
    {
        var origin = new Origin(new() { [Googlebot] = "verified" });
        var core = CoreFor(origin, allowBots: true);

        var lookup = await core.EvaluateAsync(new Req(PublicIp), Googlebot);

        Assert.Equal(new string?[] { Googlebot }, origin.Agents);
        Assert.False(lookup!.Blocked);
        Assert.True(lookup.Result!.IsVpn);
        Assert.Equal(Verdict.Verified, lookup.Result.UserAgent?.Verdict);
    }

    [Theory]
    [InlineData("spoofed")]
    [InlineData("not_bot")]
    [InlineData("unverifiable")]
    public async Task AnyOtherVerdictIsRefused(string verdict)
    {
        var origin = new Origin(new() { [Googlebot] = verdict });
        var core = CoreFor(origin, allowBots: true);

        var lookup = await core.EvaluateAsync(new Req(PublicIp), Googlebot);

        Assert.Equal(new string?[] { Googlebot }, origin.Agents);
        Assert.True(lookup!.Blocked);
        Assert.Equal(verdict, lookup.Result!.UserAgent?.Verdict.Value);
    }

    [Fact]
    public async Task OffSendsNoAgentAndLetsNothingThrough()
    {
        var origin = new Origin(new() { [Googlebot] = "verified" });
        var core = CoreFor(origin, allowBots: false);

        var lookup = await core.EvaluateAsync(new Req(PublicIp), Googlebot);
        var plain = await core.EvaluateAsync(new Req(PublicIp));

        Assert.Equal(new string?[] { null, null }, origin.Agents);
        Assert.True(lookup!.Blocked);
        Assert.True(plain!.Blocked);
        Assert.Null(lookup.Result!.UserAgent);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task AnAbsentOrEmptyHeaderSendsNone(string? header)
    {
        var origin = new Origin(new() { [Googlebot] = "verified" });
        var warnings = new List<string>();
        var core = CoreFor(origin, allowBots: true, warnings);

        var lookup = await core.EvaluateAsync(new Req(PublicIp), header);

        Assert.Equal(new string?[] { null }, origin.Agents);
        Assert.True(lookup!.Blocked);
        Assert.Empty(warnings);
    }

    [Fact]
    public async Task AnAnswerWithoutAVerdictWarnsOnceOrThrowsAsOnMissingFieldSays()
    {
        var origin = new Origin(new());
        var warnings = new List<string>();
        var core = CoreFor(origin, allowBots: true, warnings);

        var first = await core.EvaluateAsync(new Req(PublicIp), Googlebot);
        await core.EvaluateAsync(new Req(PublicIp), Googlebot);

        Assert.True(first!.Blocked);
        Assert.Contains("user_agent", Assert.Single(warnings), StringComparison.Ordinal);

        var throwing = CoreFor(origin, allowBots: true, onMissing: MiddlewareOptions<Req>.MissingField.Throw);
        await Assert.ThrowsAsync<InvalidOperationException>(() => throwing.EvaluateAsync(new Req(PublicIp), Googlebot));

        var quiet = new List<string>();
        var ignoring = CoreFor(origin, allowBots: true, quiet, MiddlewareOptions<Req>.MissingField.Ignore);
        await ignoring.EvaluateAsync(new Req(PublicIp), Googlebot);
        Assert.Empty(quiet);
    }

    [Fact]
    public async Task AConditionOnTheVerdictRefusesAForgedCrawler()
    {
        const string forged = "Mozilla/5.0 (compatible; Googlebot/2.1; forged)";
        var origin = new Origin(new() { [forged] = "spoofed", [Googlebot] = "verified" });
        IReadOnlyList<Condition> condition = [new Condition { ["user_agent"] = new Condition { ["verdict"] = "spoofed" } }];
        var core = CoreFor(origin, allowBots: true, condition: condition);

        var forgery = await core.EvaluateAsync(new Req(PublicIp), forged);
        var real = await core.EvaluateAsync(new Req(PublicIp), Googlebot);

        Assert.True(forgery!.Blocked);
        Assert.False(real!.Blocked);
    }

    [Fact]
    public async Task OnlyAnAgentNamingACrawlerIsSentAsTheCorpusSays()
    {
        var corpus = Corpus.Data.GetProperty("crawlerAgents");
        var crawlers = corpus.GetProperty("crawlers").EnumerateArray().Select(e => e.GetString()!).ToList();
        var others = corpus.GetProperty("others").EnumerateArray().Select(e => e.GetString()!).ToList();
        Assert.NotEmpty(crawlers);
        Assert.NotEmpty(others);
        foreach (var agent in crawlers)
        {
            Assert.True(CrawlerAgents.NamesCrawler(agent), agent);
        }
        foreach (var agent in others)
        {
            Assert.False(CrawlerAgents.NamesCrawler(agent), agent);
        }
        foreach (var term in corpus.GetProperty("terms").EnumerateArray().Select(e => e.GetString()!))
        {
            Assert.True(CrawlerAgents.NamesCrawler($"x {term.ToUpperInvariant()} y"), term);
        }
        Assert.False(CrawlerAgents.NamesCrawler(null));
        Assert.False(CrawlerAgents.NamesCrawler(""));

        var origin = new Origin(new(), any: "not_bot");
        var lookup = await CoreFor(origin, allowBots: true, condition: IsBot).EvaluateAsync(new Req(Peer), Chrome);

        Assert.Equal(new string?[] { null }, origin.Agents);
        Assert.True(lookup!.Blocked);
    }

    [Fact]
    public async Task OneAddressIsLookedUpWithAtMostFourCrawlerAgentsAndNonePassesPastThem()
    {
        Assert.Equal(4, CrawlerAgents.MaxAgentsPerAddress);
        var origin = new Origin(new(), any: "verified");
        var core = CoreFor(origin, allowBots: true, condition: IsBot);

        for (var n = 1; n <= 4; n++)
        {
            Assert.False((await core.EvaluateAsync(new Req(Peer), Crawler(n)))!.Blocked, $"agent {n}");
        }
        var past = await core.EvaluateAsync(new Req(Peer), Crawler(5));
        Assert.True(past!.Blocked, "an agent past the bound is never let through as verified");
        Assert.Null(past.Result!.UserAgent);
        var known = await core.EvaluateAsync(new Req(Peer), Crawler(1));
        Assert.False(known!.Blocked, "a known agent is still sent");
        Assert.Equal(
            new string?[] { Crawler(1), Crawler(2), Crawler(3), Crawler(4), null, Crawler(1) }, origin.Agents);

        var other = await core.EvaluateAsync(new Req("66.249.66.2"), Crawler(5));
        Assert.False(other!.Blocked, "each address has its own bound");
        Assert.Equal(Crawler(5), origin.Agents[^1]);
    }

    [Fact]
    public async Task PastTheBoundAnAddressItsOperatorVouchesForStillPasses()
    {
        var origin = new Origin(new(), any: "verified", vouched: true);
        var core = CoreFor(origin, allowBots: true, condition: IsBot);

        for (var n = 1; n <= 5; n++)
        {
            Assert.False((await core.EvaluateAsync(new Req(Peer), Crawler(n)))!.Blocked, $"agent {n}");
        }
        Assert.Null(origin.Agents[^1]);
        var browser = await core.EvaluateAsync(new Req(Peer), Chrome);
        Assert.True(browser!.Blocked, "a browser on that address is judged as the condition says");
    }

    [Fact]
    public async Task AnAddressRemembersItsAgentsForAnHourFromTheFirstAndAddingOneDoesNotExtendIt()
    {
        var clock = new MovableClock();
        var origin = new Origin(new(), any: "verified");
        var core = CoreFor(origin, allowBots: true, condition: IsBot, clock: clock);

        await core.EvaluateAsync(new Req(Peer), Crawler(1));
        clock.UtcNow += TimeSpan.FromMinutes(40);
        for (var n = 2; n <= 4; n++)
        {
            await core.EvaluateAsync(new Req(Peer), Crawler(n));
        }
        clock.UtcNow += TimeSpan.FromMinutes(19);
        Assert.True((await core.EvaluateAsync(new Req(Peer), Crawler(5)))!.Blocked, "59 minutes in, the four still stand");
        Assert.Null(origin.Agents[^1]);

        clock.UtcNow += TimeSpan.FromMinutes(2);
        Assert.False((await core.EvaluateAsync(new Req(Peer), Crawler(5)))!.Blocked, "an hour past the first, the address starts over");
        Assert.Equal(Crawler(5), origin.Agents[^1]);
    }

    [Fact]
    public async Task AConditionOnTheVerdictIsNoPlanGapForARequestThatSentNoAgent()
    {
        IReadOnlyList<Condition> forged = [new Condition { ["user_agent"] = new Condition { ["verdict"] = "spoofed" } }];
        foreach (var header in new string?[] { Chrome, null })
        {
            var warnings = new List<string>();
            var origin = new Origin(new(), any: "spoofed");
            var core = CoreFor(origin, allowBots: true, warnings, MiddlewareOptions<Req>.MissingField.Throw, forged);

            var lookup = await core.EvaluateAsync(new Req(Peer), header);

            Assert.False(lookup!.Blocked, header ?? "no header");
            Assert.Equal(new string?[] { null }, origin.Agents);
            Assert.Empty(warnings);
        }

        var crawlers = new Origin(new(), any: "spoofed");
        var throwing = CoreFor(crawlers, allowBots: true, onMissing: MiddlewareOptions<Req>.MissingField.Throw, condition: forged);
        for (var n = 1; n <= 4; n++)
        {
            await throwing.EvaluateAsync(new Req(Peer), Crawler(n));
        }
        var past = await throwing.EvaluateAsync(new Req(Peer), Crawler(5));
        Assert.False(past!.Blocked, "past the bound, no gap either");
        Assert.Null(crawlers.Agents[^1]);

        var warned = new List<string>();
        var off = CoreFor(new Origin(new(), any: "spoofed"), allowBots: false, warned, condition: forged);
        await off.EvaluateAsync(new Req(Peer));
        Assert.Single(warned);
        Assert.Contains("user_agent", warned[0], StringComparison.Ordinal);
    }

    // A bogon peer, local development behind no proxy, is answered locally and carries no verdict,
    // and that is no plan gap: OnMissingField set to Throw used to answer a crawler's request there
    // with an exception. Every other test here comes from a public peer.
    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("10.0.0.1", true)]
    [InlineData("10.0.0.1", false)]
    [InlineData("::1", true)]
    [InlineData("::1", false)]
    public async Task ABogonPeerWithACrawlerAgentIsNoPlanGap(string peer, bool throws)
    {
        IReadOnlyList<Condition> forged = [new Condition { ["user_agent"] = new Condition { ["verdict"] = "spoofed" } }];
        var origin = new Origin(new(), any: "spoofed");
        var warnings = new List<string>();
        var onMissing = throws ? MiddlewareOptions<Req>.MissingField.Throw : MiddlewareOptions<Req>.MissingField.Warn;
        var core = CoreFor(origin, allowBots: true, warnings, onMissing, forged);

        var lookup = await core.EvaluateAsync(new Req(peer), Googlebot);

        Assert.NotNull(lookup);
        Assert.False(lookup.Blocked);
        Assert.NotNull(lookup.Result);
        Assert.True(lookup.Result.IsBogon);
        Assert.Empty(origin.Agents);
        Assert.DoesNotContain(warnings, message => message.Contains("does not include", StringComparison.Ordinal));
        Assert.Empty(Condition.MissingMembers(forged, lookup.Result));
    }

    // How many addresses the core holds agents for. The record is private, so it is read by name.
    private static int Remembered(Core<Req> core)
    {
        const BindingFlags Field = BindingFlags.NonPublic | BindingFlags.Instance;
        var record = typeof(Core<Req>).GetField("agents", Field)!.GetValue(core);
        return record is null ? 0 : ((MemoryCache)record.GetType().GetField("seen", Field)!.GetValue(record)!).Count;
    }

    // A selector can answer any text a visitor wrote into a header, so only a public address is
    // remembered, and only its lookup carries an agent.
    [Fact]
    public async Task OnlyAPublicAddressIsRememberedAndSendsAnAgent()
    {
        var origin = new Origin(new(), any: "verified");
        var core = CoreFor(origin, allowBots: true, condition: IsBot);
        var long8k = new string('z', 8192);
        string[] texts =
        [
            long8k,
            $"9.9.9.9 {long8k}",
            $"2606:4700:4700::1111%{long8k}",
            "2606:4700:4700::1111%eth0",
            "::ffff:8.8.8.8%eth0",
            "[2606:4700:4700::1111]443",
            "[8.8.8.8]:443",
            "9.9.9.9:443:1",
            "8.8.8",
            "0x08.8.8.8",
            "example.com",
            "10.0.0.1",
            "::1",
            "::ffff:10.0.0.1",
            "fe80::1%eth0",
        ];

        foreach (var text in texts)
        {
            await core.EvaluateAsync(new Req(text), Googlebot);
        }

        Assert.Equal(0, Remembered(core));
        Assert.All(origin.Agents, Assert.Null);
    }

    [Fact]
    public async Task AnotherTextForAnAddressEarnsNoFreshAgents()
    {
        var origin = new Origin(new(), any: "verified");
        var core = CoreFor(origin, allowBots: true, condition: IsBot);
        var n = 0;
        async Task Visit(params string[] texts)
        {
            foreach (var text in texts)
            {
                await core.EvaluateAsync(new Req(text), Crawler(++n));
            }
        }

        await Visit("2606:4700:4700::1111", "2606:4700:4700::1111", "2606:4700:4700::1111", "2606:4700:4700::1111");
        await Visit("2606:4700:4700::1111%eth1", "2606:4700:4700::1111%2", "[2606:4700:4700::1111]:443",
            "2606:4700:4700:0:0:0:0:1111");

        Assert.Equal(4, origin.Agents.Count(agent => agent is not null));
        Assert.Equal(1, Remembered(core));

        // An IPv4-mapped spelling spends the four of the IPv4 address it carries.
        await Visit("8.8.8.8", "::ffff:8.8.8.8", "::FFFF:808:808", "8.8.8.8", "::ffff:8.8.8.8");

        Assert.Equal(8, origin.Agents.Count(agent => agent is not null));
        Assert.Equal(2, Remembered(core));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATextThatIsNoAddressStillFailsItsLookupAsConfigured(bool failClosed)
    {
        var handler = StubHandler.Lookups(new Dictionary<string, Route>());
        var core = new Core<Req>(new MiddlewareOptions<Req>
        {
            Client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 0 }),
            AllowBots = true,
            FailClosed = failClosed,
        }, request => request.Ip);

        var lookup = await core.EvaluateAsync(new Req("9.9.9.9:443:1"), Googlebot);

        Assert.Equal(ErrorKind.BadRequest, lookup!.Error!.Kind);
        Assert.Null(lookup.Error.StatusCode);
        Assert.Equal(failClosed, lookup.Blocked);
        Assert.Empty(handler.Calls);
    }

    [Fact]
    public async Task OnlyAnAgentThatWasSentIsReportedWhenTheAnswerHasNoVerdict()
    {
        var origin = new Origin(new());
        var core = CoreFor(origin, allowBots: true, onMissing: MiddlewareOptions<Req>.MissingField.Throw, condition: IsBot);

        for (var n = 1; n <= 4; n++)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => core.EvaluateAsync(new Req(Peer), Crawler(n)));
        }
        var past = await core.EvaluateAsync(new Req(Peer), Crawler(5));

        Assert.Null(origin.Agents[^1]);
        Assert.True(past!.Blocked);
    }

    // An answer to a lookup sent without the agent carries no verdict, as on a plan that serves none,
    // so the lookup says which it was.
    [Fact]
    public async Task AnAgentPastTheBoundIsSaidToBeWithheldEvenFromAVouchedAddress()
    {
        foreach (var vouched in new[] { false, true })
        {
            var core = CoreFor(new Origin(new(), any: "verified", vouched: vouched), allowBots: true, condition: IsBot);

            var said = new List<bool>();
            foreach (var n in new[] { 1, 2, 3, 4, 5, 1 })
            {
                said.Add((await core.EvaluateAsync(new Req(Peer), Crawler(n)))!.AgentWithheld);
            }

            Assert.Equal(new[] { false, false, false, false, true, false }, said);
        }
    }

    [Fact]
    public async Task ANameCutOffTheAgentIsSaidToBeWithheldAndOneKeptIsNot()
    {
        var origin = new Origin(new(), any: "verified");
        var core = CoreFor(origin, allowBots: true, condition: IsBot);

        var cut = await core.EvaluateAsync(new Req(Peer), new string('a', 1100) + " Googlebot/2.1");
        Assert.True(cut!.AgentWithheld);
        Assert.True(cut.Blocked, "no verdict came back, so nothing lets it through");

        var across = await core.EvaluateAsync(new Req(Peer), new string('a', 1020) + " Googlebot/2.1");
        Assert.True(across!.AgentWithheld, "cut through the name");

        var kept = await core.EvaluateAsync(new Req(Peer), "Googlebot/2.1 " + new string('a', 1100));
        Assert.False(kept!.AgentWithheld, "cut, but its name is sent");

        Assert.Equal(new string?[] { null, null, "Googlebot/2.1 " + new string('a', 1010) }, origin.Agents);
    }

    // The whole agent is read for a name the cut dropped only so far, since a visitor chooses its
    // length, and one past that counts as naming a crawler.
    [Fact]
    public async Task AnAgentTooLongToBeReadForANameCountsAsNamingOne()
    {
        var origin = new Origin(new(), any: "verified");
        var core = CoreFor(origin, allowBots: true, condition: IsBot);

        var read = await core.EvaluateAsync(new Req(Peer), new string('a', 16 * 1024));
        Assert.False(read!.AgentWithheld);

        var unread = await core.EvaluateAsync(new Req(Peer), new string('a', 16 * 1024 + 1));
        Assert.True(unread!.AgentWithheld);
        Assert.True(unread.Blocked, "no verdict came back, so nothing lets it through");

        Assert.Equal(new string?[] { null, null }, origin.Agents);
    }

    [Fact]
    public async Task AFailedLookupStillSaysItsAgentWasWithheld()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route("""{"error":"down"}""", 500)));
        var core = new Core<Req>(
            new MiddlewareOptions<Req>
            {
                Client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 0 }),
                AllowBots = true,
                OnWarn = _ => { },
            },
            request => request.Ip);

        var lookup = await core.EvaluateAsync(new Req(Peer), new string('a', 1100) + " Googlebot/2.1");

        Assert.NotNull(lookup!.Error);
        Assert.True(lookup.AgentWithheld);
    }

    [Fact]
    public async Task NothingIsSaidToBeWithheldWhereThereWasNothingToSend()
    {
        var cut = new string('a', 1100) + " Googlebot/2.1";
        foreach (var (why, allowBots, ip, agent) in new (string, bool, string, string?)[]
        {
            ("a browser", true, Peer, Chrome),
            ("a long browser agent", true, Peer, Chrome + new string('a', 1100)),
            ("no agent", true, Peer, null),
            ("a private address, a cut name", true, "10.0.0.7", cut),
            ("a private address", true, "10.0.0.7", Crawler(1)),
            ("no address at all", true, "unknown", cut),
            ("allowBots off, a cut name", false, Peer, cut),
            ("allowBots off", false, Peer, Crawler(1)),
        })
        {
            var core = CoreFor(new Origin(new(), any: "verified"), allowBots, warnings: new());

            var lookup = await core.EvaluateAsync(new Req(ip), agent);

            Assert.False(lookup!.AgentWithheld, why);
        }
    }
}

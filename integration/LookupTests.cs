using System.Text.Json;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Integration;

// The published package looking addresses up against the staging API.
//
// Nothing here pins a field COUNT. The tiers are asserted as a RELATION, each one serving a
// superset of the tier below it, so a pricing change stays a pricing change instead of arriving as
// a red SDK build. What a served answer must satisfy on every tier: ip always, and is_vpn but on the
// basics of a key past its organization's full answers for the day, which say so with cap_reached
// true and are raised as quota_exceeded with the answer as its result; a present flag is a real
// boolean; a field a higher tier serves is ABSENT on a lower one rather than false;
// a populated detail object carries its documented keys; an empty one means its flag is false.
public class LookupTests
{
    [Fact]
    public async Task ALookupWithoutAKeyAnswersIpAndIsVpnAtTheLeast()
    {
        var fixture = await Staging.AnswerFor(Rung.Unauth);

        Assert.Equal(Staging.Probe, fixture.Raw.GetProperty("ip").GetString());
        Assert.True(fixture.Raw.GetProperty("is_vpn").ValueKind is JsonValueKind.True or JsonValueKind.False);
        Staging.AssertServedByTier(fixture);
    }

    // The AS's type is a paid plan's, so a keyless answer may or may not carry it: a type that is
    // there reads as served, and one the wire left out reads null.
    [Fact]
    public async Task ALookupWithoutAKeyReadsTheAsTypeWhetherTheAnswerCarriesItOrNot()
    {
        var fixture = await Staging.AnswerFor(Rung.Unauth);

        Assert.True(fixture.Raw.TryGetProperty("asn", out var asn), "the AS is on every plan");
        Assert.Equal(asn.GetProperty("asn").GetInt64(), fixture.Result.Asn!.Number);
        Assert.Equal(asn.GetProperty("name").GetString(), fixture.Result.Asn.Name);
        Assert.Equal(
            asn.TryGetProperty("type", out var served) ? served.GetString() : null,
            fixture.Result.Asn.Type);
    }

    [Theory]
    [InlineData("free")]
    [InlineData("starter")]
    [InlineData("scale")]
    [InlineData("max")]
    public async Task AKeyReachesTheWireAndItsAnswerKeepsItsShape(string tier)
    {
        var rung = Rung.All.Single(r => r.Tier == tier);
        rung.SkipUnlessKeyed();

        Staging.AssertServedByTier(await Staging.AnswerFor(rung));
    }

    [Fact]
    public async Task EachTierServesASupersetOfTheTierBelow()
    {
        Rung.SkipUnlessLadder();

        Fixture? below = null;
        foreach (var rung in Rung.Observable)
        {
            var fixture = await Staging.AnswerFor(rung);
            var fields = TierFields(fixture);
            Console.WriteLine($"{rung.Tier}: {fields.Count} fields");
            if (below is null)
            {
                below = fixture;
                continue;
            }
            var lower = TierFields(below);
            // A free key past its organization's full answers for the day gets the basics, which
            // lack the one member a keyless answer carries, is_vpn.
            var held = rung.Tier == "free" && Staging.Capped(fixture) ? new[] { "is_vpn" } : [];
            foreach (var field in lower.Where(field => !held.Contains(field)))
            {
                Assert.True(fields.Contains(field), $"{rung.Tier} drops {field}, which {below.Tier.Tier} serves");
            }
            // Without this a run in which every key resolved to the same plan would pass:
            // identical sets satisfy containment in both directions.
            if (rung.Widens)
            {
                Assert.True(
                    fields.Count > lower.Count,
                    $"{rung.Tier} answers {fields.Count} field(s) and {below.Tier.Tier} "
                    + $"answers {lower.Count}, so it is no wider");
            }
            if (rung.Tier != "free")
            {
                below = fixture;
            }
        }
    }

    // The fields a tier serves: cap_reached marks the answers to a key, and no other, so it is
    // not one.
    private static HashSet<string> TierFields(Fixture fixture)
        => fixture.ServedFields.Where(field => field != "cap_reached").ToHashSet();

    [Fact]
    public async Task AFreePlanKeysAnswerIsInFullOrRaisedAsTheBasicsAndSaysWhich()
    {
        Rung.Free.SkipUnlessKeyed();
        var fixture = await Staging.AnswerFor(Rung.Free);
        var raw = fixture.Raw;

        Assert.True(raw.TryGetProperty("cap_reached", out var capped), "a key's answer carries cap_reached");
        Assert.True(capped.ValueKind is JsonValueKind.True or JsonValueKind.False);
        // The organization's first answers of the UTC day have every field and the rest the basics:
        // which half a run sees depends on how many lookups the day has seen. is_vpn is on every
        // answer but the basics.
        Assert.Equal(capped.ValueKind == JsonValueKind.False, raw.TryGetProperty("is_hosting", out _));
        Assert.Equal(capped.ValueKind == JsonValueKind.False, raw.TryGetProperty("is_vpn", out _));
        if (capped.ValueKind == JsonValueKind.True)
        {
            var error = fixture.Raised ?? throw new Xunit.Sdk.XunitException("the basics were returned, not raised");
            Assert.Equal(ErrorKind.QuotaExceeded, error.Kind);
            Assert.False(error.Retryable);
            Assert.Equal(200, error.StatusCode);
            Assert.True(error.Result!.CapReached);
        }
        else
        {
            Assert.Null(fixture.Raised);
            Assert.False(fixture.Result.CapReached);
        }
    }

    // The basics have no is_vpn, and the client reads it null and keeps it among the members the
    // wire left out, so a condition on it is a plan gap and a false is never read for an answer.
    [Fact]
    public async Task AFreePlanKeysBasicsLeaveIsVpnOutAndReadItNull()
    {
        Rung.Free.SkipUnlessKeyed();
        var fixture = await Staging.AnswerFor(Rung.Free);
        Assert.SkipUnless(Staging.Capped(fixture), "this organization's full answers for the day are not used up");

        Assert.False(fixture.Raw.TryGetProperty("is_vpn", out _));
        Assert.Null(fixture.Result.IsVpn);
        Assert.Equal(
            new[] { "is_vpn" },
            Condition.MissingMembers(new[] { new Condition { ["is_vpn"] = true } }, fixture.Result));
    }

    [Fact]
    public async Task AFreePlanKeysBatchOfTwoIsRefusedAsABadRequestOnce()
    {
        Rung.Free.SkipUnlessKeyed();
        var (client, recorder) = Staging.ClientFor(Rung.Free);
        using (client)
        {
            var answers = await client.LookupBatchAsync(new[] { Staging.Probe, "8.8.8.8" });

            foreach (var ip in new[] { Staging.Probe, "8.8.8.8" })
            {
                var refused = answers[ip].Error;
                Assert.NotNull(refused);
                Assert.Equal(ErrorKind.BadRequest, refused.Kind);
                Assert.Equal(402, refused.StatusCode);
                Assert.False(refused.Retryable);
            }
            Assert.Equal(new[] { "/batch" }, recorder.Seen.Select(fact => fact.Path).ToArray());
        }
    }

    [Fact]
    public async Task AFreePlanKeysBatchOfOneIsAnswered()
    {
        Rung.Free.SkipUnlessKeyed();
        var (client, recorder) = Staging.ClientFor(Rung.Free);
        using (client)
        {
            var answers = await client.LookupBatchAsync(new[] { Staging.Probe });

            // Answered in full, or the basics raised as that entry's error with the answer as its result.
            var answer = answers[Staging.Probe];
            var served = recorder.JsonBody("/batch").GetProperty("results").GetProperty(Staging.Probe);
            Assert.True(
                served.TryGetProperty("cap_reached", out var capped)
                    && capped.ValueKind is JsonValueKind.True or JsonValueKind.False,
                "the answer carries cap_reached");
            if (capped.ValueKind == JsonValueKind.True)
            {
                var error = answer.Error ?? throw new Xunit.Sdk.XunitException("a capped entry is that entry's error");
                Assert.Equal(ErrorKind.QuotaExceeded, error.Kind);
                Assert.True(error.Result!.CapReached);
            }
            else
            {
                Assert.True(answer.IsSuccess, $"a free-plan key's batch of one failed: {answer.Error?.Message}");
            }
        }
    }

    [Fact]
    public async Task AFieldAHigherTierServesIsAbsentOnALowerOneNeverFalse()
    {
        Rung.SkipUnlessLadder();

        var open = Rung.Observable;
        var fixtures = new List<Fixture>();
        foreach (var rung in open)
        {
            fixtures.Add(await Staging.AnswerFor(rung));
        }

        // The positive half: a field the wire carried must have reached the result, which is what
        // makes a served `false` survive a mapper that copied on truthiness instead of presence.
        foreach (var fixture in fixtures)
        {
            foreach (var field in fixture.ServedFields.Where(Staging.IsModelled))
            {
                Assert.True(
                    Staging.ServedMember(fixture.Result, field) is not null,
                    $"{fixture.Tier.Tier} serves {field} and the client dropped it");
            }
        }

        for (var i = 0; i < fixtures.Count; i++)
        {
            var lower = fixtures[i];
            var higher = fixtures.Skip(i + 1).SelectMany(f => f.ServedFields).Distinct().Order();
            foreach (var field in higher)
            {
                if (lower.ServedFields.Contains(field) || !Staging.IsModelled(field))
                {
                    continue;
                }
                var value = Staging.ServedMember(lower.Result, field);
                Assert.True(
                    value is null,
                    $"{field} is not in the {lower.Tier.Tier} plan, so the result must not read as {value}");
            }
        }
    }

    [Fact]
    public async Task ABogonIsAnsweredWithoutTouchingTheNetwork()
    {
        using var client = new VpnDetectionClient(new VpnDetectionClientOptions
        {
            BaseUrl = Staging.BaseUrl,
            HttpClient = new HttpClient(new RefusingHandler()),
        });

        var result = await client.LookupAsync("10.0.0.1");

        Assert.True(result.IsBogon, "a private address must be answered locally");
        Assert.False(result.IsVpn, "a private address cannot be VPN infrastructure");
        Assert.True(Bogon.IsBogon("10.0.0.1"), "the standalone function must agree with the client");
        Assert.True(client.IsBogon("10.0.0.1"));
        // Computed rather than served, so it carries every field whatever the plan.
        foreach (var name in Staging.Members.Keys.Append("web"))
        {
            Assert.Equal(false, Staging.ServedMember(result, "is_" + name));
            Assert.NotNull(Staging.ServedMember(result, name));
        }
        foreach (var name in Staging.Objects.Keys.Append("hostname"))
        {
            Assert.NotNull(Staging.ServedMember(result, name));
        }
    }

    [Fact]
    public async Task ABatchWithoutAKeyIsRefusedOnceAndItsBogonStillAnswered()
    {
        var (client, recorder) = Staging.ClientFor(Rung.Unauth);
        using (client)
        {
            // Two addresses on the wire: a keyless batch of one is answered as its lookup.
            var answers = await client.LookupBatchAsync(new[] { Staging.Probe, "8.8.8.8", "10.0.0.1" });

            Assert.True(answers["10.0.0.1"].Result?.IsBogon, "10.0.0.1 was not answered locally");
            var refused = answers[Staging.Probe].Error;
            Assert.NotNull(refused);
            Assert.Equal(ErrorKind.Unauthorized, refused.Kind);
            Assert.Equal(401, refused.StatusCode);
            Assert.False(refused.Retryable);
            Assert.Equal(new[] { "/batch" }, recorder.Seen.Select(fact => fact.Path).ToArray());
        }
    }

    [Fact]
    public async Task ABatchCollapsesDuplicatesAndKeepsBogonsOffTheWire()
    {
        // A batch needs a paid plan, and starter is the cheapest.
        Rung.Paid.SkipUnlessKeyed();
        var (client, recorder) = Staging.ClientFor(Rung.Paid);
        using (client)
        {
            var answers = await client.LookupBatchAsync(
                new[] { Staging.Probe, "8.8.8.8", Staging.Probe, "10.0.0.1", "8.8.8.8" });

            Assert.Equal(3, answers.Count);
            // The two routable addresses go out together as one POST /batch. Distinct paths rather
            // than a call count, so a retry against a wobbling staging cannot read as a failure to
            // deduplicate.
            var asked = recorder.Seen.Select(fact => fact.Path).Distinct().ToArray();
            Assert.Equal(new[] { "/batch" }, asked);
            Assert.True(recorder.CarriedKey, "the paid key never reached the wire");
            Assert.True(answers["10.0.0.1"].Result?.IsBogon, "10.0.0.1 was not answered locally");
            foreach (var ip in new[] { Staging.Probe, "8.8.8.8" })
            {
                Assert.True(answers[ip].IsSuccess, $"{ip} failed: {answers[ip].Error?.Message}");
            }
        }
    }

    private sealed class RefusingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new HttpRequestException("the bogon path reached the network");
    }
}

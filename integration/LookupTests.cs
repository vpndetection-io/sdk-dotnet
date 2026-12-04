using System.Text.Json;

using Xunit;

namespace VPNDetection.Integration;

// The published package looking addresses up against the staging API.
//
// Nothing here pins a field COUNT. The tiers are asserted as a RELATION, each one serving a
// superset of the tier below it, so a pricing change stays a pricing change instead of arriving as
// a red SDK build. What a served answer must satisfy on every tier: ip and is_vpn always, bar an
// answer carrying cap_reached true (none is served today), which is raised as quota_exceeded with the
// answer as its result; a present flag is a real boolean; a field a higher tier serves is ABSENT on a
// lower one rather than false; a populated detail object carries its documented keys; an empty one
// means its flag is false.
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

    // The AS's type is a paid plan's, so an answer may or may not carry it: a type that is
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
            foreach (var field in lower)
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
            below = fixture;
        }
    }

    // The fields a tier serves: cap_reached marks the answers to a key, and no other, so it is
    // not one.
    private static HashSet<string> TierFields(Fixture fixture)
        => fixture.ServedFields.Where(field => field != "cap_reached").ToHashSet();

    // A free key's answer is the core answer, is_vpn included, and never a paid field. Its
    // organization's quota can be spent, which is a 429 raised as quota_exceeded and no answer at all.
    [Fact]
    public async Task AFreePlanKeysAnswerIsTheCoreAnswerAndNeverRaisedAsCapped()
    {
        Rung.Free.SkipUnlessKeyed();
        var fixture = await Staging.AnswerFor(Rung.Free);
        var raw = fixture.Raw;

        Assert.True(raw.GetProperty("is_vpn").ValueKind is JsonValueKind.True or JsonValueKind.False);
        Assert.Equal(raw.GetProperty("is_vpn").GetBoolean(), fixture.Result.IsVpn);
        Assert.False(raw.TryGetProperty("is_hosting", out _), "is_hosting is a paid field");
        Assert.False(raw.TryGetProperty("company", out _), "company is a paid field");
        Assert.Null(fixture.Result.IsHosting);
        Assert.Null(fixture.Raised);
        Assert.NotEqual(true, fixture.Result.CapReached);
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
        var (client, _) = Staging.ClientFor(Rung.Free);
        using (client)
        {
            var answers = await client.LookupBatchAsync(new[] { Staging.Probe });

            // Answered as its lookup would be, with the answer a free key gets.
            var answer = answers[Staging.Probe];
            Assert.True(answer.IsSuccess, $"a free-plan key's batch of one failed: {answer.Error?.Message}");
            Assert.NotEqual(true, answer.Result!.CapReached);
            Assert.Equal(Staging.Probe, answer.Result.Ip);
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

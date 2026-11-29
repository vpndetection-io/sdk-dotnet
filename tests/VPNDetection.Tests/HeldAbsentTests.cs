using System.Text.Json.Nodes;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// The AS's <c>type</c>, which the free plan's answer does not carry, and <c>is_vpn</c>, which a free
/// key's answer past its organization's full answers for the day does not: a lookup may lack either,
/// each keeps its non-optional public type until the next major so an absent one reads empty or
/// <c>false</c>, one that is there is read as served, and the middleware still sees the one the wire
/// left out as a plan gap.
/// </summary>
public class HeldAbsentTests
{
    private const string Ip = "146.70.116.130";

    private static readonly Condition[] TypeIsHosting =
        [new Condition { ["asn"] = new Condition { ["type"] = "hosting" } }];

    private static JsonObject Paid() => JsonNode.Parse(
        $$$"""{"ip":"{{{Ip}}}","is_vpn":true,"asn":{"asn":9009,"name":"M247 Europe SRL","domain":"m247global.com","type":"hosting","prefix":"146.70.116.0/24","country":"RO","rpki_status":"valid"}}""")!.AsObject();

    private static JsonObject FreePlan()
    {
        var body = Paid();
        Assert.True(body["asn"]!.AsObject().Remove("type"));
        return body;
    }

    // A free key's answer past its organization's full answers for the day: the basics, no is_vpn,
    // no AS type, and trial_expired true.
    private static JsonObject Basics()
    {
        var body = FreePlan();
        Assert.True(body.Remove("is_vpn"));
        body["trial_expired"] = true;
        return body;
    }

    private static readonly Condition[] IsVpnTrue = [new Condition { ["is_vpn"] = true }];

    private static async Task<Result> Read(string call, JsonObject body)
    {
        var served = call == "batch"
            ? new JsonObject { ["results"] = new JsonObject { [Ip] = body }, ["errors"] = new JsonObject() }.ToJsonString()
            : body.ToJsonString();
        var handler = new StubHandler(_ => StubHandler.Json(new Route(served)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { CacheEnabled = false });
        switch (call)
        {
            case "lookup":
                return await client.LookupAsync(Ip);
            case "myIp":
                return await client.MyIpAsync();
            default:
                var answers = await client.LookupBatchAsync([Ip]);
                return answers[Ip].Result ?? throw new Xunit.Sdk.XunitException("the batch entry was not read");
        }
    }

    [Theory]
    [InlineData("lookup")]
    [InlineData("batch")]
    [InlineData("myIp")]
    public async Task AnAnswerWithoutTheAsTypeReadsItEmptyAndReportsItMissingByItsPath(string call)
    {
        var result = await Read(call, FreePlan());

        Assert.Equal(string.Empty, result.Asn!.Type);
        Assert.Equal("M247 Europe SRL", result.Asn.Name);
        Assert.Equal("RO", result.Asn.Country);
        Assert.Equal(["asn.type"], Condition.MissingMembers(TypeIsHosting, result));
        Assert.False(Condition.Matches(TypeIsHosting, result));
        Assert.Empty(Condition.MissingMembers([new Condition { ["asn"] = new Condition { ["name"] = "m247 europe srl" } }], result));
    }

    [Fact]
    public async Task AnEmptyTypeIsNeverReadAsAValueTheAnswerSent()
    {
        var result = await Read("lookup", FreePlan());

        Assert.False(Condition.Matches([new Condition { ["asn"] = new Condition { ["type"] = string.Empty } }], result));
        Assert.False(Condition.Matches([new Condition { ["asn"] = new Condition { ["type"] = new[] { "", "isp" } } }], result));
    }

    [Fact]
    public async Task TheAsTypeThatIsThereIsReadAsServedAndIsNotAPlanGap()
    {
        var result = await Read("lookup", Paid());

        Assert.Equal("hosting", result.Asn!.Type);
        Assert.Empty(Condition.MissingMembers(TypeIsHosting, result));
        Assert.True(Condition.Matches(TypeIsHosting, result));
    }

    [Fact]
    public async Task AnAsTypeServedEmptyIsAValueAndNotAPlanGap()
    {
        var body = Paid();
        body["asn"]!["type"] = string.Empty;

        var result = await Read("lookup", body);

        Assert.Equal(string.Empty, result.Asn!.Type);
        Assert.Empty(Condition.MissingMembers(TypeIsHosting, result));
        Assert.True(Condition.Matches([new Condition { ["asn"] = new Condition { ["type"] = new[] { "", "isp" } } }], result));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("1")]
    [InlineData("true")]
    [InlineData("[]")]
    [InlineData("{}")]
    public async Task AnAsTypeThatIsNullOrNotAStringIsARetriedServerError(string form)
    {
        var body = Paid();
        body["asn"]!["type"] = JsonNode.Parse(form);
        var handler = new StubHandler(_ => StubHandler.Json(new Route(body.ToJsonString())));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 1, CacheEnabled = false });

        var failure = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(Ip));

        Assert.Equal(ErrorKind.ServerError, failure.Kind);
        Assert.Equal(200, failure.StatusCode);
        Assert.Equal(2, handler.Calls.Count);
    }

    // The answer is cached whole, so the cached copy must still know the wire left the type out.
    [Fact]
    public async Task ACachedAnswerStillKnowsTheWireLeftTheAsTypeOut()
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, FreePlan().ToJsonString()));
        using var client = Stub.Client(handler);

        var first = await client.LookupAsync(Ip);
        var cached = await client.LookupAsync(Ip);

        Assert.Single(handler.Calls);
        Assert.Same(first.Raw, cached.Raw);
        Assert.Equal(string.Empty, cached.Asn!.Type);
        Assert.Equal(["asn.type"], Condition.MissingMembers(TypeIsHosting, cached));
        Assert.False(Condition.Matches(TypeIsHosting, cached));
    }

    // A bogon is answered here, whole, with the type empty because it carries nothing: no gap.
    [Fact]
    public async Task ALocalBogonAnswerCarriesTheAsTypeAndItIsNoPlanGap()
    {
        using var client = Stub.Client(new StubHandler(_ => throw new InvalidOperationException("no request")));

        var bogon = await client.LookupAsync("10.0.0.7");

        Assert.Empty(Condition.MissingMembers(TypeIsHosting, bogon));
        Assert.False(Condition.Matches(TypeIsHosting, bogon));
    }

    // Through the middleware core, with the answer the API will give a keyless visitor: the term
    // never blocks, and the report names the member by its path, as OnMissingField says.
    [Fact]
    public async Task AConditionOnTheAsTypeNeverBlocksAKeylessVisitorAndIsReportedByItsPath()
    {
        var warnings = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(StubHandler.Lookups(Stub.Route(Ip, FreePlan().ToJsonString()))),
                BlockCondition = TypeIsHosting,
                OnWarn = warnings.Add,
            },
            request => request);

        var lookup = await core.EvaluateAsync(Ip);
        await core.EvaluateAsync(Ip);

        Assert.False(lookup!.Blocked);
        Assert.Equal(string.Empty, lookup.Result!.Asn!.Type);
        var warning = Assert.Single(warnings);
        Assert.Contains("asn.type", warning);
    }

    [Fact]
    public async Task AConditionOnTheAsTypeThrowsWhereOnMissingFieldSaysSo()
    {
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(StubHandler.Lookups(Stub.Route(Ip, FreePlan().ToJsonString()))),
                BlockCondition = TypeIsHosting,
                OnMissingField = MiddlewareOptions<string>.MissingField.Throw,
            },
            request => request);

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => core.EvaluateAsync(Ip));

        Assert.Contains("asn.type", failure.Message);
    }

    [Fact]
    public async Task AConditionOnTheAsTypeBlocksWhereTheAnswerCarriesItAndSaysNothing()
    {
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(StubHandler.Lookups(Stub.Route(Ip, Paid().ToJsonString()))),
                BlockCondition = TypeIsHosting,
                OnMissingField = MiddlewareOptions<string>.MissingField.Throw,
            },
            request => request);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.True(lookup!.Blocked);
        Assert.Equal("hosting", lookup.Result!.Asn!.Type);
    }

    // The bot flag is a paid plan's too: a keyless answer has none, so a condition on it is reported
    // by its name and never matched.
    [Fact]
    public async Task AConditionOnTheBotFlagNeverBlocksAnAnswerWithoutItAndIsReportedMissing()
    {
        var body = FreePlan();
        Assert.False(body.ContainsKey("is_bot"));
        var result = await Read("lookup", body);
        var isBot = new[] { new Condition { ["is_bot"] = true } };

        Assert.Null(result.IsBot);
        Assert.Equal(["is_bot"], Condition.MissingMembers(isBot, result));
        Assert.False(Condition.Matches(isBot, result));

        var warnings = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(StubHandler.Lookups(Stub.Route(Ip, body.ToJsonString()))),
                BlockCondition = isBot,
                OnWarn = warnings.Add,
            },
            request => request);

        Assert.False((await core.EvaluateAsync(Ip))!.Blocked);
        Assert.Contains("is_bot", Assert.Single(warnings));
    }

    [Theory]
    [InlineData("lookup")]
    [InlineData("batch")]
    [InlineData("myIp")]
    public async Task AnAnswerWithoutIsVpnReadsFalseAndReportsItMissing(string call)
    {
        var result = await Read(call, Basics());

        Assert.False(result.IsVpn);
        Assert.True(Corpus.IsVpnLeftOut(result));
        Assert.True(result.TrialExpired);
        Assert.Equal(Ip, result.Ip);
        Assert.Equal(["is_vpn"], Condition.MissingMembers(IsVpnTrue, result));
        Assert.False(Condition.Matches(IsVpnTrue, result));
        // A false that is only the type's own is never read as the answer's: any-of with false matches nothing.
        var eitherWay = new[] { new Condition { ["is_vpn"] = new object[] { true, false } } };
        Assert.Equal(["is_vpn"], Condition.MissingMembers(eitherWay, result));
        Assert.False(Condition.Matches(eitherWay, result));
        Assert.Empty(Condition.MissingMembers([new Condition { ["is_relay"] = false }], result));
    }

    [Theory]
    [InlineData("lookup", true)]
    [InlineData("lookup", false)]
    [InlineData("batch", true)]
    [InlineData("myIp", false)]
    public async Task AnIsVpnThatIsThereIsReadAsServedAndIsNotAPlanGap(string call, bool served)
    {
        var body = FreePlan();
        body["is_vpn"] = served;

        var result = await Read(call, body);

        Assert.Equal(served, result.IsVpn);
        Assert.False(Corpus.IsVpnLeftOut(result));
        Assert.Empty(Condition.MissingMembers(IsVpnTrue, result));
        Assert.Equal(served, Condition.Matches(IsVpnTrue, result));
    }

    [Theory]
    [InlineData("lookup", "null")]
    [InlineData("lookup", "\"no\"")]
    [InlineData("lookup", "1")]
    [InlineData("lookup", "[]")]
    [InlineData("lookup", "{}")]
    [InlineData("myIp", "null")]
    [InlineData("batch", "null")]
    [InlineData("batch", "\"no\"")]
    public async Task AnIsVpnThatIsNullOrNotABooleanIsStillRefused(string call, string form)
    {
        var body = FreePlan();
        body["is_vpn"] = JsonNode.Parse(form);
        var served = call == "batch"
            ? new JsonObject { ["results"] = new JsonObject { [Ip] = body }, ["errors"] = new JsonObject() }.ToJsonString()
            : body.ToJsonString();
        var handler = new StubHandler(_ => StubHandler.Json(new Route(served)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 1, CacheEnabled = false });

        VpnDetectionException failure;
        switch (call)
        {
            case "lookup":
                failure = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(Ip));
                Assert.Equal(2, handler.Calls.Count);
                break;
            case "myIp":
                failure = await Assert.ThrowsAsync<VpnDetectionException>(() => client.MyIpAsync());
                Assert.Equal(2, handler.Calls.Count);
                break;
            default:
                // A batch entry is read on its own: that address's error, the chunk sent once.
                var answers = await client.LookupBatchAsync([Ip]);
                failure = answers[Ip].Error ?? throw new Xunit.Sdk.XunitException("the entry was read");
                Assert.Single(handler.Calls);
                break;
        }

        Assert.Equal(ErrorKind.ServerError, failure.Kind);
    }

    [Fact]
    public async Task ACachedAnswerStillKnowsTheWireLeftIsVpnOut()
    {
        var handler = StubHandler.Lookups(Stub.Route(Ip, Basics().ToJsonString()));
        using var client = Stub.Client(handler);

        var first = await client.LookupAsync(Ip);
        var cached = await client.LookupAsync(Ip);

        Assert.Single(handler.Calls);
        Assert.Same(first.Raw, cached.Raw);
        Assert.False(cached.IsVpn);
        Assert.True(Corpus.IsVpnLeftOut(cached));
        Assert.Equal(["is_vpn"], Condition.MissingMembers(IsVpnTrue, cached));
        Assert.False(Condition.Matches(IsVpnTrue, cached));
    }

    // A bogon is answered here with is_vpn false, a value it carries: no gap.
    [Fact]
    public async Task ALocalBogonAnswerCarriesIsVpnAndItIsNoPlanGap()
    {
        using var client = Stub.Client(new StubHandler(_ => throw new InvalidOperationException("no request")));

        var bogon = await client.LookupAsync("10.0.0.7");

        Assert.False(Corpus.IsVpnLeftOut(bogon));
        Assert.Empty(Condition.MissingMembers(IsVpnTrue, bogon));
        Assert.False(Condition.Matches(IsVpnTrue, bogon));
    }

    // Through the middleware core, with the answer a free key gets past its day's full answers: the
    // term never blocks, and the report names the member, as OnMissingField says.
    [Fact]
    public async Task AConditionOnIsVpnNeverBlocksTheBasicsAndIsReportedMissing()
    {
        var warnings = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(StubHandler.Lookups(Stub.Route(Ip, Basics().ToJsonString()))),
                BlockCondition = IsVpnTrue,
                OnWarn = warnings.Add,
            },
            request => request);

        var lookup = await core.EvaluateAsync(Ip);
        await core.EvaluateAsync(Ip);

        Assert.False(lookup!.Blocked);
        Assert.False(lookup.Result!.IsVpn);
        var warning = Assert.Single(warnings);
        Assert.Contains("is_vpn", warning);
    }

    [Fact]
    public async Task AConditionOnIsVpnThrowsOnTheBasicsWhereOnMissingFieldSaysSo()
    {
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(StubHandler.Lookups(Stub.Route(Ip, Basics().ToJsonString()))),
                BlockCondition = IsVpnTrue,
                OnMissingField = MiddlewareOptions<string>.MissingField.Throw,
            },
            request => request);

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => core.EvaluateAsync(Ip));

        Assert.Contains("is_vpn", failure.Message);
    }

    [Fact]
    public async Task AConditionOnIsVpnBlocksWhereTheAnswerCarriesItAndSaysNothing()
    {
        var body = FreePlan();
        body["is_vpn"] = true;
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(StubHandler.Lookups(Stub.Route(Ip, body.ToJsonString()))),
                BlockCondition = IsVpnTrue,
                OnMissingField = MiddlewareOptions<string>.MissingField.Throw,
            },
            request => request);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.True(lookup!.Blocked);
    }
}

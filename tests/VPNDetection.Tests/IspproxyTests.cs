using System.Text.Json;
using System.Text.Json.Nodes;

using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// ISP Proxy IP: <c>is_ispproxy</c> and <c>ispproxy</c> on a paid plan's answer, the detail with its
/// own shape (no hits), absent where the plan does not carry them, and <c>confidence</c> a vocabulary
/// the API may extend.
/// </summary>
public class IspproxyTests
{
    private const string Ip = "45.83.91.1";

    private const string Detail = """
        {"provider":"brightdata","provider_name":"Bright Data","first_seen":"2026-08-11","last_seen":"2026-09-02","confidence":"medium"}
        """;

    private static string Answer(string? flag = "true", string? detail = Detail)
    {
        var answer = new JsonObject { ["ip"] = Ip, ["is_vpn"] = false };
        if (flag is not null)
        {
            answer["is_ispproxy"] = JsonNode.Parse(flag);
        }
        if (detail is not null)
        {
            answer["ispproxy"] = JsonNode.Parse(detail);
        }
        return answer.ToJsonString();
    }

    private static VpnDetectionClient Serving(string body, int retries = 0)
        => Stub.Client(
            StubHandler.Lookups(Stub.Route(Ip, body)),
            new VpnDetectionClientOptions { ApiKey = "k", CacheEnabled = false, Retries = retries });

    [Fact]
    public async Task AnIspproxyAnswerIsReadThroughTypedMembers()
    {
        var served = Corpus.Case("lookup", "max-full-shape");
        var want = served.GetProperty("expect").GetProperty("ispproxy");
        using var client = Serving(served.GetProperty("body").GetRawText());

        var result = await client.LookupAsync(Ip);
        var detail = result.Ispproxy!;

        Assert.True(result.IsIspproxy);
        Assert.Equal(want.GetProperty("provider").GetString(), detail.Provider);
        Assert.Equal(want.GetProperty("provider_name").GetString(), detail.ProviderName);
        Assert.Equal(DateOnly.Parse(want.GetProperty("first_seen").GetString()!), detail.FirstSeen);
        Assert.Equal(DateOnly.Parse(want.GetProperty("last_seen").GetString()!), detail.LastSeen);
        Assert.Equal(want.GetProperty("confidence").GetString(), detail.Confidence!.Value);
        Assert.Equal(IspproxyDetailConfidence.Medium, detail.Confidence);
        Assert.Empty(detail.AdditionalProperties);
        Corpus.AssertWire(want, detail, "ispproxy");
    }

    [Fact]
    public async Task AFalseFlagHasAnEmptyDetailAndAFreeAnswerHasNeither()
    {
        using var none = Serving(Answer("false", "{}"));
        using var free = Serving(Answer(null, null));

        var checkedNo = await none.LookupAsync(Ip);
        var absent = await free.LookupAsync(Ip);

        Assert.False(checkedNo.IsIspproxy);
        Assert.NotNull(checkedNo.Ispproxy);
        Assert.Equal("{}", Corpus.AsWire(checkedNo.Ispproxy));
        Assert.Null(absent.IsIspproxy);
        Assert.Null(absent.Ispproxy);
    }

    [Fact]
    public async Task ABogonIsNotAnIspproxyAndItsDetailIsEmpty()
    {
        using var client = Serving(Answer());

        var bogon = await client.LookupAsync("10.0.0.1");

        Assert.False(bogon.IsIspproxy);
        Assert.Equal("{}", Corpus.AsWire(bogon.Ispproxy));
    }

    [Fact]
    public async Task AnUnattributedAddressKeepsItsEmptyProvider()
    {
        using var client = Serving(Answer("true",
            """{"provider":"","provider_name":"","first_seen":"2026-12-03","last_seen":"2026-12-03","confidence":"low"}"""));

        var detail = (await client.LookupAsync(Ip)).Ispproxy!;

        Assert.Equal("", detail.Provider);
        Assert.Equal("", detail.ProviderName);
        Assert.Equal(IspproxyDetailConfidence.Low, detail.Confidence);
    }

    // The API owns this list: a value it adds reads as itself, never fails the answer, and a type
    // that is not a string is still no answer.
    [Theory]
    [InlineData("certain")]
    [InlineData("HIGH")]
    [InlineData("")]
    public async Task AConfidenceTheAPIAddedIsHandedBackAsServed(string value)
    {
        var detail = JsonNode.Parse(Detail)!;
        detail["confidence"] = value;
        using var client = Serving(Answer("true", detail.ToJsonString()));

        var confidence = (await client.LookupAsync(Ip)).Ispproxy!.Confidence!;

        Assert.Equal(value, confidence.Value);
        Assert.False(confidence.IsKnown);
        Assert.NotEqual(IspproxyDetailConfidence.High, confidence);
    }

    [Theory]
    [InlineData("1")]
    [InlineData("true")]
    [InlineData("{}")]
    [InlineData("[\"high\"]")]
    public async Task AConfidenceThatIsNotAStringIsNoAnswer(string value)
    {
        using var client = Serving(Answer("true", Detail.Replace("\"medium\"", value)));

        var failure = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(Ip));

        Assert.Equal(ErrorKind.ServerError, failure.Kind);
    }

    [Fact]
    public void TheConfidenceListsTheValuesThisReleaseKnows()
    {
        Assert.Equal(["high", "medium", "low"], IspproxyDetailConfidence.Known.Select(known => known.Value));
        Assert.True(new IspproxyDetailConfidence("high") == IspproxyDetailConfidence.High);
        Assert.True(IspproxyDetailConfidence.High.IsKnown);
    }

    public static TheoryData<string> NotADay() =>
    [
        "x",
        "tomorrow",
        "2026-02-30",
        "2026-11-15T24:00",
        "2026-11-15T10:00:00Z",
        "2026-11-15+05",
        "2026-11-15\n",
        "٢026-11-15",
        "2026-11-1٥",
        "",
    ];

    [Theory]
    [MemberData(nameof(NotADay))]
    public async Task AFirstSeenOrLastSeenThatIsNotADayIsAServerErrorAsEveryOtherDetailsDateIs(string value)
    {
        foreach (var member in new[] { "first_seen", "last_seen" })
        {
            var detail = JsonNode.Parse(Detail)!;
            detail[member] = value;
            var handler = new StubHandler(_ => StubHandler.Json(new Route(Answer("true", detail.ToJsonString()))));
            using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k", Retries = 1, CacheEnabled = false });

            var failure = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(Ip));

            Assert.Equal(ErrorKind.ServerError, failure.Kind);
            Assert.Equal(200, failure.StatusCode);
            Assert.Equal(2, handler.Calls.Count);
        }
    }

    [Theory]
    [InlineData("""{"is_ispproxy":true}""")]
    [InlineData("""{"ispproxy":{"confidence":"medium"}}""")]
    [InlineData("""{"ispproxy":{"confidence":["high","medium"]}}""")]
    [InlineData("""{"ispproxy":{"provider":"brightdata","provider_name":"Bright Data"}}""")]
    [InlineData("""{"ispproxy":{"first_seen":"2026-08-11","last_seen":"2026-09-02"}}""")]
    public async Task AConditionOnIspproxyMatchesFromAPublicPeerAndIsNeverReportedMissing(string condition)
    {
        var warned = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Serving(Answer()),
                BlockCondition = [ToCondition(JsonDocument.Parse(condition).RootElement)],
                OnWarn = warned.Add,
            },
            request => request);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.True(lookup!.Blocked, condition);
        Assert.True(lookup.Result!.IsIspproxy);
        Assert.Empty(warned);
    }

    [Fact]
    public async Task AConditionOnIspproxyAgainstAPlanWithoutItIsReportedMissingAndBlocksNobody()
    {
        var warned = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Serving(Answer(null, null)),
                BlockCondition = [new Condition { ["is_ispproxy"] = true }],
                OnWarn = warned.Add,
            },
            request => request);

        var lookup = await core.EvaluateAsync(Ip);

        Assert.False(lookup!.Blocked);
        Assert.Contains(warned, line => line.Contains("is_ispproxy"));
    }

    private static Condition ToCondition(JsonElement element)
    {
        var condition = new Condition();
        foreach (var term in element.EnumerateObject())
        {
            condition[term.Name] = term.Value.ValueKind switch
            {
                JsonValueKind.Object => ToCondition(term.Value),
                JsonValueKind.Array => term.Value.EnumerateArray().Select(item => (object)item.GetString()!).ToList(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => term.Value.GetString()!,
            };
        }
        return condition;
    }
}

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// The API leaves a member out rather than serving it as null, at any depth, so an answer holding one
/// cannot be read: taken as absent, it would say the plan lacks the member.
/// </summary>
public class NestedNullTests
{
    public static TheoryData<string> Nulled() =>
    [
        """ "vpn":{"provider":null} """,
        """ "vpn":{"provider":"mullvad","last_seen":null} """,
        """ "dcproxy":{"hits":null} """,
        """ "ispproxy":{"confidence":null} """,
        """ "pubproxy":{"protocols":null} """,
        """ "carrier":{"name":null} """,
        """ "bot":{"verified":null} """,
        Located("city"),
        Located("region"),
        """ "asn":{"asn":15169,"name":"x","domain":"x","type":null,"prefix":"x","country":"US","rpki_status":"valid"} """,
        """ "company":{"name":"x","domain":"x","type":null} """,
        """ "abuse":{"email":"x","phone":null} """,
        """ "web":[{"port":null}] """,
        """ "user_agent":{"agent":"x","kind":"bot","verdict":null} """,
        """ "ssh":{"first_seen":null} """,
        """ "hostname":null """,
    ];

    // A location holding every member the spec requires, and `member` as a null: short of one it
    // would be refused for that instead.
    private static string Located(string member) =>
        "\"location\":{\"continent\":\"NA\",\"continent_name\":\"x\",\"country\":\"US\",\"country_name\":\"x\","
        + "\"timezone\":\"x\",\"currency_code\":\"USD\",\"currency_name\":\"x\",\"currency_symbol\":\"$\","
        + "\"flag_emoji\":\"x\",\"flag_unicode\":\"x\",\"" + member + "\":null}";

    [Theory]
    [MemberData(nameof(Nulled))]
    public async Task ALookupHoldingANullIsARetriedServerError(string member)
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route("{\"ip\":\"8.8.8.8\"," + member + "}")));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 1, CacheEnabled = false });

        var failure = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync("8.8.8.8"));

        Assert.Equal(ErrorKind.ServerError, failure.Kind);
        Assert.Equal(200, failure.StatusCode);
        Assert.Equal(2, handler.Calls.Count);
    }

    [Theory]
    [MemberData(nameof(Nulled))]
    public async Task ABatchEntryHoldingANullFailsThatAddressAlone(string member)
    {
        var body = "{\"results\":{\"9.9.9.9\":{\"ip\":\"9.9.9.9\"," + member + "},\"8.8.8.8\":{\"ip\":\"8.8.8.8\"}},"
            + "\"errors\":{}}";
        var handler = new StubHandler(_ => StubHandler.Json(new Route(body)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k", CacheEnabled = false });

        var batch = await client.LookupBatchAsync(new[] { "9.9.9.9", "8.8.8.8" });

        Assert.Equal(ErrorKind.ServerError, batch["9.9.9.9"].Error?.Kind);
        Assert.Equal(200, batch["9.9.9.9"].Error?.StatusCode);
        Assert.Equal("8.8.8.8", batch["8.8.8.8"].Result?.Ip);
    }

    [Fact]
    public async Task ANullUnderANameTheSpecLacksIsIgnored()
    {
        const string body = """{"ip":"8.8.8.8","later":null,"vpn":{"provider":"mullvad","later":[null]}}""";
        var handler = new StubHandler(_ => StubHandler.Json(new Route(body)));
        using var client = Stub.Client(handler);

        var result = await client.LookupAsync("8.8.8.8");

        Assert.Equal("mullvad", result.Vpn?.Provider);
    }

    // A re-pin that adds a detail object has to add its type to the table.
    [Fact]
    public void EveryTypeALookupsAnswerIsMadeOfIsInTheTable()
    {
        var reached = new HashSet<Type>();
        Reach(typeof(LookupResponse), reached);

        Assert.Equal(
            reached.Select(type => type.Name).Order(StringComparer.Ordinal),
            WireClient.LookupTypes.Select(type => type.Name).Order(StringComparer.Ordinal));
    }

    private static void Reach(Type type, HashSet<Type> reached)
    {
        type = Nullable.GetUnderlyingType(type) ?? type;
        if (type.IsGenericType)
        {
            foreach (var argument in type.GetGenericArguments())
            {
                Reach(argument, reached);
            }
            return;
        }
        // A vocabulary is served as a string.
        var vocabulary = type.GetInterfaces().Any(face => face.Name == "IVocabulary`1");
        if (type.Assembly != typeof(WireClient).Assembly || !type.IsClass || vocabulary || !reached.Add(type))
        {
            return;
        }
        foreach (var property in type.GetProperties())
        {
            Reach(property.PropertyType, reached);
        }
    }
}

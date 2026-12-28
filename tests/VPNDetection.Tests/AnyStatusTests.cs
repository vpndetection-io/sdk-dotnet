using Xunit;

namespace VPNDetection.Tests;

/// <summary>A well-formed answer under any 2xx is that answer, a <c>201</c> as much as a <c>200</c>.</summary>
public class AnyStatusTests
{
    private const string Ip = "146.70.116.130";

    private const string Entitlement = """
        {"org_id":"85bb51e4-2eb6-4a31-8e4d-02ba8b98fe61",
        "apikey":{"id":"0ab424cc-7619-4dad-b027-afacdc2cedb0","allowed_cidrs":[]},
        "plan":{"key":"free","name":"Free","tier":"free"},
        "usage":{"requests":0,"quota":1000,"window_start":"2026-11-01T00:00:00Z","window_end":"2026-12-01T00:00:00Z"}}
        """;

    public static TheoryData<string, int> EveryCall()
    {
        var data = new TheoryData<string, int>();
        foreach (var call in new[]
                 {
                     "lookup", "myIp", "batch", "entitlement", "list", "metadata", "checksums", "downloads",
                 })
        {
            data.Add(call, 201);
            data.Add(call, 203);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(EveryCall))]
    public async Task AWellFormedAnswerUnderAnother2xxIsRead(string call, int status)
    {
        var body = call switch
        {
            "batch" => "{\"results\":{\"" + Ip + "\":" + Stub.LookupBody(Ip) + "},\"errors\":{}}",
            "entitlement" => Entitlement,
            "list" => """{"databases":[]}""",
            "metadata" => """{"id":"bogon_ip_v1","updated":"2026-09-04","entries":42,"schema":{},"size":{}}""",
            "checksums" => """
                {"id":"bogon_ip_v1","format":"mmdb","checksums":{"md5":"a","sha1":"b","sha256":"c","sha512":"d"}}
                """,
            "downloads" => """{"downloads":[]}""",
            _ => Stub.LookupBody(Ip),
        };
        var handler = new StubHandler(_ => StubHandler.Json(new Route(body, status)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 0 });

        await (call switch
        {
            "batch" => Batch(client),
            "myIp" => client.MyIpAsync(),
            "entitlement" => client.MyEntitlementAsync(),
            "list" => client.Database.ListAsync(),
            "metadata" => client.Database.MetadataAsync("bogon_ip_v1"),
            "checksums" => client.Database.ChecksumsAsync("bogon_ip_v1", DatabaseFormat.Mmdb),
            "downloads" => client.Database.DownloadsAsync(),
            _ => (Task)client.LookupAsync(Ip),
        });

        Assert.Single(handler.Calls);
    }

    // What cannot be read is still the server's fault, under the status it came with.
    [Theory]
    [InlineData(201)]
    [InlineData(204)]
    public async Task AnAnswerThatCannotBeReadKeepsItsStatus(int status)
    {
        using var client = Stub.Client(
            new StubHandler(_ => StubHandler.Json(new Route("", status))), new VpnDetectionClientOptions { Retries = 0 });

        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(Ip));

        Assert.Equal(ErrorKind.ServerError, error.Kind);
        Assert.Equal(status, error.StatusCode);
    }

    // An entry the answer lacks, or holds in a shape this client cannot read, is that address's
    // error under the status the whole answer came with.
    [Theory]
    [InlineData(200)]
    [InlineData(201)]
    [InlineData(203)]
    public async Task ABatchEntryThatCannotBeReadCarriesTheStatusServed(int status)
    {
        const string Missing = "1.1.1.1";
        const string Unreadable = "8.8.8.8";
        const string UnreadableError = "9.9.9.9";
        var body = "{\"results\":{\"" + Unreadable + "\":1},\"errors\":{\"" + UnreadableError + "\":1}}";
        using var client = Stub.Client(
            new StubHandler(_ => StubHandler.Json(new Route(body, status))),
            new VpnDetectionClientOptions { Retries = 0 });

        var answers = await client.LookupBatchAsync([Missing, Unreadable, UnreadableError]);

        Assert.All(answers.Values, answer => Assert.Equal(status, answer.Error!.StatusCode));
    }

    private static async Task Batch(VpnDetectionClient client)
    {
        var answers = await client.LookupBatchAsync([Ip]);
        Assert.True(answers[Ip].IsSuccess, answers[Ip].Error?.Message);
    }
}

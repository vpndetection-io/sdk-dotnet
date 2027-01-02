using System.Text.Json;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// <c>POST /batch</c> refuses a body past 3 MB whole, so no chunk may pass it: very long lines
/// must not fail the addresses sent beside them.
/// </summary>
public class BatchBytesTests
{
    private const int Limit = 3_145_728;

    [Fact]
    public async Task OverLongLinesDoNotFailTheAddressesSentWithThem()
    {
        var api = new Limited();
        using var client = Stub.Client(api, new VpnDetectionClientOptions { Retries = 0 });
        var good = Enumerable.Range(0, 600).Select(Address).ToList();
        var junk = Enumerable.Range(0, 400).Select(i => $"junk{i}-".PadRight(9_000, 'x')).ToList();

        var answers = await client.LookupBatchAsync(junk.Concat(good));

        Assert.Equal(600, good.Count(ip => answers[ip].IsSuccess));
        Assert.All(junk, line => Assert.Equal(400, answers[line].Error!.StatusCode));
        Assert.All(api.Sizes, size => Assert.InRange(size, 1, Limit));
        Assert.Equal(junk.Concat(good), answers.Keys);
    }

    [Fact]
    public async Task AnEntryTooLongForAnyRequestFailsAlone()
    {
        var api = new Limited();
        using var client = Stub.Client(api, new VpnDetectionClientOptions { Retries = 0 });
        var huge = new string('x', 3_200_000);

        // Half a surrogate pair is no text JSON can hold, and measuring it must not throw.
        var answers = await client.LookupBatchAsync([Address(0), huge, "\ud800", Address(1)]);

        Assert.True(answers[Address(0)].IsSuccess, answers[Address(0)].Error?.Message);
        Assert.True(answers[Address(1)].IsSuccess, answers[Address(1)].Error?.Message);
        Assert.Equal(413, answers[huge].Error!.StatusCode);
        Assert.Equal(ErrorKind.BadRequest, answers[huge].Error!.Kind);
    }

    [Fact]
    public async Task ABrokenSurrogateFailsLocallyWithoutSendingAReplacementCharacter()
    {
        var cases = Corpus.Data.GetProperty("notAddresses");
        var example = cases.GetProperty("invalidEncoding");
        var broken = ((char)example.GetProperty("utf16CodeUnit").GetInt32()).ToString();
        var valid = example.GetProperty("goodAddress").GetString()!;
        var sent = new List<string>();
        var handler = new StubHandler(request =>
        {
            sent.AddRange(StubHandler.Ips(request));
            var results = Corpus.Data.GetProperty("notAddresses").GetProperty("batchEntry").GetProperty("results");
            return StubHandler.Json(new Route(JsonSerializer.Serialize(new { results, errors = new { } })));
        });
        using var client = Stub.Client(handler);
        var single = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(broken));
        Assert.Equal(ErrorKind.BadRequest, single.Kind);
        Assert.Equal(cases.GetProperty("expect").GetProperty("message").GetString(), single.Message);
        Assert.Empty(handler.Calls);
        var answers = await client.LookupBatchAsync([broken, valid, "1\udc00"]);

        Assert.Equal([valid], sent);
        Assert.True(answers[valid].IsSuccess);
        Assert.Equal(ErrorKind.BadRequest, answers[broken].Error!.Kind);
        Assert.Equal(single.Message, answers[broken].Error!.Message);
        Assert.Equal(ErrorKind.BadRequest, answers["1\udc00"].Error!.Kind);
        Assert.Equal([broken, valid, "1\udc00"], answers.Keys);
    }

    // An agent is sent beside its address, and JSON writes `<` or `é` as six bytes.
    [Theory]
    [InlineData('<', 1_000)]
    [InlineData('é', 1_000)]
    [InlineData('a', 5_000)]
    public async Task AgentsAndEscapingCountTowardTheLimit(char repeated, int length)
    {
        var api = new Limited();
        using var client = Stub.Client(api, new VpnDetectionClientOptions { Retries = 0 });
        var ips = Enumerable.Range(0, 700).Select(Address).ToList();
        var agents = ips.ToDictionary(ip => ip, _ => new string(repeated, length));

        var answers = await client.LookupBatchAsync(ips, new BatchOptions { UserAgents = agents });

        Assert.All(ips, ip => Assert.True(answers[ip].IsSuccess, answers[ip].Error?.Message));
        Assert.All(api.Sizes, size => Assert.InRange(size, 1, Limit));
    }

    // A chunk is cut by its bytes only when it has to be: each request but the last is close to full.
    [Fact]
    public async Task AChunkIsCutOnlyWhereTheNextLineWouldNotFit()
    {
        var api = new Limited();
        using var client = Stub.Client(api, new VpnDetectionClientOptions { Retries = 0, Concurrency = 1 });
        var junk = Enumerable.Range(0, 1_000).Select(i => $"junk{i}-".PadRight(9_000, 'x')).ToList();

        await client.LookupBatchAsync(junk);

        Assert.Equal(3, api.Sizes.Count);
        Assert.All(api.Sizes.Take(2), size => Assert.InRange(size, Limit - 9_010, Limit));
    }

    private static string Address(int i) => $"1.1.{i / 250}.{(i % 250) + 1}";

    // Answers as the API does: 413 past its limit, else a result for each address and a 400 entry
    // for anything else.
    private sealed class Limited : HttpMessageHandler
    {
        private readonly List<int> sizes = [];

        internal IReadOnlyList<int> Sizes
        {
            get
            {
                lock (sizes)
                {
                    return sizes.ToArray();
                }
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            lock (sizes)
            {
                sizes.Add(body.Length);
            }
            if (body.Length > Limit)
            {
                return StubHandler.Json(new Route("""{"error":"request body too large"}""", 413));
            }
            using var doc = JsonDocument.Parse(body);
            var ips = doc.RootElement.GetProperty("ips").EnumerateArray().Select(e => e.GetString()!).ToList();
            var results = string.Join(",", ips.Where(IsAddress).Select(ip => $"\"{ip}\":{Stub.LookupBody(ip)}"));
            var errors = string.Join(",", ips.Where(ip => !IsAddress(ip))
                .Select(ip => $"{JsonSerializer.Serialize(ip)}:{{\"status\":400,\"error\":\"not an address\"}}"));
            return StubHandler.Json(new Route($"{{\"results\":{{{results}}},\"errors\":{{{errors}}}}}"));
        }

        private static bool IsAddress(string text) => text.StartsWith("1.1.", StringComparison.Ordinal);
    }
}

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

using Xunit;

namespace VPNDetection.Tests;

// Two tests below measure what the whole process allocates, so nothing else may run beside them.
[CollectionDefinition(nameof(NothingBeside), DisableParallelization = true)]
public sealed class NothingBeside;

// The database responses nest their payload, and an unwrap at the wrong depth returns nothing
// against a perfectly healthy API. The Node SDK shipped exactly that in 1.0.x: `checksums` read a
// top-level `sha256` that is not there.
[Collection(nameof(NothingBeside))]
public class DatabaseTests
{
    private static readonly Dictionary<string, string> Bodies = new()
    {
        ["/api/v1/database/list"] = """
            {"databases":[{"base":"vpn_ip_extended","name":"VPN IP Extended","summary":"vpn_ip rows","starts":"2026-01-01T00:00:00.000Z","expires":null,"renews_at":null,"notice_due_at":null,"license_type":"standard",
            "in_term":true,"open":false,"standing":"licensed","versions":[{"id":"vpn_ip_extended_v1","version":1,
            "formats":[{"format":"mmdb","bytes":1234},{"format":"csvgz","bytes":null}],
            "sample_formats":["csvgz","mmdb"]}]}]}
            """,
        ["/api/v1/database/checksum"] = """
            {"id":"vpn_ip_extended_v1","format":"mmdb",
            "checksums":{"md5":"m","sha1":"s1","sha256":"s256","sha512":"s512"}}
            """,
        ["/api/v1/database/downloads"] = """
            {"downloads":[{"dataset_id":"vpn_ip_extended_v1","format":"mmdb","outcome":"ok","sample":false,"open":false,
            "bytes":1234,"created":"2026-09-02T10:00:00Z"}]}
            """,
        ["/api/v1/database/metadata"] = """
            {"id":"vpn_ip_extended_v1","update_freq":"daily","updated":"2026-09-02","entries":42,
            "schema":{"mmdb":[{"name":"ip","type":"string"}]}}
            """,
    };

    [Fact]
    public async Task ResponsesAreUnwrappedAtTheRightDepth()
    {
        var handler = new StubHandler(request =>
            StubHandler.Json(new Route(Bodies[request.RequestUri!.AbsolutePath])));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k" });

        var sums = await client.Database.ChecksumsAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb);
        Assert.Equal("m", sums.Md5);
        Assert.Equal("s1", sums.Sha1);
        // The digest a caller actually wants must not be null.
        Assert.Equal("s256", sums.Sha256);
        Assert.Equal("s512", sums.Sha512);

        // A license is held against the FAMILY, and the IDs the download and checksum calls take
        // hang off its versions. The spec used to claim `{id, formats}` here, which decoded into a
        // dataset whose every field was empty and left ListAsync unable to say what to download.
        var databases = await client.Database.ListAsync();
        var family = Assert.Single(databases);
        Assert.Equal("vpn_ip_extended", family.Base);
        Assert.True(family.InTerm);
        Assert.Equal(Standing.Licensed, family.Standing);
        Assert.Equal(DatabaseLicense_type.Standard, family.LicenseType);
        var published = Assert.Single(family.Versions);
        Assert.Equal("vpn_ip_extended_v1", published.Id);
        Assert.Equal(1, published.Version);
        Assert.Equal(DatabaseFormat.Mmdb, published.Formats[0].Format);
        // `bytes: null` is a published-yet-unbuilt format, not a missing key.
        Assert.Null(published.Formats[1].Bytes);
        // An enum inside a LIST is the one place NSwag writes no converter, and System.Text.Json
        // reads an enum as a number by default, so a healthy answer throws without the converter
        // Wire.cs registers.
        Assert.Equal(new[] { DatabaseFormat.Csvgz, DatabaseFormat.Mmdb }, published.SampleFormats);

        var downloads = await client.Database.DownloadsAsync();
        Assert.Equal("vpn_ip_extended_v1", Assert.Single(downloads).DatasetId);
        Assert.Equal(DownloadOutcome.Ok, downloads[0].Outcome);

        var metadata = await client.Database.MetadataAsync("vpn_ip_extended_v1");
        Assert.Equal("vpn_ip_extended_v1", metadata.Id);
        Assert.Equal(new DateOnly(2026, 9, 2), metadata.Updated);
        Assert.Equal("daily", metadata.UpdateFreq);
    }

    [Theory]
    [InlineData("read the message", "read the message")]
    [InlineData("", "NOT_FOUND")]
    public async Task ADatabaseRefusalPrefersANonemptyErrorToRc(string message, string expected)
    {
        var body = $$"""{"rc":"NOT_FOUND","error":"{{message}}"}""";
        var handler = new StubHandler(_ => StubHandler.Json(new Route(body, 404)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k" });

        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => client.Database.MetadataAsync("missing"));

        Assert.Equal(expected, error.Message);
        Assert.Equal(404, error.StatusCode);
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task TheFormatArgumentIsSentAsItsWireValueNotItsOrdinal()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route(Bodies["/api/v1/database/checksum"])));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k" });

        await client.Database.ChecksumsAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb);

        Assert.Contains("format=mmdb", handler.Calls[0]);
    }

    [Fact]
    public async Task DownloadUrlReturnsTheLocationOffThe302()
    {
        var handler = new StubHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.Redirect);
            response.Headers.Location = new Uri("https://s3.example.test/vpn_ip_extended_v1.mmdb?sig=abc");
            return response;
        });
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k" });

        var url = await client.Database.DownloadUrlAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb);

        Assert.Equal("https://s3.example.test/vpn_ip_extended_v1.mmdb?sig=abc", url);
    }

    // Through 7.2.1 a redirect with no Location failed once though it said it was retryable,
    // and an empty one came back as the link.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public async Task ARedirectWithoutALinkIsARetriedServerError(string? location)
    {
        var handler = new StubHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.Redirect);
            if (location is not null)
            {
                response.Headers.TryAddWithoutValidation("Location", location);
            }
            return response;
        });
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k", Retries = 2 });

        var error = await Assert.ThrowsAnyAsync<VpnDetectionException>(
            () => client.Database.DownloadUrlAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb));

        Assert.Equal(ErrorKind.ServerError, error.Kind);
        Assert.Equal(302, error.StatusCode);
        Assert.True(error.Retryable);
        Assert.Equal(3, handler.Calls.Count);
    }

    [Fact]
    public async Task DownloadUrlAsksForTheLiveBuildUnlessGivenOne()
    {
        var handler = new StubHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.Redirect);
            response.Headers.Location = new Uri("https://s3.example.test/vpn_ip_extended_v1.mmdb?sig=abc");
            return response;
        });
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k" });

        await client.Database.DownloadUrlAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb);
        await client.Database.DownloadUrlAsync(
            "vpn_ip_extended_v1", DatabaseFormat.Mmdb, new DownloadOptions { Build = "20261105.0t53s5" });

        Assert.DoesNotContain("build=", handler.Calls[0]);
        Assert.EndsWith("&build=20261105.0t53s5", handler.Calls[1]);
    }

    [Fact]
    public async Task EveryTransferAsksForTheBuildItIsGiven()
    {
        using var origin = new RedirectingServer(Payload(), truncate: false);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k" });
        var options = new DownloadOptions { Build = "20261105.0t53s5" };

        await client.Database.DownloadAsync(
            "vpn_ip_extended_v1", DatabaseFormat.Mmdb, Path.Combine(TempDir(), "build.mmdb"), options);
        await client.Database.DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb, options);

        Assert.Equal(2, origin.ApiQueries.Count);
        Assert.All(origin.ApiQueries, query => Assert.EndsWith("&build=20261105.0t53s5", query));
    }

    // A pruned build is gone for good, so asking again cannot help.
    [Fact]
    public async Task ABuildNoLongerKeptIsABadRequestWithIts410SentOnce()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route("""{"rc":"BUILD_GONE"}""", 410)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k", Retries = 2 });

        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => client.Database.DownloadBytesAsync(
            "vpn_ip_extended_v1", DatabaseFormat.Mmdb, new DownloadOptions { Build = "20261029.abc123" }));

        Assert.Equal(ErrorKind.BadRequest, error.Kind);
        Assert.Equal(410, error.StatusCode);
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task AnUnknownDatasetIsNotRetried()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route("""{"rc":"NOT_FOUND"}""", 404)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k", Retries = 2 });

        var error = await Assert.ThrowsAsync<VpnDetectionException>(
            () => client.Database.MetadataAsync("nope"));

        Assert.Equal(ErrorKind.BadRequest, error.Kind);
        Assert.False(error.Retryable);
        Assert.Equal("NOT_FOUND", error.Message);
        Assert.Single(handler.Calls);
    }

    // .NET's HttpClient follows redirects by DEFAULT, unlike the JDK's, so a borrowed one is the
    // dangerous case: the download endpoint's 302 would be chased and object storage's 200 taken for
    // success. The storage origin here promises a gigabyte and sends one byte, so a client that
    // reads the body hangs rather than merely being slow, and the timeout below is the assertion.
    [Fact]
    public async Task AFollowedRedirectIsRefusedBeforeTheBodyIsRead()
    {
        using var origin = new RedirectingServer();
        using var following = new HttpClient(new HttpClientHandler { AllowAutoRedirect = true });
        using var client = new VpnDetectionClient(
            following, new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k" });

        var call = client.Database.DownloadUrlAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            () => call.WaitAsync(TimeSpan.FromSeconds(15)));

        Assert.Contains("AllowAutoRedirect", error.Message, StringComparison.Ordinal);
        Assert.True(origin.StorageWasAsked, "the redirect was followed, which is the case under test");
    }

    [Fact]
    public async Task ANonFollowingClientGetsTheLinkAndNeverAsksStorage()
    {
        using var origin = new RedirectingServer();
        using var client = new VpnDetectionClient(new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl });

        var url = await client.Database.DownloadUrlAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb);

        Assert.Equal(origin.PayloadUrl, url);
        Assert.False(origin.StorageWasAsked);
    }

    // The presigned URL authorizes itself, so the request that follows the 302 must carry no
    // credential: forwarding the API key would hand it to a host with no business holding it.
    [Fact]
    public async Task DownloadStreamsToDiskAndShowsStorageNoCredential()
    {
        var payload = Payload();
        using var origin = new RedirectingServer(payload, truncate: false);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k" });
        var path = Path.Combine(TempDir(), "dataset.mmdb");

        var written = await client.Database.DownloadAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb, path);

        Assert.Equal(payload.Length, written);
        Assert.Equal(payload, await File.ReadAllBytesAsync(path));
        Assert.False(File.Exists(path + ".part"), "the .part file outlived a successful transfer");
        Assert.Equal(1, origin.StorageRequests);
        Assert.Null(origin.StorageAuthorization);
    }

    [Fact]
    public async Task DownloadBytesAgreesWithTheStreamedCopy()
    {
        var payload = Payload();
        using var origin = new RedirectingServer(payload, truncate: false);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k" });
        var path = Path.Combine(TempDir(), "dataset.mmdb");
        await client.Database.DownloadAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb, path);

        var bytes = await client.Database.DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb);

        Assert.Equal(await File.ReadAllBytesAsync(path), bytes);
        Assert.Null(origin.StorageAuthorization);
    }

    // The request timeout ends with the response head of a transfer, because the transfer is read
    // with ResponseHeadersRead: without that, the bound on a metadata call would abandon any dataset
    // slower than it to move. Storage stalls mid-payload for four times the client's timeout here,
    // and the transfer still has to finish.
    [Fact]
    public async Task ASlowTransferIsNotAbandonedByTheRequestTimeout()
    {
        var payload = Payload();
        var stall = TimeSpan.FromMilliseconds(1200);
        using var origin = new RedirectingServer(payload, truncate: false, stall: stall);
        using var client = new VpnDetectionClient(new VpnDetectionClientOptions
        {
            BaseUrl = origin.BaseUrl,
            ApiKey = "k",
            Retries = 0,
            RequestTimeout = TimeSpan.FromMilliseconds(300),
        });

        var started = Stopwatch.StartNew();
        var bytes = await client.Database.DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb);

        Assert.Equal(payload, bytes);
        Assert.True(
            started.Elapsed >= stall,
            $"the transfer finished in {started.ElapsedMilliseconds}ms, so it never stalled");
    }

    // A transfer that ends short of its declared length must fail rather than leave a file that
    // reads as a whole dataset. HttpClient raises this for itself, which PHP's streams do not, so
    // what is pinned here is that the failure surfaces AND that nothing survives it.
    //
    // Never fetched again, retries or not: a second copy would append to the bytes already written.
    [Fact]
    public async Task ATruncatedTransferFailsAndLeavesNothingBehind()
    {
        var payload = Payload();
        using var origin = new RedirectingServer(payload, truncate: true);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k", Retries = 2 });
        var path = Path.Combine(TempDir(), "dataset.mmdb");

        var failure = await Record.ExceptionAsync(
            () => client.Database.DownloadAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb, path));

        Assert.Equal(1, origin.StorageRequests);
        Assert.IsAssignableFrom<IOException>(failure);
        Assert.False(File.Exists(path), "a short transfer left a file that reads as a whole dataset");
        Assert.False(File.Exists(path + ".part"), "the .part file outlived a failed transfer");
    }

    [Fact]
    public async Task DownloadBytesRefusesATruncatedTransfer()
    {
        var payload = Payload();
        using var origin = new RedirectingServer(payload, truncate: true);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k", Retries = 2 });

        var failure = await Record.ExceptionAsync(
            () => client.Database.DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb));

        Assert.Equal(1, origin.StorageRequests);
        Assert.IsAssignableFrom<IOException>(failure);
    }

    // A declared length is the server's word. Past what one array can hold it is refused before
    // anything is reserved, as an IOException like any other failed transfer.
    [Fact]
    public async Task DownloadBytesRefusesALengthNoArrayCanHold()
    {
        using var origin = new RedirectingServer(Array.Empty<byte>(), truncate: true, declared: int.MaxValue);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k", Retries = 0 });

        var before = GC.GetTotalAllocatedBytes(precise: true);
        var failure = await Record.ExceptionAsync(
            () => client.Database.DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb));
        var allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

        Assert.IsAssignableFrom<IOException>(failure);
        Assert.True(allocated < 32L << 20, $"{allocated} bytes allocated for a length it refused");
    }

    // Within that, only a first slice is reserved before the bytes arrive: a server declaring
    // 2 GB and sending 10 bytes costs that slice, not 2 GB.
    [Fact]
    public async Task DownloadBytesReservesAsTheBytesArrive()
    {
        using var origin = new RedirectingServer(new byte[20], truncate: true, declared: Array.MaxLength);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k", Retries = 0 });

        var before = GC.GetTotalAllocatedBytes(precise: true);
        var failure = await Record.ExceptionAsync(
            () => client.Database.DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb));
        var allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

        Assert.IsAssignableFrom<IOException>(failure);
        Assert.True(allocated < 512L << 20, $"{allocated} bytes allocated for 10 that arrived");
    }

    // The other half: a 5xx on the response HEAD is as transient as the API's, and nothing has been
    // written yet, so it is retried by the same policy. The count comes first, so a failure that
    // was never retried fails here rather than on the exception.
    [Fact]
    public async Task AStorage5xxBeforeTheBodyIsRetried()
    {
        var payload = Payload();
        using var origin = new RedirectingServer(payload, truncate: false, refusals: 1);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k", Retries = 2 });
        var path = Path.Combine(TempDir(), "dataset.mmdb");

        var failure = await Record.ExceptionAsync(
            () => client.Database.DownloadAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb, path));

        Assert.Equal(2, origin.StorageRequests);
        Assert.Null(failure);
        Assert.Equal(payload, await File.ReadAllBytesAsync(path));
    }

    [Fact]
    public async Task AStorage5xxIsNotRetriedPastTheRetryBudget()
    {
        using var origin = new RedirectingServer(Payload(), truncate: false, refusals: 5);
        using var client = new VpnDetectionClient(
            new VpnDetectionClientOptions { BaseUrl = origin.BaseUrl, ApiKey = "k", Retries = 1 });

        var failure = await Record.ExceptionAsync(
            () => client.Database.DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb));

        Assert.Equal(2, origin.StorageRequests);
        var error = Assert.IsType<VpnDetectionException>(failure);
        Assert.Equal(ErrorKind.ServerError, error.Kind);
        Assert.Equal(503, error.StatusCode);
    }

    // A dataset the organization does not license is refused by the API before any transfer starts,
    // and `rc` is what says WHICH refusal it is. Not retryable: retrying a license decision two
    // more times helps nobody.
    [Fact]
    public async Task AnUnlicensedDatasetIsRefusedOnceAndCarriesTheApiReasonCode()
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route("""{"rc":"NOT_LICENSED"}""", 403)));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { ApiKey = "k", Retries = 2 });
        var path = Path.Combine(TempDir(), "unlicensed.csv.gz");

        var error = await Assert.ThrowsAsync<VpnDetectionException>(
            () => client.Database.DownloadAsync("hosting_ip_v1", DatabaseFormat.Csvgz, path));

        Assert.Equal(ErrorKind.Forbidden, error.Kind);
        Assert.Equal(403, error.StatusCode);
        Assert.Equal("NOT_LICENSED", error.Message);
        Assert.False(error.Retryable);
        Assert.Single(handler.Calls);
        Assert.False(File.Exists(path + ".part"), "a refused download still created a file");
    }

    // Storage's own Retry-After on a head 5xx goes through the same wait, so one too long to count
    // is waited out on the backoff there too rather than failing the transfer with a raw
    // ArgumentOutOfRangeException, which is what 5.2.2 did.
    [Fact]
    public async Task AStorageRetryAfterTooLongToCountIsWaitedOutOnTheBackoff()
    {
        var handler = new StubHandler(request => request.RequestUri!.Host == "storage.test"
            ? StubHandler.Json(new Route("", 503, new Dictionary<string, string> { ["Retry-After"] = "2147483647" }))
            : StubHandler.Json(new Route(
                "", 302, new Dictionary<string, string> { ["Location"] = "https://storage.test/blob" })));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 1 });

        var started = Stopwatch.StartNew();
        var failure = await Record.ExceptionAsync(() => client.Database
            .DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb)
            .WaitAsync(TimeSpan.FromSeconds(20)));

        Assert.Equal(2, handler.Calls.Count(call => call == "/blob"));
        var error = Assert.IsType<VpnDetectionException>(failure);
        Assert.Equal(ErrorKind.ServerError, error.Kind);
        Assert.Equal(503, error.StatusCode);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5), $"took {started.ElapsedMilliseconds}ms");
    }

    // .NET's typed headers re-format any date its own reader takes as an IMF-fixdate in GMT, and
    // through 5.11.0 the generated client and the transfer read them that way, so each date below
    // that is no HTTP date was waited out, from the API and object storage alike. Past dates, so a
    // wait is a second request at once.
    [Theory]
    [InlineData("Sun, 01 Nov 2026 00:00:00 GMT", true)]
    [InlineData("Sunday, 01-Nov-26 00:00:00 GMT", true)]
    [InlineData("Sun Nov  1 00:00:00 2026", true)]
    [InlineData("Sun Nov 01 00:00:00 2026", true)]
    [InlineData("Sun, 01 Nov 2026 00:00:00 +0500", false)]
    [InlineData("Sun, 01 Nov 2026 00:00:00 +0000", false)]
    [InlineData("Sun, 01 Nov 2026 00:00:00 UTC", false)]
    [InlineData("Sun, 01 Nov 2026 00:00:00", false)]
    [InlineData("Sun, 01 Nov 26 00:00:00 GMT", false)]
    [InlineData("Sun, 1 Nov 2026 0:0:0 GMT", false)]
    [InlineData("Sunday, 01-Nov-26 00:00:00 +0500", false)]
    [InlineData("Sun Nov 1 00:00:00 2026", false)]
    public async Task ARetryAfterIsReadAsTheServerSentIt(string header, bool isADate)
    {
        var throttle = new Dictionary<string, string> { ["Retry-After"] = header };
        var apiCalls = 0;
        var api = new StubHandler(_ => Interlocked.Increment(ref apiCalls) == 1
            ? StubHandler.Json(new Route("""{"rc":"RATE_LIMITED"}""", 429, throttle))
            : StubHandler.Json(new Route("""{"databases":[]}""", 200)));
        using var apiClient = Stub.Client(api, new VpnDetectionClientOptions { Retries = 1 });

        var apiFailure = await Record.ExceptionAsync(
            () => apiClient.Database.ListAsync().WaitAsync(TimeSpan.FromSeconds(20)));

        Assert.Equal(isADate ? 2 : 1, api.Calls.Count);
        AssertSpentUnlessADate(apiFailure, isADate);

        var storageCalls = 0;
        var storage = new StubHandler(request => request.RequestUri!.Host != "storage.test"
            ? StubHandler.Json(new Route(
                "", 302, new Dictionary<string, string> { ["Location"] = "https://storage.test/blob" }))
            : Interlocked.Increment(ref storageCalls) == 1
                ? StubHandler.Json(new Route("", 429, throttle))
                : StubHandler.Json(new Route("data", 200)));
        using var storageClient = Stub.Client(storage, new VpnDetectionClientOptions { Retries = 1 });

        var storageFailure = await Record.ExceptionAsync(() => storageClient.Database
            .DownloadBytesAsync("vpn_ip_extended_v1", DatabaseFormat.Mmdb).WaitAsync(TimeSpan.FromSeconds(20)));

        Assert.Equal(isADate ? 2 : 1, storage.Calls.Count(call => call == "/blob"));
        AssertSpentUnlessADate(storageFailure, isADate);

        var oauthCalls = 0;
        var oauth = new StubHandler(_ => Interlocked.Increment(ref oauthCalls) == 1
            ? StubHandler.Json(new Route("busy", 429, throttle))
            : StubHandler.Json(new Route(
                """{"issuer":"a","authorization_endpoint":"b","token_endpoint":"c"}""", 200)));
        using var oauthClient = Stub.Client(oauth, new VpnDetectionClientOptions { Retries = 1 });

        var oauthFailure = await Record.ExceptionAsync(
            () => oauthClient.Oauth.MetadataAsync().WaitAsync(TimeSpan.FromSeconds(20)));

        Assert.Equal(isADate ? 2 : 1, oauth.Calls.Count);
        AssertSpentUnlessADate(oauthFailure, isADate);
    }

    private static void AssertSpentUnlessADate(Exception? failure, bool isADate)
    {
        if (isADate)
        {
            Assert.Null(failure);
            return;
        }
        var error = Assert.IsType<VpnDetectionException>(failure);
        Assert.Equal(ErrorKind.QuotaExceeded, error.Kind);
        Assert.Equal(429, error.StatusCode);
    }

    // 5.2.2 sent `(DatabaseFormat)99` as `format=99` for the API to refuse a round trip later, and
    // from 6.0.0 a format is any string. One this release was not built with, another case of one
    // it was, and a null are refused before any request, and before a download creates anything on
    // disk.
    [Theory]
    [InlineData("parquet")]
    [InlineData("MMDB")]
    [InlineData(null)]
    public async Task AnUnpublishedFormatIsRefusedBeforeAnyRequest(string? value)
    {
        var handler = new StubHandler(_ => StubHandler.Json(new Route("""{"rc":"BAD_REQUEST"}""", 400)));
        using var client = Stub.Client(handler);
        var undefined = value is null ? null! : new DatabaseFormat(value);
        var path = Path.Combine(TempDir(), "dataset.mmdb");

        await Assert.ThrowsAnyAsync<ArgumentException>(
            () => client.Database.ChecksumsAsync("vpn_ip_extended_v1", undefined));
        await Assert.ThrowsAnyAsync<ArgumentException>(
            () => client.Database.DownloadUrlAsync("vpn_ip_extended_v1", undefined));
        await Assert.ThrowsAnyAsync<ArgumentException>(
            () => client.Database.DownloadBytesAsync("vpn_ip_extended_v1", undefined));
        await Assert.ThrowsAnyAsync<ArgumentException>(
            () => client.Database.DownloadAsync("vpn_ip_extended_v1", undefined, path));

        Assert.Empty(handler.Calls);
        Assert.False(File.Exists(path));
        Assert.False(File.Exists(path + ".part"));
    }

    // Recognisable bytes rather than zeroes, so a copy that dropped or reordered a chunk shows up
    // as a mismatch instead of matching by accident. Two chunks and a bit, to cross the buffer.
    private static byte[] Payload()
    {
        var bytes = new byte[(64 * 1024 * 2) + 1234];
        new Random(20260904).NextBytes(bytes);
        return bytes;
    }

    private static string TempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "vpndetection-tests-" + Guid.NewGuid().ToString("n"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}

// A real HTTP origin that answers the download endpoint with a 302 to a SECOND origin, so "the
// client followed the redirect" is observable rather than assumed. Two origins, because that is
// what production does: the API redirects to object storage on another host.
//
// Storage is a raw socket rather than an HttpListener, so a response can be malformed on purpose:
// promise a gigabyte and never finish it, or declare a length and stop half way through it.
internal sealed class RedirectingServer : IDisposable
{
    private readonly HttpListener api = new();
    private readonly TcpListener storage;
    private readonly byte[]? payload;
    private readonly bool truncate;
    private readonly long? declared;
    private readonly TimeSpan stall;
    private readonly int refusals;
    private readonly List<Socket> held = new();

    /// <summary>An origin whose storage stalls: a gigabyte promised, one byte sent, never closed.</summary>
    /// <remarks>
    /// Anything that READS that body blocks forever rather than merely being slow, which is what
    /// makes "the redirect was followed" fail a test instead of just costing it time.
    /// </remarks>
    internal RedirectingServer()
        : this(null, false)
    {
    }

    /// <summary>An origin whose storage serves <paramref name="payload"/>, whole or cut short.</summary>
    /// <param name="stall">How long storage pauses part way through the body.</param>
    /// <param name="refusals">How many requests storage answers 503 before it serves the file.</param>
    /// <param name="declared">The Content-Length storage declares, when not the payload's own.</param>
    internal RedirectingServer(
        byte[]? payload, bool truncate, TimeSpan stall = default, int refusals = 0, long? declared = null)
    {
        this.payload = payload;
        this.truncate = truncate;
        this.stall = stall;
        this.declared = declared;
        this.refusals = refusals;
        BaseUrl = $"http://127.0.0.1:{FreePort()}";
        storage = new TcpListener(IPAddress.Loopback, 0);
        storage.Start();
        PayloadUrl = $"http://127.0.0.1:{((IPEndPoint)storage.LocalEndpoint).Port}/dataset.mmdb";
        api.Prefixes.Add($"{BaseUrl}/");
        api.Start();
        _ = Task.Run(ServeApiAsync);
        _ = Task.Run(ServeStorageAsync);
    }

    internal string BaseUrl { get; }

    internal string PayloadUrl { get; }

    internal bool StorageWasAsked => StorageRequests > 0;

    /// <summary>The query string of every request the API was sent, in order.</summary>
    internal List<string> ApiQueries { get; } = new();

    /// <summary>How many times storage was asked for the file.</summary>
    internal int StorageRequests { get; private set; }

    /// <summary>
    /// The Authorization header storage received, or null when it received none.
    /// </summary>
    /// <remarks>
    /// The header, not the key: the presigned URL authorizes itself, so the API key must never
    /// reach this host, and a test that only counted requests would not see it if it did.
    /// </remarks>
    internal string? StorageAuthorization { get; private set; }

    public void Dispose()
    {
        ((IDisposable)api).Dispose();
        storage.Stop();
        lock (held)
        {
            foreach (var socket in held)
            {
                socket.Dispose();
            }
            held.Clear();
        }
    }

    private async Task ServeApiAsync()
    {
        while (api.IsListening)
        {
            HttpListenerContext context;
            try
            {
                context = await api.GetContextAsync();
            }
            catch (Exception)
            {
                return;
            }
            lock (ApiQueries)
            {
                ApiQueries.Add(context.Request.Url?.Query ?? "");
            }
            context.Response.StatusCode = 302;
            context.Response.RedirectLocation = PayloadUrl;
            context.Response.Close();
        }
    }

    private async Task ServeStorageAsync()
    {
        while (true)
        {
            Socket socket;
            try
            {
                socket = await storage.AcceptSocketAsync();
            }
            catch (Exception)
            {
                return;
            }
            lock (held)
            {
                held.Add(socket);
            }
            _ = Task.Run(() => AnswerAsync(socket));
        }
    }

    private async Task AnswerAsync(Socket socket)
    {
        var stream = new NetworkStream(socket, ownsSocket: false);
        var head = await ReadHeadAsync(stream);
        foreach (var line in head.Split("\r\n"))
        {
            if (line.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
            {
                StorageAuthorization = line["Authorization:".Length..].Trim();
            }
        }
        StorageRequests++;

        if (StorageRequests <= refusals)
        {
            await WriteAsync(
                stream, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            await stream.FlushAsync();
            socket.Close();
            return;
        }
        if (payload is null)
        {
            // A gigabyte promised, one byte sent, and the socket held open: a reader hangs.
            await WriteAsync(stream, Header(1_000_000_000));
            await stream.WriteAsync(new byte[] { (byte)'x' });
            await stream.FlushAsync();
            return;
        }
        await WriteAsync(stream, Header(declared ?? payload.Length));
        var sent = truncate ? payload.Length / 2 : payload.Length;
        if (stall > TimeSpan.Zero && sent > 1)
        {
            await stream.WriteAsync(payload.AsMemory(0, 1));
            await stream.FlushAsync();
            await Task.Delay(stall);
            await stream.WriteAsync(payload.AsMemory(1, sent - 1));
        }
        else
        {
            await stream.WriteAsync(payload.AsMemory(0, sent));
        }
        await stream.FlushAsync();
        if (truncate)
        {
            // A clean shutdown short of the declared length, which is the shape HttpClient has to
            // notice: an aborted socket would prove something weaker.
            socket.Shutdown(SocketShutdown.Both);
        }
        socket.Close();
    }

    private static string Header(long length)
        => "HTTP/1.1 200 OK\r\n"
            + "Content-Type: application/octet-stream\r\n"
            + $"Content-Length: {length}\r\n"
            + "Connection: close\r\n\r\n";

    private static Task WriteAsync(Stream stream, string text)
        => stream.WriteAsync(Encoding.ASCII.GetBytes(text)).AsTask();

    private static async Task<string> ReadHeadAsync(Stream stream)
    {
        var head = new StringBuilder();
        var buffer = new byte[1];
        while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            if (await stream.ReadAsync(buffer) == 0)
            {
                break;
            }
            head.Append((char)buffer[0]);
        }
        return head.ToString();
    }

    private static int FreePort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }
}

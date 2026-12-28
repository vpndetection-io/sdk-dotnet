using System.Net;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// A download link the transport cannot fetch or read to its end is this library's own error,
/// whose message and cause hold nothing of the signed link.
/// </summary>
public class DownloadLinkTests
{
    private const string Signature = "X-Amz-Signature=5ec2e7";

    [Theory]
    [InlineData("/file?" + Signature)]
    [InlineData("file?" + Signature)]
    [InlineData("//127.0.0.1:1/file?" + Signature)]
    [InlineData("http://127.0.0.1:99999/file?" + Signature)]
    [InlineData("http://ex ample/file?" + Signature)]
    [InlineData("http://[bad/file?" + Signature)]
    [InlineData("http:///file?" + Signature)]
    [InlineData("ftp://127.0.0.1/file?" + Signature)]
    [InlineData("mailto:x?" + Signature)]
    public async Task ALinkThatCannotBeFetchedIsTheSdksOwnError(string link)
    {
        using var client = Client(link);
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

        foreach (var download in new Func<Task>[]
        {
            () => client.Database.DownloadAsync("bogon_ip_v1", DatabaseFormat.Csvgz, path),
            () => client.Database.DownloadBytesAsync("bogon_ip_v1", DatabaseFormat.Csvgz),
        })
        {
            var error = await Assert.ThrowsAsync<VpnDetectionException>(download);

            Assert.Equal(ErrorKind.ServerError, error.Kind);
            Assert.Null(error.InnerException);
            Assert.DoesNotContain("5ec2e7", error.ToString(), StringComparison.Ordinal);
        }
        Assert.False(File.Exists(path));
        Assert.False(File.Exists(path + ".part"));
    }

    // Only a whole http or https link is handed back: anything less is an answer the client cannot
    // read, retried as an empty one is, and never quoted.
    [Theory]
    [InlineData("/dl/x?" + Signature)]
    [InlineData("//storage.test/x?" + Signature)]
    [InlineData("x?" + Signature)]
    [InlineData("http:///x?" + Signature)]
    [InlineData("http:/storage.test/x?" + Signature)]
    [InlineData("http:\\\\storage.test\\x?" + Signature)]
    [InlineData("file:///x?" + Signature)]
    [InlineData("ftp://storage.test/x?" + Signature)]
    [InlineData("http://storage.test:99999/x?" + Signature)]
    public async Task ALinkThatIsNoWholeUrlIsNeverHandedBack(string link)
    {
        var handler = new StubHandler(_ => StubHandler.Json(
            new Route("", 302, new Dictionary<string, string> { ["Location"] = link })));
        using var client = Stub.Client(handler, new VpnDetectionClientOptions { Retries = 1 });

        var error = await Assert.ThrowsAsync<VpnDetectionException>(
            () => client.Database.DownloadUrlAsync("bogon_ip_v1", DatabaseFormat.Csvgz));

        Assert.Equal(ErrorKind.ServerError, error.Kind);
        Assert.Equal(302, error.StatusCode);
        Assert.True(error.Retryable);
        Assert.Equal(2, handler.Calls.Count);
        Assert.DoesNotContain("5ec2e7", error.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://storage.test/x?" + Signature)]
    [InlineData("HTTPS://storage.test/x?" + Signature)]
    public async Task AWholeLinkIsHandedBackAsServed(string link)
    {
        using var client = Client(link);

        Assert.Equal(link, await client.Database.DownloadUrlAsync("bogon_ip_v1", DatabaseFormat.Csvgz));
    }

    // The transport's own error for a port nothing listens on names the host, never the query.
    [Fact]
    public async Task AClosedPortIsANetworkErrorThatLeavesOutTheLink()
    {
        using var client = Client("http://127.0.0.1:1/file?" + Signature);

        var error = await Assert.ThrowsAsync<VpnDetectionException>(
            () => client.Database.DownloadBytesAsync("bogon_ip_v1", DatabaseFormat.Csvgz));

        Assert.Equal(ErrorKind.Network, error.Kind);
        Assert.DoesNotContain("5ec2e7", error.ToString(), StringComparison.Ordinal);
    }

    // What the caller's own handler raises is theirs, never read as a bad link.
    [Fact]
    public async Task AFailureInTheCallersHandlerStaysWhatItWas()
    {
        using var client = Client("http://broken.test/file?" + Signature);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            () => client.Database.DownloadBytesAsync("bogon_ip_v1", DatabaseFormat.Csvgz));

        Assert.Equal("the token provider is not configured", error.Message);
    }

    // A full disk or a missing folder is the caller's, and stays what it was.
    [Fact]
    public async Task AFolderThatDoesNotExistStaysAnIOException()
    {
        using var client = Client("http://storage.test/file?" + Signature);
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName(), "database.csv.gz");

        await Assert.ThrowsAsync<DirectoryNotFoundException>(
            () => client.Database.DownloadAsync("bogon_ip_v1", DatabaseFormat.Csvgz, path));
    }

    // Answers the API's download with the link, and sends the link itself through .NET's own
    // transport unless it names the stand-in storage host.
    private static VpnDetectionClient Client(string link)
    {
        var handler = new Routed(link);
        return new VpnDetectionClient(
            new HttpClient(handler),
            new VpnDetectionClientOptions { ApiKey = "k", BaseUrl = "http://api.test", Retries = 0 });
    }

    private sealed class Routed(string link) : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false })
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.Host == "api.test")
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Found) { RequestMessage = request };
                redirect.Headers.TryAddWithoutValidation("Location", link);
                return Task.FromResult(redirect);
            }
            if (request.RequestUri.Host == "broken.test")
            {
                throw new InvalidOperationException("the token provider is not configured");
            }
            return request.RequestUri.Host == "storage.test"
                ? Task.FromResult(new HttpResponseMessage { Content = new ByteArrayContent([1, 2, 3]) })
                : base.SendAsync(request, cancellationToken);
        }
    }
}

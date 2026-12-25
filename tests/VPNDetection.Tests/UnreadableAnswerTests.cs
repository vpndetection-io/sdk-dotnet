using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// The shared <c>retryAfter</c> and <c>unreadable</c> cases, served by a local origin so each answer
/// is read as the wire delivers it.
/// </summary>
public class UnreadableAnswerTests
{
    [Fact]
    public async Task EveryRetryAfterIsReadAsAWaitABackoffOrASpentQuota()
    {
        var section = Corpus.Data.GetProperty("retryAfter");
        var body = section.GetProperty("body").GetRawText();
        var failures = new List<string>();

        foreach (var entry in section.GetProperty("cases").EnumerateArray())
        {
            var value = entry.GetProperty("value").GetString()!;
            var expect = entry.GetProperty("expect").GetString()!;
            using var origin = new Origin("429 Too Many Requests", $"Retry-After: {value}\r\n", body);
            using var client = origin.Client();
            var clock = Stopwatch.StartNew();

            var error = await Assert.ThrowsAsync<VpnDetectionException>(
                () => client.LookupAsync("8.8.8.8", TestContext.Current.CancellationToken)
                    .WaitAsync(TimeSpan.FromSeconds(10)));

            var (kind, requests) = expect == "quota"
                ? (ErrorKind.QuotaExceeded, 1)
                : (ErrorKind.RateLimited, 2);
            if (error.Kind != kind || origin.Requests != requests || clock.Elapsed > TimeSpan.FromSeconds(5))
            {
                failures.Add($"retryAfter/{value}: {error.Kind} after {origin.Requests} in {clock.Elapsed}, "
                    + $"want {expect}");
            }
        }

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [Fact]
    public async Task A200ThatIsNotTheAnswerIsARetriedServerError()
    {
        var section = Corpus.Data.GetProperty("unreadable");
        var failures = new List<string>();

        foreach (var entry in section.GetProperty("controls").EnumerateArray())
        {
            using var origin = new Origin("200 OK", "", entry.GetProperty("text").GetString()!);
            using var client = origin.Client();
            var error = await Record.ExceptionAsync(
                () => client.LookupAsync("8.8.8.8", TestContext.Current.CancellationToken));
            if (error is not null)
            {
                failures.Add($"unreadable/{entry.GetProperty("name")}: {error.Message}, want an answer");
            }
        }
        foreach (var entry in section.GetProperty("cases").EnumerateArray())
        {
            using var origin = new Origin("200 OK", "", entry.GetProperty("text").GetString()!);
            using var client = origin.Client();
            var error = await Record.ExceptionAsync(
                () => client.LookupAsync("8.8.8.8", TestContext.Current.CancellationToken));
            if (error is not VpnDetectionException
                {
                    Kind: ErrorKind.ServerError, Retryable: true, StatusCode: 200,
                } || origin.Requests != 2)
            {
                failures.Add($"unreadable/{entry.GetProperty("name")}: {error?.Message ?? "answered"} after "
                    + $"{origin.Requests}, want server_error");
            }
        }

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    // Answers every request the same, one connection each, and counts them.
    private sealed class Origin : IDisposable
    {
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private int requests;

        internal Origin(string status, string headers, string body)
        {
            var answer = Encoding.UTF8.GetBytes($"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                + $"{headers}Content-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}");
            listener.Start();
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    using var socket = await listener.AcceptSocketAsync();
                    Interlocked.Increment(ref requests);
                    var request = new byte[8192];
                    var got = 0;
                    while (!Encoding.ASCII.GetString(request, 0, got).Contains("\r\n\r\n", StringComparison.Ordinal))
                    {
                        got += await socket.ReceiveAsync(request.AsMemory(got), SocketFlags.None);
                    }
                    await socket.SendAsync(answer, SocketFlags.None);
                    socket.Shutdown(SocketShutdown.Send);
                }
            });
        }

        internal int Requests => Volatile.Read(ref requests);

        internal VpnDetectionClient Client() => new(new VpnDetectionClientOptions
        {
            BaseUrl = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}",
            CacheEnabled = false,
            Retries = 1,
        });

        public void Dispose() => listener.Stop();
    }
}

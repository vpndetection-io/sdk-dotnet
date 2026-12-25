using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

/// <summary>
/// The address is a path of its own on the API, so a text that is no address is refused before
/// anything is sent: <c>myip</c> would answer for the caller's own address.
/// </summary>
public class NotAddressTests
{
    private const string Refusal = "not a valid IP address";

    // Answers any lookup, as the API answers the caller's own at /myip.
    private static StubHandler Answering()
        => new(_ => StubHandler.Json(new Route(Stub.LookupBody("8.8.8.8"))));

    [Fact]
    public async Task TextThatIsNoAddressIsRefusedWithNothingSent()
    {
        var handler = Answering();
        using var client = Stub.Client(handler);
        var section = Corpus.Data.GetProperty("notAddresses");
        var failures = new List<string>();

        foreach (var entry in section.GetProperty("texts").EnumerateArray())
        {
            var text = entry.GetString()!;
            foreach (var options in new LookupOptions?[] { null, new() { UserAgent = "Googlebot" } })
            {
                var sent = handler.Calls.Count;
                var error = await Record.ExceptionAsync(() => client.LookupAsync(text, options));
                if (error is not VpnDetectionException
                    {
                        Kind: ErrorKind.BadRequest, Retryable: false, StatusCode: null,
                    } refused
                    || !refused.Message.StartsWith(Refusal, StringComparison.Ordinal)
                    || (text.Trim().Length > 2 && refused.Message.Contains(text, StringComparison.Ordinal))
                    || handler.Calls.Count != sent)
                {
                    failures.Add($"'{text}': {error?.Message ?? "answered"}, {handler.Calls.Count - sent} sent");
                }
            }
        }

        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [Theory]
    [InlineData("[2606:4700:4700::1111]")]
    [InlineData("8.8.8.8:443")]
    [InlineData("fe80::1%")]
    [InlineData("[fe80::1%]")]
    [InlineData("2606:4700:4700::1111%")]
    [InlineData("::ffff:8.8.8.8%")]
    [InlineData("::1%")]
    public async Task ABracketAPortAndAnEmptyZoneAreNoAddress(string text)
    {
        var handler = Answering();
        using var client = Stub.Client(handler);

        Assert.False(client.IsBogon(text));
        var error = await Assert.ThrowsAsync<VpnDetectionException>(() => client.LookupAsync(text));

        Assert.Equal(Refusal, error.Message);
        Assert.Empty(handler.Calls);
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("8.8.8.8")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::1.2.3.4")]
    [InlineData("64:ff9b::8.8.8.8")]
    [InlineData("2001:DB8::")]
    [InlineData("2606:4700:4700:0000:0000:0000:0000:1111")]
    [InlineData("0000:0000:0000:0000:0000:ffff:255.255.255.255")]
    [InlineData("2606:4700:4700::1111%eth0")]
    [InlineData("::ffff:8.8.8.8")]
    public async Task EveryFormOfAnAddressIsStillAnswered(string ip)
    {
        using var client = Stub.Client(Answering());

        await client.LookupAsync(ip);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMiddlewareFailsOpenOnAnotherCallsNameWithNothingSent(bool failClosed)
    {
        var handler = Answering();
        var warnings = new List<string>();
        var core = new Core<string>(
            new MiddlewareOptions<string>
            {
                Client = Stub.Client(handler),
                BlockCondition = [new Condition { ["is_vpn"] = true }],
                FailClosed = failClosed,
                OnWarn = warnings.Add,
                OnError = warnings.Add,
            },
            ip => ip);

        var lookup = await core.EvaluateAsync("myip");

        Assert.Equal(ErrorKind.BadRequest, lookup!.Error!.Kind);
        Assert.Null(lookup.Result);
        Assert.Equal(failClosed, lookup.Blocked);
        Assert.Empty(handler.Calls);
        Assert.Empty(warnings);
    }
}

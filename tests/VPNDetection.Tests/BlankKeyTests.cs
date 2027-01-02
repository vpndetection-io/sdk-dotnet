using VPNDetection.Middleware;

using Xunit;

namespace VPNDetection.Tests;

// Console.Error is shared by every test in this process.
[Collection(nameof(NothingBeside))]
public class BlankKeyTests
{
    [Theory]
    [InlineData("")]
    [InlineData(" \t ")]
    [InlineData("\f\v\u00a0\u0085")]
    public async Task ABlankKeyWarnsOnceEvenWhenTheClientIsUsedByMiddleware(string key)
    {
        using var errors = new StringWriter();
        var previous = Console.Error;
        try
        {
            Console.SetError(errors);
            var warnings = new List<string>();
            var handler = new StubHandler(request =>
            {
                Assert.False(request.Headers.Contains("Authorization"));
                return StubHandler.Json(new Route(Stub.LookupBody("8.8.8.8")));
            });
            var options = new VpnDetectionClientOptions { ApiKey = key };
            using var client = Stub.Client(handler, options);
            using var another = Stub.Client(handler, options);
            Assert.Contains("ApiKey", errors.ToString(), StringComparison.Ordinal);
            var core = new Core<string>(new MiddlewareOptions<string>
            {
                Client = client,
                OnWarn = warnings.Add,
            }, ip => ip);
            Assert.Equal("8.8.8.8", (await core.EvaluateAsync("8.8.8.8"))!.Result!.Ip);
            Assert.Single(handler.Calls);
            Assert.Empty(warnings);
            Assert.Single(errors.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));

            errors.GetStringBuilder().Clear();
            _ = new Core<string>(new MiddlewareOptions<string> { ApiKey = key, OnWarn = warnings.Add }, ip => ip);
            Assert.Contains("ApiKey", Assert.Single(warnings), StringComparison.Ordinal);
            using var omitted = new VpnDetectionClient();
            using var padded = new VpnDetectionClient(new VpnDetectionClientOptions { ApiKey = "  padded  " });
            Assert.Empty(errors.ToString());
        }
        finally
        {
            Console.SetError(previous);
        }
    }
}

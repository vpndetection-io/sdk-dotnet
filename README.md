# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) VPNDetection .NET Client Library

[![NuGet](https://img.shields.io/nuget/v/VPNDetection.svg)](https://www.nuget.org/packages/VPNDetection)
[![license](https://img.shields.io/nuget/l/VPNDetection.svg)](LICENSE)

VPN, proxy, Tor and relay checks for .NET services: one async client you register once, with cancellation, a cache and typed answers. Give it the IP address somebody came from, and [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) says what that person is behind, so your code can let them through or ask a question first.

## Getting Started

```bash
dotnet add package VPNDetection
```

It needs .NET 8 or newer, so it won't load in .NET Framework. The code reads your API key from `VPNDETECTION_API_KEY`. [A free key](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) asks for no card, and runs everything below that isn't marked as a paid plan's.

Say you rent out vans. Somebody books one at midnight, the site says thank you, and the van leaves at nine. A background job has all night to work out whether the desk should ring them first:

```csharp
using VPNDetection;

var apiKey = Environment.GetEnvironmentVariable("VPNDETECTION_API_KEY");
ArgumentException.ThrowIfNullOrWhiteSpace(apiKey, "VPNDETECTION_API_KEY");

using var client = new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = apiKey,
});

async Task<string> ReviewAsync(string ip, CancellationToken ct = default)
{
    Result renter;
    try
    {
        renter = await client.LookupAsync(ip, ct);
    }
    catch (VpnDetectionException e)
    {
        Console.Error.WriteLine($"booking not checked: {e.Kind}");
        return "record"; // no answer: keep the booking, and note that nobody checked it
    }

    return renter switch
    {
        { IsRelay: true } => "allow",                // an iPhone on Private Relay, or somebody at work
        { IsTor: true } or { IsVpn: true } => "ask", // the desk rings before the van goes out
        _ => "allow",
    };
}

Console.WriteLine(await ReviewAsync("77.243.191.195")); // ask: a VPN server in Brussels
```

`IsRelay` is the first arm on purpose. Those people aren't hiding from you, and many of their addresses are flagged as servers too, so a rule that reads `IsHosting` before it turns them away. What suits a booking may not suit a login or a payment, so there's [a table with all of them](https://docs.vpndetection.io/guides?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet).

All three flags come with a free key, and so do `renter.Location?.CountryName` and `renter.Asn?.Name`. Proxies, servers and the name of the VPN (`renter.Vpn?.ProviderName`) take [a paid plan that answers them](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet).

A residential or mobile proxy answer can also say how it matched. When `renter.Resproxy?.Match` is `ProxyDetailMatch.Block`, nobody saw this exact IPv6 address in the network: it was another address in the same home or phone, in the last 7 days. `ProxyDetailMatch.Address` means this address itself.

For a web app there's [middleware for ASP.NET Core](https://docs.vpndetection.io/sdks/aspnet-core?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet), which has the answer ready before your endpoint runs.

## A `bool?` has a third value

`if (renter.IsVpn)` doesn't compile, because every flag except `IsBogon` is a `bool?`. The third value, `null`, means that your plan doesn't answer this question and nobody looked. The quick cure, `renter.IsHosting ?? false`, turns "nobody looked" into "no" and never tells you.

A property pattern says which of the three you mean:

| Pattern | It matches when |
| --- | --- |
| `{ IsHosting: true }` | the address is a server's |
| `{ IsHosting: false }` | we checked, and it isn't |
| `{ IsHosting: null }` | your key's plan has no such field |

So refuse on `true` and trust on `false`. A rule written as `IsHosting != true` trusts everybody on a free key. [Which plan has which field](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) tells you what yours leaves out.

## Register it once

The cache and the open connections live in the client, so there should be one for the whole app:

```csharp
builder.Services.AddSingleton(_ => new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = builder.Configuration["VPNDETECTION_API_KEY"]
        ?? throw new InvalidOperationException("VPNDETECTION_API_KEY is not set"),
}));
```

On a server this reads the environment variable. On your own machine `dotnet user-secrets set VPNDETECTION_API_KEY YOUR_API_KEY` answers to the same name, and the key stays out of your repository. (A project without secrets needs `dotnet user-secrets init` first, and they're read in the `Development` environment alone.)

`AddHttpClient<VpnDetectionClient>()` compiles too, but a typed client is made anew wherever it's injected, so it never remembers anybody. Its factory also logs the URL of each request, and the visitor's address is in it. If you need a handler of your own, for a private certificate say, give it to the singleton in its options:

```csharp
HttpClient = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
{
    Timeout = TimeSpan.FromSeconds(10), // used in place of RequestTimeout
},
```

Redirects have to stay off, or database downloads fail. For an outbound proxy you need none of this, since .NET picks `HTTPS_PROXY` up by itself.

## Catch it inside the loop

Here is the job from the first example as a hosted service, with `ReviewAsync` moved into a class called `Reviewer`:

```csharp
using System.Threading.Channels;

public sealed class BookingReview(ChannelReader<Booking> bookings, Reviewer reviewer) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        await foreach (var booking in bookings.ReadAllAsync(stopping))
        {
            booking.Outcome = await reviewer.ReviewAsync(booking.Ip, stopping);
        }
    }
}
```

An exception that gets out of `ExecuteAsync` stops the whole host, along with any web app in it. That is why `ReviewAsync` does its own catching, one booking at a time.

It catches `VpnDetectionException` and nothing wider, because a canceled token arrives as the usual `OperationCanceledException`, which has to get through for the host to shut down. A timeout is not one of those. `HttpClient` has taught us all to expect a `TaskCanceledException` there, and here it's a `VpnDetectionException` whose `Kind` is `Network`.

In an endpoint, pass `HttpContext.RequestAborted`, so that a visitor who leaves takes their lookup with them.

## What to do with the job

| `e.Kind` | Try this booking again? |
| --- | --- |
| `Network`, `ServerError` | in a few minutes. The client has made three attempts by now |
| `RateLimited` | once `e.RetryAfter` has passed |
| `QuotaExceeded` | not until [your quota resets](https://docs.vpndetection.io/get-started/sdks?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet#when-your-quota-is-used). Tell whoever looks after the account |
| `Unauthorized` | no. The key is wrong, revoked or expired |
| `Forbidden` | no. The key lacks a permission, or this server isn't on its list of addresses |
| `BadRequest` | no. The text is no IP address, or the call takes a paid plan |

In code, `e.Retryable` is true for the first two rows. (`CappedAnswerException` counts as `QuotaExceeded`. It's for an answer the API has cut short, and today it sends none.)

Three attempts can take a minute and a half. That's fine for a job and far too long for somebody waiting at a form. For them, pass `new LookupOptions { RequestTimeout = TimeSpan.FromSeconds(2), Retries = 0 }`, and settle beforehand [what happens without one](https://docs.vpndetection.io/get-started/production?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet).

## Go through last month's bookings

```csharp
var answers = await client.LookupBatchAsync(File.ReadLines("bookings.txt"));

foreach (var (ip, answer) in answers)
{
    Console.WriteLine(answer switch
    {
        { Error: { } error } => $"{ip}: no answer, {error.Message}",
        { Result: { IsVpn: true } and not { IsRelay: true } } => $"{ip}: a VPN",
        _ => $"{ip}: nothing to ask about",
    });
}
```

What you get back is a dictionary in the order of your file, with each address once. If a line is no address, its entry holds the error and the others hold their answers. When your quota runs out halfway, the addresses it didn't reach have an `Error` whose `Kind` is `QuotaExceeded`, so you can save the rest and ask about those later. `GetResultOrThrow()` on an entry is for when you'd rather it threw.

The list can be as long as you like and goes out a thousand addresses at a time, or fewer where its lines are very long. That is for paid plans, though. With a free key every public address comes back as a `BadRequest`, so there you call `LookupAsync` in a loop. `BatchOptions` sets the retries, the timeout and how many requests run at once.

## Ask about a crawler

```csharp
var caller = await client.LookupAsync(ip, new LookupOptions { UserAgent = userAgent });
var genuine = caller.UserAgent?.Verdict == Verdict.Verified;
```

On a plan that answers it, `Verified` means the crawler's owner vouches for this address, and `Spoofed` that somebody has borrowed the name. [What to do about each](https://docs.vpndetection.io/guides/verify-crawlers?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) is a guide of its own. Send the agent only when it names a crawler, because the same address is looked up again for every agent you send with it. For a batch they go in `BatchOptions.UserAgents`, by address.

`Verdict` looks like an enum and isn't one, so compare it with `==`, since a `case Verdict.Verified:` won't compile. `Standing` and `DatabaseFormat` are made the same way. When the API gains a value your version has never heard of, you get it as text in `Value`, with `IsKnown` false, and the call goes on working.

## What the client does by itself

| `VpnDetectionClientOptions` | Default | What it's for |
| --- | --- | --- |
| `CacheTtl`, `CacheSize` | an hour, 10,000 addresses | asking about the same person again uses no quota |
| `CacheEnabled` | `true` | `false` asks every time |
| `RequestTimeout` | 30 seconds | the longest one attempt may take |
| `Retries` | 2 | how often it tries again when the trouble may be over by then |
| `Concurrency` | 8 | requests in flight during a batch |

It also answers private and reserved addresses itself, with `IsBogon` true and no request. `Bogon.IsBogon(ip)` asks that question on its own. If it's true of your customers, you've stored [your load balancer's address](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) and not theirs.

## Watch the quota from a health check

```csharp
using Microsoft.Extensions.Diagnostics.HealthChecks;
using VPNDetection;

public sealed class QuotaCheck(VpnDetectionClient client) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken ct = default)
    {
        try
        {
            var quick = new LookupOptions { RequestTimeout = TimeSpan.FromMilliseconds(500), Retries = 0 };
            var usage = (await client.MyEntitlementAsync(quick, ct)).Usage;
            return usage.HardLimit is { } stop && usage.Requests > 0.8 * stop
                ? HealthCheckResult.Degraded($"VPNDetection quota nearly used, resets {usage.WindowEnd:u}")
                : HealthCheckResult.Healthy();
        }
        catch (VpnDetectionException e)
        {
            return HealthCheckResult.Degraded($"VPNDetection: {e.Kind}");
        }
    }
}
```

Add it with `builder.Services.AddHealthChecks().AddCheck<QuotaCheck>("vpndetection")`. Report `Degraded` and never `Unhealthy`, because ASP.NET Core answers the second with a `503`, and your orchestrator would go and restart a healthy app over a used-up quota. The half second is there for the same reason. Kubernetes gives a probe one second unless you say otherwise, and with the client's own settings this check takes a minute and a half on a day when we can't be reached.

At `HardLimit` you stop getting answers, and a `null` there means you never do. Your plan is in the same answer, with a `Name` to print and a `Key` to compare, since a name can be changed. To [allow a key from your server alone](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) you need the server's own address as we see it. `MyIpAsync()` looks it up, and counts as a lookup.

## Keep a database file up to date

Some checks can't wait for a network call, or aren't allowed to make one. `client.Database` downloads the lists themselves. Every organization has Tor IP from the start, so the key you were given at sign-up can fetch it today (any other key has to have the `db.download` permission):

```csharp
using System.Security.Cryptography;
using VPNDetection;

public sealed class TorFile(VpnDetectionClient client, ILogger<TorFile> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        using var daily = new PeriodicTimer(TimeSpan.FromDays(1));
        do
        {
            try
            {
                await RefreshAsync("tor_ip_v1", "tor_ip_v1.mmdb", stopping);
            }
            catch (Exception e) when (e is VpnDetectionException or IOException or UnauthorizedAccessException)
            {
                log.LogError(e, "Still using the last Tor file");
            }
        }
        while (await daily.WaitForNextTickAsync(stopping));
    }

    private async Task RefreshAsync(string id, string path, CancellationToken ct)
    {
        var published = await client.Database.ChecksumsAsync(id, DatabaseFormat.Mmdb, ct);
        if (File.Exists(path))
        {
            await using var file = File.OpenRead(path);
            var ours = Convert.ToHexString(await SHA256.HashDataAsync(file, ct));
            if (ours.Equals(published.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return; // already the newest build
            }
        }
        await client.Database.DownloadAsync(id, DatabaseFormat.Mmdb, path, ct);
    }
}
```

`DownloadAsync` writes next to the old file and moves the new one into its place once every byte is there. A transfer that breaks off is an `IOException`, and a folder your app may not write to is an `UnauthorizedAccessException`. In many containers `/app` is such a folder, so give the file a path on a volume. On Windows a file can't be replaced while a reader has it open, so have your reader load the database into memory.

- `ListAsync()` has each database and your `Standing` with it. The IDs to download are in its `Versions`. If one you want isn't licensed, [ask for an evaluation](https://vpndetection.io/contact?purpose=evaluation&subject=Evaluation+license&utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet).
- `DownloadUrlAsync` returns a link for some other tool, good for a short while. `DownloadBytesAsync` returns the whole file as an array, which is fine for a small one.
- `new DownloadOptions { Build = ... }` takes the exact build that [a webhook](https://docs.vpndetection.io/integrations/webhooks?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) announced, for the seven days it's kept.

[Fetching files over the API](https://docs.vpndetection.io/integrations/database-api?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) goes further into this, and [opening one](https://docs.vpndetection.io/database/formats?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) is a page as well.

## For apps that sign people in

Skip this if the key is yours. `client.Oauth` is for software that other people run, each with a VPNDetection account of their own, so that they sign in rather than paste a key. Its calls send no key, which means `new VpnDetectionClient()` will do. [This table](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet#scopes) says what each scope allows.

### Sign in with OAuth (device flow)

For a console program, which shows a code that the person types in on another screen:

```csharp
var device = await client.Oauth.DeviceAuthorizationAsync(
    "your-client-id", new DeviceAuthorizationOptions { Scope = "account.read apikeys.read apikeys.reveal" });
Console.WriteLine($"Open {device.VerificationUri} and enter {device.UserCode}");

var tokens = await client.Oauth.PollDeviceTokenAsync("your-client-id", device);
if (tokens.Apikey is null)
{
    throw new InvalidOperationException("Signed in, but no API key came back");
}
using var theirs = new VpnDetectionClient(new VpnDetectionClientOptions { ApiKey = tokens.Apikey });
```

This is reserved for clients we registered, as we did our own CLI. The poll ends in an `OauthAccessDeniedException` when they say no and an `OauthExpiredTokenException` when they take too long. `RevokeAsync("your-client-id", tokens.RefreshToken)` signs them out.

### Sign in with OAuth (authorization code)

For everything else, as long as a browser can come back to it:

```csharp
var pkce = client.Oauth.CreatePkce();
var state = Guid.NewGuid().ToString("N");
var url = client.Oauth.AuthorizationUrl(clientId, redirectUri, pkce.Challenge,
    new AuthorizationUrlOptions { Scope = "apikeys.use", State = state });

// Send the browser to url. It returns to redirectUri with a code and a state: compare the state first.
var tokens = await client.Oauth.ExchangeAuthorizationCodeAsync(clientId, code, pkce.Verifier, redirectUri);
```

A code can be exchanged once. `tokens.AccessToken` works at our [MCP server](https://docs.vpndetection.io/integrations/mcp?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet), where the lookups count on that person's quota, and your app never gets their key, so `tokens.Apikey` is `null`. When the token runs out, `ExchangeRefreshTokenAsync(clientId, tokens.RefreshToken)` returns the next pair. Save it, because each refresh token works once.

### Register a client

If your app publishes a client metadata document, that document's https URL is the `clientId`. Otherwise ask us for one:

```csharp
var registration = await client.Oauth.RegisterAsync(
    ["http://127.0.0.1:8765/callback"], new RegisterOptions { ClientName = "Your App" });
var clientId = registration.ClientId;
```

The redirect may be an https address anybody can reach, or plain http back to the same machine, on whatever port is free. We store nothing until somebody approves the app, so register again if the ID is lost.

## Before you publish trimmed

The library reads JSON by reflection, which the trimmer can't follow, so the package tells it to keep the whole library. An app published with `PublishTrimmed` needs no line of its own.

The library doesn't support Native AOT. A lookup can throw `NotSupportedException` while reading the answer, so `catch (VpnDetectionException)` won't catch it.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet)

## License

This project is licensed under the [MIT License](LICENSE).

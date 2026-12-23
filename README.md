# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) VPNDetection .NET Client Library

[![NuGet](https://img.shields.io/nuget/v/VPNDetection.svg)](https://www.nuget.org/packages/VPNDetection)
[![license](https://img.shields.io/nuget/l/VPNDetection.svg)](LICENSE)

The official .NET client library for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) API.

It tells you whether an IP address is a VPN, residential proxy, Tor node, relay or hosting server.

## Getting Started

```bash
dotnet add package VPNDetection
```

Targets .NET 8 and newer.

## Usage

**Start with a free API key**, no card needed: create one in the [console](https://app.vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet) and pass it in. A free key returns the core fields on its organization's quota: `ip`, `is_vpn`, Tor and relay detection, `is_anycast`, `hostname`, `location` to the country and `asn` (the AS's country and RPKI status included, its `type` not). Past the quota, each lookup throws a `VpnDetectionException` of kind `QuotaExceeded` until the quota resets ([Errors](#errors)). A paid plan answers more fields, at the volume you need ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet)). A field an answer leaves out is `null`, never `false`: [Absent is not false](#absent-is-not-false) explains.

```csharp
using VPNDetection;

using var client = new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = Environment.GetEnvironmentVariable("VPNDETECTION_API_KEY"),
});

try
{
    var result = await client.LookupAsync("45.83.91.1");
    Console.WriteLine(result.IsVpn);              // True
    Console.WriteLine(result.Location?.Country);  // the ISO 3166 country code
    Console.WriteLine(result.Asn?.Name);          // who runs the announcing network
}
catch (VpnDetectionException e) when (e.Kind == ErrorKind.QuotaExceeded)
{
    // The organization's quota is spent: every lookup fails like this until the quota resets.
    Console.WriteLine(e.Message);
}
```

An answer whose `CapReached` is true (none is today) is never returned: it raises a `CappedAnswerException`, so an integration never carries on without the fields it was built on. See [A capped answer raises](#a-capped-answer-raises).

### On a paid plan

A paid plan answers more fields, each plan its own set ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet)): `is_hosting`, `is_cdn` and the five proxy flags as well (`is_ispproxy`, with its `ispproxy` detail, is an ISP proxy: a proxy server in a datacenter, on address space an internet service provider registers or announces), and the provider (its ID and its name), confidence and last-seen detail behind each flag; `is_carrier`, `is_satellite`, `is_ssh`, `is_smtp`, `is_web`, `is_dns_resolver` and `is_bittorrent`, with the detail behind each; `is_bot` (whether a bot such as a crawler uses the address) and `bot` (whose bot it is and whether its operator vouches for the address); the AS's `type`; `user_agent`, when you send the user agent of the request you are deciding on (below); the location's region, city, postal code and coordinates; and the address's `company` and `abuse` contact. A lookup throws `QuotaExceeded` once a key's organization has spent its quota, or a paid key has reached its overage cap ([Errors](#errors)). A field your plan does not answer is absent from the answer.

```csharp
var result = await client.LookupAsync("45.83.91.1");
Console.WriteLine(result.IsVpn);              // True
Console.WriteLine(result.IsHosting);          // True, on a plan that answers it
Console.WriteLine(result.Vpn?.Provider);      // nordvpn, on a plan that answers it
```

### Your own address

```csharp
var result = await client.MyIpAsync();
Console.WriteLine(result.Ip);   // the address we saw this call come from
```

Same answer `LookupAsync` would give for that address, and the same cost against your quota. It is deliberately not cached: which address you are is the whole question, and a machine that moves between networks would otherwise be told where it used to be.

### A visitor's user agent

Pass the `User-Agent` of the request you are deciding on, and on a plan that answers it, the answer says whether this address bears it out: a crawler claiming to be Googlebot from an address Google does not vouch for comes back `Spoofed`.

```csharp
var result = await client.LookupAsync(visitorIp, new LookupOptions { UserAgent = visitorUserAgent });
Console.WriteLine(result.UserAgent?.Agent);     // Googlebot
Console.WriteLine(result.UserAgent?.Kind);      // bot
if (result.UserAgent?.Verdict == Verdict.Verified)
{
    // the agent's operator vouches for this address
}
```

`Verdict` is `Verified`, `Spoofed`, `Unverifiable` (a bot no published list can confirm) or `Not_bot` (a browser, an app or a script). `MyIpAsync` takes one too, and a batch takes each address's in `BatchOptions.UserAgents`, keyed by the address as you list it. The answer is cached on the address and the agent together. `UserAgent` is `null` when none was sent, on an answer from a plan that does not serve it, and for a private address, which is answered locally. The [ASP.NET Core middleware](https://www.nuget.org/packages/VPNDetection.AspNetCore) sends each request's own with `AllowBots` when it names a crawler, and never refuses a verified crawler. Any other agent, or none, is not sent, since its verdict could only be `Not_bot`, and none is sent unless the client address is a public IP address, with no zone, port or bracket. One address is looked up with at most four crawler agents an hour: past those its lookup sends none, and a request passes as a crawler only where the answer's `Bot.Verified` is true.

### Your plan and usage

```csharp
var acct = await client.MyEntitlementAsync();
Console.WriteLine(acct.Plan.Name);        // the plan's name, what to show
Console.WriteLine(acct.Plan.Key);         // the plan's key, what to compare against
Console.WriteLine(acct.Usage.Requests);   // 580
Console.WriteLine(acct.Usage.WindowEnd);  // when the quota resets
```

Usage counts against your organization's quota, from `WindowStart` to `WindowEnd`: the same number a lookup is gated on. `HardLimit` is where answers stop (on the free plan, the quota); `null` means never, the normal state of a paid plan with no overage cap, which is not the same as zero.

Show `Plan.Name` and compare against `Plan.Key`: a plan's name can change, and its key never does.

### Batch lookup

Look up many addresses at once. Bogons and cached answers are handled locally, and everything else goes to the batch endpoint in chunks of up to 1000 addresses, in parallel. The batch endpoint needs a paid plan:

```csharp
var results = await client.LookupBatchAsync(new[] { "45.83.91.1", "8.8.8.8", "1.1.1.1" });

foreach (var (ip, answer) in results)
{
    if (!answer.IsSuccess)
    {
        Console.Error.WriteLine($"{ip}: {answer.Error!.Message}");
        continue;
    }
    Console.WriteLine($"{ip}: {answer.Result!.IsVpn}");
}
```

Results are keyed by address, in the order you first listed each one, so duplicates in your list collapse into a single entry and one address failing never loses the rest: it carries its error as its value, with the status the API would have given that address on its own. An address the API refuses with a `429` carries its own `QuotaExceeded` error, and the rest of the batch is answered. An answer whose `CapReached` is true (none is today) is that address's `CappedAnswerException`, with the answer as its `Result`.

How many chunks are in flight at once, how many times a failed chunk is retried, and how long each attempt at a chunk may take, are configurable per call:

```csharp
var results = await client.LookupBatchAsync(manyIps, new BatchOptions
{
    Concurrency = 4,
    Retries = 4,
    RequestTimeout = TimeSpan.FromSeconds(10),
});
```

### Caching

Answers are cached by default, so repeat lookups of the same address are free:

```csharp
using var client = new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = Environment.GetEnvironmentVariable("VPNDETECTION_API_KEY"),
});

var result = await client.LookupAsync("45.83.91.1");
Console.WriteLine(result.IsVpn);    // True, API request

var result2 = await client.LookupAsync("45.83.91.1");
Console.WriteLine(result2.IsVpn);   // True, no API request, result was cached
```

You can change the default cache variables (max size, TTL, etc) on initialization, or even disable it:

```csharp
using var client = new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = Environment.GetEnvironmentVariable("VPNDETECTION_API_KEY"),
    CacheSize = 50_000,
    CacheTtl = TimeSpan.FromHours(6),
});

using var noCache = new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = Environment.GetEnvironmentVariable("VPNDETECTION_API_KEY"),
    CacheEnabled = false,
});
```

An answer whose `CapReached` is true (none is today) is cached for a minute at most, and each lookup it answers raises `CappedAnswerException` again.

The cache belongs to the client instance, never to the process, because two keys can be on different plans and so entitled to different fields.

### Private and reserved addresses

Private, loopback, link-local, documentation and multicast addresses (and their IPv6 equivalents, including the 6to4 and Teredo ranges) can never be VPN or proxy infrastructure. The library answers them locally, so they cost no request and no quota:

```csharp
var result = await client.LookupAsync("192.168.1.1");
result.IsBogon;   // True, answered locally with no request
result.IsVpn;     // False
```

The check is available on the client, which is handy when your inputs are addresses anyway:

```csharp
client.IsBogon("10.0.0.1");   // True
client.IsBogon("8.8.8.8");    // False
```

It is also available on its own, if you want it without a client:

```csharp
VPNDetection.Bogon.IsBogon("10.0.0.1");   // True
```

### Errors

Failures throw a `VpnDetectionException` carrying a `Kind` and a `Retryable` flag:

```csharp
try
{
    await client.LookupAsync("1.1.1.1");
}
catch (VpnDetectionException e)
{
    Console.Error.WriteLine($"{e.Kind} {e.Retryable} {e.StatusCode}");
}
```

`Kind` is one of `BadRequest`, `Unauthorized`, `Forbidden`, `RateLimited`, `QuotaExceeded`, `ServerError` or `Network`.

Note that `RateLimited` and `QuotaExceeded` both arrive as HTTP 429 and are not the same thing. A rate limit is when the API faces extreme traffic bursts and so retrying later works; but a spent quota lasts until the quota resets (or, for a paid key's overage cap, until it is raised). The library retries rate limits for you, but never a spent quota.

### A capped answer raises

The API answers a spent quota with a `429`, thrown as `QuotaExceeded`. An answer whose `CapReached` is true (none is today) raises a `CappedAnswerException`, a `VpnDetectionException` of kind `QuotaExceeded`, so an integration never runs on without the fields it was built on. It is not retryable and never retried, its `StatusCode` is 200, and `Result` holds the answer:

```csharp
try
{
    var result = await client.LookupAsync(ip);
}
catch (CappedAnswerException e)
{
    var answer = e.Result!;                        // always set on this error
    Console.WriteLine(answer.Location?.Country);   // the answer is still there
    Console.WriteLine(answer.IsVpn);               // null if the answer does not carry it
}
```

It covers `LookupAsync`, `MyIpAsync` and each address in a batch, answered fresh or from the cache. A batch entry's value is that error, as a failing address's is, and the batch returns: `answers[ip].Error`, with `answers[ip].Error.Result` as its answer. A `catch (VpnDetectionException)` still catches it, as does a check on `Kind`; a spent quota that arrives as a 429 stays a plain `VpnDetectionException` of the same kind, with no `Result`. A private address never raises it. No client option turns it off.

Each attempt is abandoned after 30 seconds by default (`RequestTimeout` on the options), which fails as a retryable `Network` error. One call can set its own, longer or shorter:

```csharp
var result = await client.LookupAsync("45.83.91.1", new LookupOptions { RequestTimeout = TimeSpan.FromSeconds(5) });
```

### Database downloads

If your key carries the `db.download` scope, the licensed databases are available through `client.Database`. A license covers a database FAMILY, so the IDs below come from its versions. `DownloadAsync` fetches one to a path, streaming it straight to disk so that nothing bigger than a chunk is ever held in memory; or take the bytes, or the time-limited link to run the transfer yourself:

```csharp
var databases = await client.Database.ListAsync();
var id = databases[0].Versions[0].Id;                                            // "vpn_ip_extended_v1"

var written = await client.Database.DownloadAsync(id, DatabaseFormat.Mmdb, $"{id}.mmdb");
var bytes = await client.Database.DownloadBytesAsync("cdn_ip_v1", DatabaseFormat.Csvgz);
var url = await client.Database.DownloadUrlAsync(id, DatabaseFormat.Mmdb);
```

`DownloadBytesAsync` holds the whole file in memory, and the catalog runs from `cdn_ip_v1` at 10 KB to `resproxy_ip_90d_v1` at 1.79 GB, so use `DownloadAsync` for anything you have not measured.

From 5.11.0, each of the three takes a `DownloadOptions` whose `Build` is the build a `database.updated` webhook names, so the file is the one whose `sha256` the webhook carries rather than whatever is live by the time you ask. Without it you get the live build. A build is kept 7 days, and one pruned since is an `ErrorKind.BadRequest` with status 410:

```csharp
var data = webhook.GetProperty("data"); // a database.updated webhook's JsonElement
var dataset = data.GetProperty("dataset").GetString()!;
await client.Database.DownloadAsync(dataset, DatabaseFormat.Mmdb, $"{dataset}.mmdb",
    new DownloadOptions { Build = data.GetProperty("build").GetString() });
```

### Sign in with OAuth (device flow)

A program running on the person's own machine can let them sign in with a browser and pick one of their API keys, instead of asking them to paste it:

```csharp
using var client = new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = Environment.GetEnvironmentVariable("VPNDETECTION_API_KEY"),
});

var device = await client.Oauth.DeviceAuthorizationAsync(
    "your-client-id", new DeviceAuthorizationOptions { Scope = "account.read apikeys.read apikeys.reveal" });
Console.WriteLine($"Open {device.VerificationUri} and enter {device.UserCode}");

var token = await client.Oauth.PollDeviceTokenAsync("your-client-id", device);
if (token.Apikey is null)
{
    throw new InvalidOperationException("no API key came back: none was picked, or it can't be shown again");
}
using var keyed = new VpnDetectionClient(new VpnDetectionClientOptions { ApiKey = token.Apikey });
```

A denied sign-in throws `OauthAccessDeniedException` and a code that ran out `OauthExpiredTokenException`. `client.Oauth.RevokeAsync("your-client-id", token.RefreshToken)` signs the machine out again. Only a client we registered, such as our CLI, can use the device flow: an app of your own signs people in with the authorization code flow below.

### Dependency injection

Register one shared client. The answer cache lives in the client, so one built per request scope starts empty every time and pays for a lookup the last scope already made. In a web app, bound each lookup tightly too, so an unreachable API costs a request seconds rather than minutes:

```csharp
services.AddSingleton(new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = builder.Configuration["VpnDetection:ApiKey"],
    RequestTimeout = TimeSpan.FromSeconds(2),
    Retries = 0,
}));
```

The client also takes an `HttpClient`, so it can register as a typed client and pick up your handler pipeline, pooling and resilience policies:

```csharp
services.AddSingleton(new VpnDetectionClientOptions { ApiKey = builder.Configuration["VpnDetection:ApiKey"] });
services.AddHttpClient<VpnDetectionClient>(http => http.Timeout = TimeSpan.FromSeconds(2))
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
```

A typed client is transient, so each scope gets a new `VpnDetectionClient` with a cache of its own. `AllowAutoRedirect = false` matters: the database download endpoint answers `302` with the link this library hands back, and .NET's default handler would follow it and fetch the whole database instead. A client that follows redirects is refused with a clear error rather than quietly downloading gigabytes.

A borrowed `HttpClient` keeps its own `Timeout`, 100 seconds unless you set one, so `RequestTimeout` on the options does not apply to it; a per-call `RequestTimeout` still does.

### Sign in with OAuth (authorization code)

An app that can take a browser redirect signs the person in there instead, with a PKCE pair made for that one sign-in:

```csharp
using var client = new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = Environment.GetEnvironmentVariable("VPNDETECTION_API_KEY"),
});
var redirectUri = "http://127.0.0.1:8765/callback";
var pkce = client.Oauth.CreatePkce();

var url = client.Oauth.AuthorizationUrl("your-client-id", redirectUri, pkce.Challenge,
    new AuthorizationUrlOptions { Scope = "apikeys.use", State = "your-state" });
// Open url in the browser. Its redirect to redirectUri carries code and state.
var token = await client.Oauth.ExchangeAuthorizationCodeAsync("your-client-id", code, pkce.Verifier, redirectUri);
```

Check that `state` came back as you sent it before you exchange `code`, which works once. The client ID can also be the https URL of a client metadata document your app serves, and such an app is never handed a key, so `token.Apikey` stays `null`.

### Register a client

An app with no client ID, and no client metadata document to use as one, registers itself, then signs in with the `ClientId` it gets back as the client ID for `AuthorizationUrl` and `ExchangeAuthorizationCodeAsync`:

```csharp
using var client = new VpnDetectionClient(new VpnDetectionClientOptions
{
    ApiKey = Environment.GetEnvironmentVariable("VPNDETECTION_API_KEY"),
});
var registration = await client.Oauth.RegisterAsync(new[] { "http://127.0.0.1:8765/callback" },
    new RegisterOptions { ClientName = "Your App" });
```

Each redirect URI must be https on a public host name, or http on a loopback address, which then matches any port. Nothing is kept until a person approves the client, so an app with no client ID saved can simply register again.

### Absent is not false

A free key's answer leaves out `IsHosting`, `IsCdn`, the five proxy flags (`IsIspproxy` and `Ispproxy` among them), the seven network and service flags from `IsCarrier` to `IsBittorrent`, `IsBot`, `Bot`, `Company`, `Abuse`, the AS's `Type` and the location's finer fields, and of the detail behind each flag it answers only Tor's and relay's. An answer carries `CapReached`: `false` on every answer today; one whose `CapReached` is true is raised, as [A capped answer raises](#a-capped-answer-raises) says. The flags, `IsVpn` and `Asn.Type` are nullable (`bool?`, `string?`), where `null` means "not in this answer" rather than "checked, and no".

```csharp
result.IsHosting ?? false   // when you only want the flag
result.IsHosting is null    // on a free key: not in your plan
result.IsBot is null        // on a free key: not in your plan
result.IsVpn is null        // the answer does not carry it: unknown, never clean
result.Asn?.Type            // null on an answer without it
```

### A value the API adds

A plan's tier, a database's standing and license type, a format and a download's outcome are each a class with a property per value this release knows. A value the API adds later reads as itself rather than failing the call, so compare with `==` and keep a fallback:

```csharp
if (database.Standing == Standing.Licensed) { /* download it */ }
database.Standing.Value    // "licensed", as the API spells it
database.Standing.IsKnown  // false for a value added after this release
Standing.Known             // every value this release knows
```

A format you pass in must be one of `DatabaseFormat.Known`; any other is an `ArgumentOutOfRangeException` before a request is made.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-dotnet)

## License

This project is licensed under the [MIT License](LICENSE).

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Internal;

namespace VPNDetection.Middleware;

/// <summary>How a middleware behaves.</summary>
/// <remarks>
/// Pass an <see cref="ApiKey"/>: a free key answers the core answer on its organization's quota, and
/// a paid plan answers more fields. Everything else is optional.
///
/// <para>Deliberately not sealed: an adapter adds the one or two settings that only its framework
/// has (ASP.NET Core's <c>OnBlocked</c>) by deriving, which keeps a single flat options object at
/// the call site instead of nesting this one inside another.</para>
/// </remarks>
public class MiddlewareOptions<TRequest>
{
    /// <summary>What to do when a condition names a member the plan does not serve.</summary>
    public enum MissingField
    {
        Warn,
        Throw,
        Ignore,
    }

    // Defaults set for a request path rather than for a script: failing open quickly beats holding
    // a visitor while we try again.
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromMilliseconds(2500);
    public const int DefaultRetries = 0;

    /// <summary>
    /// An existing client to use. Prefer this if you already hold one: two clients mean two
    /// caches, and a cache is per instance because two keys can be on different plans and entitled
    /// to different fields.
    /// </summary>
    public VpnDetectionClient? Client { get; set; }

    [JsonConverter(typeof(UnwrittenSecretConverter))]
    public string? ApiKey { get; set; }

    /// <summary>
    /// Where the API is. Ignored when <see cref="Client"/> is set. Serializing these options with
    /// System.Text.Json leaves a <c>user:password@</c> out of it; another serializer writes it.
    /// </summary>
    [JsonConverter(typeof(UnwrittenLoginConverter))]
    public string? BaseUrl { get; set; }

    /// <summary>How long a lookup may hold the request. Ignored when <see cref="Client"/> is set.</summary>
    public TimeSpan Timeout { get; set; } = DefaultTimeout;

    /// <summary>Retry attempts for a transient failure. Defaults to 0, unlike the client's 2.</summary>
    public int Retries { get; set; } = DefaultRetries;

    /// <summary>How the client address is decided. Defaults to the framework's own accessor.</summary>
    [JsonIgnore]
    public Func<TRequest, string?>? IpSelector { get; set; }

    /// <summary>What to block on. Leave it null to only enrich the request.</summary>
    public IReadOnlyList<Condition>? BlockCondition { get; set; }

    /// <summary>Block when the lookup itself fails. Our outage should not become yours.</summary>
    public bool FailClosed { get; set; }

    public MissingField OnMissingField { get; set; } = MissingField.Warn;

    /// <summary>Skip classification for this request entirely.</summary>
    [JsonIgnore]
    public Func<TRequest, bool>? Skip { get; set; }

    /// <summary>
    /// Where warnings go: a misconfiguration, said once, and a lookup that failed with
    /// <c>network</c>, <c>server_error</c> or <c>rate_limited</c>, at most once a minute per
    /// middleware instance. Defaults to Console.Error.
    /// </summary>
    [JsonIgnore]
    public Action<string>? OnWarn { get; set; }

    /// <summary>
    /// Where errors go: a lookup past its quota, and one whose key is refused
    /// (<c>unauthorized</c> or <c>forbidden</c>) or whose base URL is wrong (a <c>404</c>), each at most
    /// once a minute per middleware instance. Defaults to Console.Error.
    /// </summary>
    /// <remarks>
    /// A key past its quota is answered with a 429 <c>quota_exceeded</c> and no answer, and a lookup
    /// the API answers with <c>cap_reached</c> true (none is today) is raised by the client as
    /// <see cref="CappedAnswerException"/>, of the same kind. The middleware treats either as any
    /// failed lookup: the request passes with nothing attached (<see cref="FailClosed"/>
    /// refuses it), so this line is how you learn that your protection has stopped. A lookup that
    /// failed for a passing reason is a warning instead (<see cref="OnWarn"/>), and a
    /// <c>bad_request</c> is logged nowhere, since a visitor can cause one, save a <c>404</c> to an
    /// address with no IPv6 zone: the API answers no address with one, so the base URL is wrong and it
    /// goes here.
    /// </remarks>
    [JsonIgnore]
    public Action<string>? OnError { get; set; }

    /// <summary>
    /// Send the request's own <c>User-Agent</c> with its lookup when it names a crawler, and never
    /// refuse a request whose answer's <see cref="Result.UserAgent"/> verdict is
    /// <see cref="Verdict.Verified"/>, whatever <see cref="BlockCondition"/> matches; the answer is
    /// still attached.
    /// </summary>
    /// <remarks>
    /// Off by default, so the cache holds one answer per address rather than one per agent. Any
    /// other agent is left out. A crawler's agent goes with a public IP address without a zone.
    /// The middleware removes a port and brackets before checking the address.
    /// One address is looked up with at most <see cref="CrawlerAgents.MaxAgentsPerAddress"/> crawler
    /// agents an hour: past those its lookup sends none, and a request passes as a crawler only
    /// where the answer's <c>Bot.Verified</c> is true. <see cref="Lookup.AgentWithheld"/> says when a
    /// crawler's agent was not sent. A <c>user_agent</c> verdict comes only with a
    /// plan that answers it, so on a key whose plan does not nothing is let through and
    /// <see cref="OnMissingField"/> says so once.
    /// A condition naming <c>user_agent</c>
    /// (<c>{ "user_agent": { "verdict": "spoofed" } }</c>) can match only with this on.
    /// </remarks>
    public bool AllowBots { get; set; }
}

/// <summary>
/// The framework-agnostic half of a web middleware: resolve a client address, classify it, and
/// decide whether the condition matched.
/// </summary>
/// <remarks>
/// An adapter - the ASP.NET Core middleware - keeps only the parts that are genuinely
/// framework-shaped and shares everything here, so the shared conformance corpus is asserted once
/// for .NET rather than once per framework.
/// </remarks>
public sealed class Core<TRequest>
{
    private readonly MiddlewareOptions<TRequest> options;
    private readonly VpnDetectionClient client;
    private readonly Func<TRequest, string?> selector;
    private readonly IReadOnlyList<Condition>? condition;
    private readonly ConcurrentDictionary<string, bool> warned = new();
    private readonly ISystemClock? clock;
    private AgentMemory? agents;
    // When each kind of failed lookup last logged, in ticks of the clock; 0 until it has: a spent
    // quota, a refused key, and a failure that passes by itself.
    private long quotaLoggedAt;
    private long refusedLoggedAt;
    private long failedLoggedAt;

    /// <param name="defaultIpSelector">
    /// The framework's own accessor, used when the caller named none.
    /// </param>
    public Core(MiddlewareOptions<TRequest> options, Func<TRequest, string?> defaultIpSelector)
        : this(options, defaultIpSelector, null)
    {
    }

    // The suite moves the clock the crawler agents' hour and the quota log's minute are read from.
    internal Core(
        MiddlewareOptions<TRequest> options, Func<TRequest, string?> defaultIpSelector, ISystemClock? clock)
    {
        this.clock = clock;
        Condition.Validate(options.BlockCondition);
        this.options = options;
        this.condition = options.BlockCondition;
        this.selector = options.IpSelector ?? defaultIpSelector;
        // An unset environment variable reads the same as no key at all, so it is said when built.
        if (options.Client is null && string.IsNullOrWhiteSpace(options.ApiKey))
        {
            Warn("no API key is set, so a block condition may never match. Set the ApiKey option to a "
                + "key from https://app.vpndetection.io");
        }
        this.client = options.Client ?? new VpnDetectionClient(new VpnDetectionClientOptions
        {
            // The middleware has already warned about a blank key through its own handler.
            ApiKey = string.IsNullOrWhiteSpace(options.ApiKey) ? null : options.ApiKey,
            BaseUrl = options.BaseUrl ?? VpnDetectionClient.DefaultBaseUrl,
            RequestTimeout = options.Timeout,
            Retries = options.Retries,
        });
    }

    /// <summary>Whether a condition was configured at all.</summary>
    public bool Blocking => condition is not null;

    /// <summary>
    /// Classify one request. Answers null when <c>Skip</c> claimed it.
    /// </summary>
    /// <remarks>
    /// A failed LOOKUP is not thrown: it lands on <see cref="Lookup.Error"/> and the request is let
    /// through. What CAN throw is a misconfiguration - a condition naming a member the plan does
    /// not serve, with <c>OnMissingField</c> set to Throw.
    /// </remarks>
    public Task<Lookup?> EvaluateAsync(
        TRequest request, CancellationToken cancellationToken = default)
        => EvaluateAsync(request, null, cancellationToken);

    /// <summary>
    /// Classify one request whose own <c>User-Agent</c> header an adapter has read, which
    /// <c>AllowBots</c> sends with the lookup when it names a crawler. Off, the agent is never sent.
    /// </summary>
    public async Task<Lookup?> EvaluateAsync(
        TRequest request, string? userAgent, CancellationToken cancellationToken = default)
    {
        if (options.Skip is not null && options.Skip(request))
        {
            return null;
        }
        string ip = ForwardedAddress.WithoutPort((selector(request) ?? string.Empty).Trim());
        if (ip.Length == 0)
        {
            Warn("could not resolve a client address from this request; pass an IpSelector that "
                + "knows where yours comes from");
            return new Lookup(options.FailClosed, null, null,
                new VpnDetectionException(ErrorKind.BadRequest,
                    "no client address on the request"));
        }
        if (Bogon.IsBogon(ip))
        {
            // Expected in local development. Anywhere else it means a proxy sits in front and its
            // own address is what reached us. A zone is left out: any text may follow its %, a
            // visitor's included.
            Warn($"resolved the client address as {Bogon.Unzoned(ip)}, which is not a public address. If this "
                + "application runs behind a proxy or load balancer, configure its trusted-proxy "
                + "setting or pass an IpSelector that reads your edge's header.", "bogon");
        }

        // Only a crawler's agent can be answered a verdict other than not_bot, and one address is
        // looked up with at most MaxAgentsPerAddress of them an hour. Any text but a public address
        // is remembered nowhere and sends none: a visitor who can write the header it is read from
        // would earn four more per spelling or zone, and have each text kept whole.
        var whole = options.AllowBots ? userAgent?.Trim() : null;
        var header = whole is null ? null : CrawlerAgents.Cut(whole);
        var crawler = !string.IsNullOrEmpty(header) && CrawlerAgents.NamesCrawler(header);
        // The cut can take a crawler's name, so the whole agent is read only where it dropped some.
        // It is read only so far, since a visitor chooses its length.
        var claimed = crawler || (header?.Length < whole?.Length
            && (whole.Length > MaxNameScanChars || CrawlerAgents.NamesCrawler(whole)));
        var address = claimed ? Bogon.PublicAddress(ip) : null;
        var agent = crawler && address is not null ? AgentsOf().Claim(address, header!) : null;
        var withheld = address is not null && agent is null;
        Result result;
        try
        {
            result = await client.LookupAsync(
                ip, agent is null ? null : new LookupOptions { UserAgent = agent }, cancellationToken).ConfigureAwait(false);
        }
        catch (VpnDetectionException e)
        {
            // A lookup past its quota, a 429 or a capped answer, is a failed one like any other: nothing
            // attached, no condition evaluated, and the log is what says so.
            // Zoned as sent: a mapped address goes without its zone.
            LogFailure(e, zoned: Bogon.AsLookedUp(ip).Contains('%', StringComparison.Ordinal));
            return new Lookup(options.FailClosed, ip, null, e) { AgentWithheld = withheld };
        }
        if (condition is not null)
        {
            // A request that sent no agent has no verdict to lack, whatever the plan serves.
            ReportMissing(result, options.AllowBots && agent is null);
        }
        if (agent is not null && !result.IsBogon && result.UserAgent is null)
        {
            Report("AllowBots sent the request's user agent, and the answer carries no user_agent "
                + "verdict, so no crawler is let through: only an answer from a plan that includes it "
                + "carries one.");
        }
        // Past the bound no agent was sent, so the operator's own word for the address is the claim.
        var verified = crawler && (agent is null
            ? result.Bot?.Verified == true
            : result.UserAgent?.Verdict == Verdict.Verified);
        return new Lookup(
            condition is not null && !verified && Condition.Matches(condition, result), ip, result, null)
        {
            AgentWithheld = withheld,
        };
    }

    private AgentMemory AgentsOf()
        => LazyInitializer.EnsureInitialized(ref agents, () => new AgentMemory(clock))!;

    private void ReportMissing(Result result, bool unsentAgent)
    {
        if (options.OnMissingField == MiddlewareOptions<TRequest>.MissingField.Ignore
            || condition is null)
        {
            return;
        }
        IReadOnlyList<string> missing = Condition.MissingMembers(condition, result)
            .Where(member => !(unsentAgent && member == "user_agent"))
            .ToList();
        if (missing.Count == 0)
        {
            return;
        }
        Report($"BlockCondition names {string.Join(", ", missing)}, which your plan does "
            + "not include, so those terms can never match. An absent member means \"not in your "
            + "plan\", not \"checked, and no\".");
    }

    // Says what the plan does not serve as OnMissingField asks: thrown, warned once, or nothing.
    private void Report(string message)
    {
        switch (options.OnMissingField)
        {
            case MiddlewareOptions<TRequest>.MissingField.Ignore:
                return;
            case MiddlewareOptions<TRequest>.MissingField.Throw:
                throw new InvalidOperationException($"vpndetection: {message}");
            default:
                Warn(message);
                return;
        }
    }

    // A failed lookup passes the request with nothing attached, so without a line a site whose key was
    // revoked runs unchecked and nothing says so. A bad_request says nothing, since a visitor can cause
    // one, but for a 404.
    // Neither of the last two lines holds any text of the answer or of the request.
    private void LogFailure(VpnDetectionException error, bool zoned)
    {
        switch (error.Kind)
        {
            case ErrorKind.QuotaExceeded when Due(ref quotaLoggedAt):
                Error("lookup failed with quota_exceeded: " + error.Message + ". The request passes with nothing "
                    + "attached, so no condition is evaluated and nothing is blocked"
                    + (options.FailClosed ? ", and FailClosed refuses it" : "") + ".");
                break;
            case ErrorKind.Unauthorized or ErrorKind.Forbidden when Due(ref refusedLoggedAt):
                var refusal = error.Kind == ErrorKind.Unauthorized ? "unauthorized" : "forbidden";
                Error($"lookup failed with {refusal}: check the API key. {Outcome()}");
                break;
            // No address is answered with a 404, so the path the client asked is not the API's. A
            // zone is free text a visitor may write, and a gateway may answer such a path 404.
            case ErrorKind.BadRequest when error.StatusCode == 404 && !zoned && Due(ref refusedLoggedAt):
                Error("lookup failed with bad_request: the API answered 404, which it never does for an "
                    + $"address, so check the base URL. {Outcome()}");
                break;
            case ErrorKind.Network or ErrorKind.ServerError or ErrorKind.RateLimited when Due(ref failedLoggedAt):
                var kind = error.Kind switch
                {
                    ErrorKind.Network => "network",
                    ErrorKind.ServerError => "server_error",
                    _ => "rate_limited",
                };
                Tell($"lookup failed with {kind}. {Outcome()}");
                break;
        }
    }

    private string Outcome() => options.FailClosed
        ? "The request is refused, as FailClosed asks."
        : "The request passes with nothing attached, so no condition is evaluated and nothing is blocked.";

    // The same failure on every request is one piece of news, so each is logged once a minute however
    // many requests meet it, and the first at once.
    private bool Due(ref long loggedAt)
    {
        var now = (clock?.UtcNow ?? DateTimeOffset.UtcNow).UtcTicks;
        while (true)
        {
            var last = Interlocked.Read(ref loggedAt);
            if (last != 0 && now - last < LogEvery.Ticks)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref loggedAt, now, last) == last)
            {
                return true;
            }
        }
    }

    private void Error(string message)
    {
        if (options.OnError is not null)
        {
            options.OnError(message);
            return;
        }
        Console.Error.WriteLine($"[vpndetection] error: {message}");
    }

    private void Tell(string message)
    {
        if (options.OnWarn is not null)
        {
            options.OnWarn(message);
            return;
        }
        Console.Error.WriteLine($"[vpndetection] {message}");
    }

    private static readonly TimeSpan LogEvery = TimeSpan.FromMinutes(1);

    // The most of an agent read for a crawler's name the cut dropped. A longer one counts as naming
    // one, since a name can be padded past any bound.
    private const int MaxNameScanChars = 16 * 1024;

    // A misconfiguration is the same on every request, so saying so once is a warning and saying
    // so a million times is an outage of its own. A message holding what a visitor wrote is keyed on
    // its kind, or a new value on every request would be a new warning, kept for good.
    private void Warn(string message, string? kind = null)
    {
        if (warned.TryAdd(kind ?? message, true))
        {
            Tell(message);
        }
    }

    // The crawler agents each address was looked up with, for an hour from its first, so a visitor
    // inventing an agent per request spends at most MaxAgentsPerAddress lookups. A MemoryCache is
    // the cache the client already uses, bounded by entries (Size 1) and not by the agents' length,
    // which is why an agent is kept as its digest: a header can be kilobytes long.
    private sealed class AgentMemory
    {
        private const int MaxAddresses = 10_000;
        private static readonly TimeSpan Life = TimeSpan.FromHours(1);

        private readonly MemoryCache seen;
        private readonly object gate = new();

        internal AgentMemory(ISystemClock? clock)
            => seen = new MemoryCache(new MemoryCacheOptions { SizeLimit = MaxAddresses, Clock = clock });

        /// <summary>
        /// The agent the lookup sends: the one given, or null once the address has its four.
        /// </summary>
        internal string? Claim(string ip, string agent)
        {
            var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(agent)));
            lock (gate)
            {
                if (seen.TryGetValue(ip, out List<string>? known) && known is not null)
                {
                    if (known.Contains(digest))
                    {
                        return agent;
                    }
                    if (known.Count >= CrawlerAgents.MaxAgentsPerAddress)
                    {
                        return null;
                    }
                    // Added in place, so the entry keeps the expiry its first agent set.
                    known.Add(digest);
                    return agent;
                }
                // An address that cannot be remembered sends none: its bound could not hold.
                return Remember(ip, [digest]) ? agent : null;
            }
        }

        // A full cache refuses a new entry until it is compacted, so make room once, least
        // recently used first, and ask again.
        private bool Remember(string ip, List<string> digests)
        {
            for (var attempt = 0; attempt < 2; attempt++)
            {
                seen.Set(ip, digests, new MemoryCacheEntryOptions
                {
                    Size = 1,
                    AbsoluteExpirationRelativeToNow = Life,
                });
                if (seen.TryGetValue(ip, out List<string>? stored) && ReferenceEquals(stored, digests))
                {
                    return true;
                }
                seen.Compact(0.05);
            }
            return false;
        }
    }
}

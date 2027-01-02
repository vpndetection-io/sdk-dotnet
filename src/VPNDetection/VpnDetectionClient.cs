using System.Buffers;
using System.Collections.Concurrent;
using System.Text.Json;

using Microsoft.Extensions.Caching.Memory;

namespace VPNDetection;

/// <summary>
/// A client for the VPNDetection API.
/// </summary>
/// <remarks>
/// <para>Build one and keep it: it owns a connection pool and a cache, both of which are wasted if
/// it is rebuilt per request. It is safe to use from several threads at once.</para>
/// <para>The cache is per instance, so an answer is never shared between two clients holding
/// different API keys and therefore entitled to different fields.</para>
/// </remarks>
public sealed class VpnDetectionClient : IDisposable
{
    /// <summary>The production API, used when no other base URL is configured.</summary>
    public const string DefaultBaseUrl = "https://api.vpndetection.io";

    // The most addresses POST /batch takes in one call; a larger batch is sent in chunks of this
    // size.
    private const int BatchMax = 1000;

    // The longest body POST /batch reads: a longer one is refused whole, with a 413.
    private const int BatchMaxBytes = 3 * 1024 * 1024;

    private readonly WireClient wire;
    private readonly HttpClient? ownedHttpClient;
    private readonly MemoryCache? cache;
    // The requests in the air, by address and user agent (KeyOf), so concurrent misses for one pair
    // share one request: a lookup's, or the batch chunk carrying it. Only kept with a cache on,
    // since without one every lookup is served. Guarded by locking the dictionary itself.
    private readonly Dictionary<string, TaskCompletionSource<Result>> flights = new(StringComparer.Ordinal);
    private readonly TimeSpan cacheTtl;
    private readonly int concurrency;
    private readonly int retries;
    private readonly TimeSpan? requestTimeout;

    /// <summary>A client with every default.</summary>
    public VpnDetectionClient()
        : this(new VpnDetectionClientOptions(), null)
    {
    }

    /// <summary>A client that owns its <see cref="HttpClient"/>.</summary>
    public VpnDetectionClient(VpnDetectionClientOptions? options)
        : this(options ?? new VpnDetectionClientOptions(), null)
    {
    }

    /// <summary>
    /// A client that borrows an <see cref="HttpClient"/>, which is how this plays with
    /// <c>IHttpClientFactory</c> and typed-client registration.
    /// </summary>
    /// <remarks>
    /// The supplied client MUST NOT follow redirects, or <see cref="VPNDetection.DatabaseApi.DownloadUrlAsync(string, DatabaseFormat, CancellationToken)"/>
    /// would fetch a dataset that routinely runs to gigabytes instead of returning its link.
    /// Register it with
    /// <c>.ConfigurePrimaryHttpMessageHandler(() =&gt; new HttpClientHandler { AllowAutoRedirect = false })</c>.
    /// A borrowed client is never disposed by this one, and its timeout and default headers are
    /// left alone.
    /// </remarks>
    public VpnDetectionClient(HttpClient httpClient, VpnDetectionClientOptions? options = null)
        : this(options ?? new VpnDetectionClientOptions(),
               httpClient ?? throw new ArgumentNullException(nameof(httpClient)))
    {
    }

    /// <summary>The longest an answer stays cached, whatever longer TTL the client is given.</summary>
    internal static readonly TimeSpan LongestCacheTtl = TimeSpan.FromDays(36_500);

    // MemoryCache checks an entry's life only when an answer is stored, so through 7.2.0 a TTL of
    // zero or below, or TimeSpan.MaxValue (past DateTimeOffset.MaxValue), built a client whose every
    // lookup and batch threw ArgumentOutOfRangeException after its request, losing the answer, and a
    // TTL under a millisecond kept nothing (measured 2026-12-13). Both are checked here instead, and
    // Timeout.InfiniteTimeSpan, like any TTL past the longest, keeps an answer that long.
    private static TimeSpan CacheTtlOf(TimeSpan ttl)
    {
        if (ttl == Timeout.InfiniteTimeSpan || ttl > LongestCacheTtl)
        {
            return LongestCacheTtl;
        }
        if (ttl < TimeSpan.FromMilliseconds(1))
        {
            throw new ArgumentOutOfRangeException(
                nameof(VpnDetectionClientOptions.CacheTtl), ttl,
                "a cache TTL must be 1 ms or more, or Timeout.InfiniteTimeSpan");
        }
        return ttl;
    }

    // A size of 0 kept nothing, and MemoryCache refused a negative one naming its own `value`.
    private static long CacheSizeOf(long size)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(size, 1, nameof(VpnDetectionClientOptions.CacheSize));
        return size;
    }

    // Trimmed, so a key read from a file loses its newline, and blanks alone are no key. A control
    // character left inside would fail every call, or go out on the wire through a handler that
    // passes it, as a CR LF did, writing a header of its own; and SocketsHttpHandler sends a header
    // value as ASCII alone, so a key holding `é` failed every call as a retried Network error with
    // nothing sent (5.4.3, measured 2026-10-16). Either is refused here, naming the cause and not
    // the key.
    private static string? ApiKeyOf(string? key)
    {
        var trimmed = key?.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }
        if (trimmed.Any(c => c < '\u0020' || c >= '\u007f'))
        {
            throw new ArgumentException(
                "the API key holds a control character or one outside ASCII", nameof(VpnDetectionClientOptions.ApiKey));
        }
        return trimmed;
    }

    // A base URL .NET builds no request from failed every call with a raw UriFormatException,
    // InvalidOperationException or NotSupportedException, so it is refused as the client is built,
    // in words that leave it out, since it may hold a login. A borrowed HttpClient may resolve a
    // relative one against its BaseAddress, or send a scheme its handler knows, so both stay.
    private static string BaseUrlOf(string? configured, HttpClient? borrowed)
    {
        ArgumentNullException.ThrowIfNull(configured, nameof(VpnDetectionClientOptions.BaseUrl));
        // Every path is appended after a `/`, so a second trailing slash doubled into it, and
        // `//api/...` is another path, which prod answers with a redirect. All of them are dropped here,
        // once, for the generated calls and OAuth alike.
        // .NET skips leading whitespace and reads backslashes as slashes. Do the same before
        // looking for a login, including in a URL resolved against a borrowed client's BaseAddress.
        var baseUrl = configured.TrimStart(' ', '\t', '\r', '\n').Replace('\\', '/').TrimEnd('/');
        var path = baseUrl + "/";
        // Asked before the query and the fragment, which a password holding a ? or # also makes.
        if (HoldsAtPastHost(path))
        {
            throw new ArgumentException(
                "BaseUrl holds an @ past its host: write it as %40, and percent-encode a /, ? or # in a password",
                nameof(VpnDetectionClientOptions.BaseUrl));
        }
        // Appended to a query or a fragment, a path becomes part of it, and no call reaches the API.
        if (baseUrl.IndexOfAny(['?', '#']) >= 0)
        {
            throw new ArgumentException(
                "BaseUrl holds a query or a fragment", nameof(VpnDetectionClientOptions.BaseUrl));
        }
        if (borrowed?.BaseAddress is not null && !path.Contains("://", StringComparison.Ordinal)
            && (path.StartsWith('/') || !Uri.TryCreate(path, UriKind.Absolute, out _)))
        {
            return baseUrl;
        }
        if (Uri.TryCreate(path, UriKind.Absolute, out var url) && url.Host.Length > 0
            && (borrowed is not null || url.Scheme == Uri.UriSchemeHttp || url.Scheme == Uri.UriSchemeHttps))
        {
            return baseUrl;
        }
        throw new ArgumentException(
            "BaseUrl is not an http or https URL with a host", nameof(VpnDetectionClientOptions.BaseUrl));
    }

    // A raw /, ? or # in a password ends the host early, so `https://alice:123/456@host` is the host
    // `alice`, port 123, and the key would go there. No @ is taken past the host for that reason.
    private static bool HoldsAtPastHost(string url)
    {
        var slashes = url.IndexOf("//", StringComparison.Ordinal);
        if (slashes != 0 && !(slashes > 1 && url[slashes - 1] == ':' && Uri.CheckSchemeName(url[..(slashes - 1)])))
        {
            return url.Contains('@');
        }
        var end = url.IndexOfAny(['/', '?', '#'], slashes + 2);
        return end >= 0 && url.IndexOf('@', end) >= 0;
    }

    // The URL less any `user:password@` before its host. Read from the parsed URL, since .NET also
    // takes `http:\\user:password@host`, which no search for `://` finds.
    private static string WithoutLogin(string url)
    {
        // One that starts with //, which a borrowed client resolves against its BaseAddress, parses
        // as no URL with a login, so its login is cut from the text.
        if (url.StartsWith("//", StringComparison.Ordinal))
        {
            var end = url.IndexOf('/', 2);
            var at = url[2..(end < 0 ? url.Length : end)].LastIndexOf('@');
            return at < 0 ? url : url.Remove(2, at + 1);
        }
        return Uri.TryCreate(url, UriKind.Absolute, out var parsed) && parsed.UserInfo.Length > 0
            ? parsed.GetComponents(UriComponents.AbsoluteUri & ~UriComponents.UserInfo, UriFormat.UriEscaped)
                .TrimEnd('/')
            : url;
    }

    private VpnDetectionClient(VpnDetectionClientOptions o, HttpClient? supplied)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(o.Concurrency, 1, nameof(o.Concurrency));
        ArgumentOutOfRangeException.ThrowIfNegative(o.Retries, nameof(o.Retries));
        Wire.CheckTimeout(o.RequestTimeout, nameof(o.RequestTimeout));
        var http = supplied ?? o.HttpClient;
        var baseUrl = BaseUrlOf(o.BaseUrl, http);
        if (http is null)
        {
            // Redirects OFF: unlike the JDK's client, .NET's follows them by default, and the
            // download endpoint answers 302 with the link this library exists to hand back. No
            // HttpClient.Timeout either: the bound is this library's own, per attempt, so a
            // per-call RequestTimeout can lengthen it as well as shorten it.
            http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
            {
                Timeout = Timeout.InfiniteTimeSpan,
            };
            this.ownedHttpClient = http;
            this.requestTimeout = o.RequestTimeout;
        }

        this.wire = new WireClient(http) { BaseUrl = baseUrl, ApiKey = ApiKeyOf(o.ApiKey) };
        this.retries = o.Retries;
        this.concurrency = o.Concurrency;
        this.cacheTtl = o.CacheEnabled ? CacheTtlOf(o.CacheTtl) : o.CacheTtl;
        this.cache = o.CacheEnabled
            ? new MemoryCache(new MemoryCacheOptions { SizeLimit = CacheSizeOf(o.CacheSize), Clock = o.CacheClock })
            : null;
        this.Database = new DatabaseApi(this.wire, http, o.Retries, this.requestTimeout);
        this.Oauth = new OauthApi(http, baseUrl, WithoutLogin(baseUrl), o.Retries, this.requestTimeout);
        o.WarnIfBlank();
    }

    /// <summary>The licensed dataset downloads, for keys that carry the <c>db.download</c> scope.</summary>
    public DatabaseApi Database { get; }

    /// <summary>
    /// Sign a person in with OAuth's device flow and receive one of their API keys. Its requests
    /// never carry this client's key.
    /// </summary>
    public OauthApi Oauth { get; }

    /// <summary>
    /// Whether an address is private, loopback, link-local, documentation, multicast or otherwise
    /// not routable, including the IPv6 equivalents and the 6to4 and Teredo ranges.
    /// </summary>
    /// <remarks>
    /// These are the addresses <see cref="LookupAsync(string, CancellationToken)"/> answers locally.
    /// Exposed here so the check is reachable from the client you already hold;
    /// <see cref="Bogon.IsBogon"/> is the same check without one. C# cannot carry a static and an
    /// instance method of the same signature on one type, which is the whole reason
    /// <see cref="Bogon"/> exists.
    /// </remarks>
    public bool IsBogon(string ip) => Bogon.IsBogon(ip);

    /// <summary>Classify one address with the client's defaults.</summary>
    public Task<Result> LookupAsync(string ip, CancellationToken cancellationToken = default)
        => LookupAsync(ip, null, cancellationToken);

    /// <summary>
    /// Classify one address.
    /// </summary>
    /// <remarks>
    /// A bogon is answered locally and never reaches the network. Any other text that is no IP address
    /// is refused as <see cref="ErrorKind.BadRequest"/> with nothing sent. Everything else is served,
    /// then cached for this instance.
    /// <para>
    /// A spent quota is a 429 without <c>Retry-After</c>, raised as a
    /// <see cref="VpnDetectionException"/> of kind <see cref="ErrorKind.QuotaExceeded"/> and never
    /// retried. An answer with <c>cap_reached</c> true (none is today), fresh or cached, is raised
    /// and never returned: a <see cref="CappedAnswerException"/> of the same kind, not retryable and
    /// never retried, with status 200 and that answer as
    /// <see cref="VpnDetectionException.Result"/>, so catching it is the one way to carry on. A
    /// bogon never raises it.
    /// </para>
    /// </remarks>
    /// <exception cref="CappedAnswerException">
    /// The answer came back with <c>cap_reached</c> true. It is also a <see cref="VpnDetectionException"/>.
    /// </exception>
    /// <exception cref="VpnDetectionException">
    /// The lookup failed. Read <see cref="VpnDetectionException.Kind"/>.
    /// </exception>
    public async Task<Result> LookupAsync(
        string ip, LookupOptions? options, CancellationToken cancellationToken = default)
    {
        var result = await LookupCachedAsync(ip, options, cancellationToken).ConfigureAwait(false);
        return Raised(result.ForCaller());
    }

    // An answer whose cap_reached is true is a failed lookup. The answer was read, cached and shared
    // as any other; it is raised here, for each caller that receives it, so a cache hit raises again.
    private static Result Raised(Result result)
        => result.CapReached == true ? throw new CappedAnswerException(result) : result;

    // A batch entry's value: the answer, or the error a capped one raises, as a failing address's is.
    private static BatchResult Answered(Result result)
        => result.CapReached == true ? BatchResult.Failed(new CappedAnswerException(result)) : BatchResult.Found(result);

    private async Task<Result> LookupCachedAsync(
        string ip, LookupOptions? options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ip);
        Wire.CheckRetries(options?.Retries);
        var timeout = Wire.TimeoutFor(options?.RequestTimeout, requestTimeout);
        // Judged, cached and sent as the IPv4 address it carries, if it is mapped, and as one text
        // whatever the spelling of an IPv6 address; a bogon answers with the address as it was read,
        // and a zoned one with the text as passed.
        ip = Bogon.AsLookedUp(ip);
        if (Bogon.IsBogon(ip))
        {
            return Result.Bogon(ip);
        }
        // The address is a path of its own on the API, so other text asks something else: `myip`
        // answers for the caller's own address. A zone is judged without, and sent for the API to
        // refuse. The text is never quoted, since a visitor may have written it.
        if (!Bogon.IsAddress(Bogon.Unzoned(ip)))
        {
            throw new VpnDetectionException(ErrorKind.BadRequest, "not a valid IP address");
        }
        ip = Bogon.Canonical(ip);
        var agent = AgentOf(options?.UserAgent);
        var key = KeyOf(ip, agent);
        if (cache is null)
        {
            return await FetchAsync(ip, agent, key, options, timeout, cancellationToken).ConfigureAwait(false);
        }
        TaskCompletionSource<Result> led;
        while (true)
        {
            TaskCompletionSource<Result>? flight;
            lock (flights)
            {
                // Checked under the lock: a request that lands caches its answer before it leaves
                // the board, so a miss here with nothing on the board means nobody is asking.
                if (cache.TryGetValue(key, out Result? hit) && hit is not null)
                {
                    return hit;
                }
                if (!flights.TryGetValue(key, out flight))
                {
                    flights[key] = led = NewFlight();
                    break;
                }
            }
            try
            {
                return await flight.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // The call that led it was cancelled, which is no answer for this one: ask again.
            }
        }

        try
        {
            var result = await FetchAsync(ip, agent, key, options, timeout, cancellationToken).ConfigureAwait(false);
            Land(key, led, result, null);
            return result;
        }
        catch (Exception e)
        {
            Land(key, led, null, e);
            throw;
        }
    }

    // One GET for one address, cached once it answers. The agent goes in the query as it is, so
    // one past the API's 1024 characters is sent for the API to cut, never refused here.
    private async Task<Result> FetchAsync(
        string ip, string? agent, string key, LookupOptions? options, TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        var result = await Wire.ExecuteAsync(
            options?.Retries ?? retries,
            timeout,
            async ct => Result.Of(await wire.LookupIpAsync(ip, agent, ct).ConfigureAwait(false), cache is not null),
            cancellationToken).ConfigureAwait(false);
        Remember(key, result);
        return result;
    }

    // An empty user agent is none, as the API reads `user_agent=`.
    private static string? AgentOf(string? agent) => string.IsNullOrEmpty(agent) ? null : agent;

    // What an answer is cached and shared under: the address alone, or the address and the agent
    // sent with it, since that answer carries the agent's verdict. An address holds no newline, so
    // no pair reads as another.
    private static string KeyOf(string ip, string? agent) => agent is null ? ip : ip + "\n" + agent;

    // Size 1 per entry, so MemoryCache's SizeLimit counts answers rather than bytes and CacheSize
    // means what every other SDK's cache size means.
    private void Remember(string key, Result result)
        => cache?.Set(key, result, new MemoryCacheEntryOptions
        {
            Size = 1,
            AbsoluteExpirationRelativeToNow = LifeOf(result, cacheTtl),
        });

    /// <summary>The longest an answer with <c>cap_reached</c> true stays cached.</summary>
    internal static readonly TimeSpan ReducedAnswerLife = TimeSpan.FromSeconds(60);

    // An answer whose cap_reached is true can change as soon as the quota resets or the plan or cap
    // does, so it is kept a minute at most rather than the whole TTL. It is
    // still kept, so a busy address is not asked again on every lookup, and each hit raises again.
    internal static TimeSpan LifeOf(Result result, TimeSpan ttl)
        => result.CapReached == true && ttl > ReducedAnswerLife
            ? ReducedAnswerLife
            : ttl;

    private static TaskCompletionSource<Result> NewFlight()
        => new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Takes a request off the board and hands its outcome to everyone waiting on it. A failure is
    // passed on and never cached; a cancelled leader cancels the flight, which sends each waiter
    // to ask again rather than fail with it. Called after the answer is cached, so nobody finds
    // the board empty and the cache empty for an address that has just been answered.
    private void Land(string key, TaskCompletionSource<Result> flight, Result? result, Exception? error)
    {
        lock (flights)
        {
            if (flights.TryGetValue(key, out var current) && current == flight)
            {
                flights.Remove(key);
            }
        }
        if (result is not null)
        {
            flight.TrySetResult(result);
        }
        else if (error is OperationCanceledException || error is null)
        {
            flight.TrySetCanceled();
        }
        else
        {
            flight.TrySetException(error);
            // Observed here, so a failure nobody else was waiting for is not reported as unobserved.
            _ = flight.Task.Exception;
        }
    }

    /// <summary>Classify the address this client is calling from, with the client's defaults.</summary>
    public Task<Result> MyIpAsync(CancellationToken cancellationToken = default)
        => MyIpAsync(null, cancellationToken);

    /// <summary>
    /// Classify the address this client is calling from.
    /// </summary>
    /// <remarks>
    /// The same answer <see cref="LookupAsync(string, CancellationToken)"/> would give for that
    /// address, at the same cost against your quota. The address is the one our edge observed,
    /// so a call made through a proxy or a VPN reports the exit it left through - usually the point
    /// of asking. An answer carrying <c>cap_reached</c> true (none is today) is raised as a
    /// <see cref="CappedAnswerException"/>, as <see cref="LookupAsync(string, CancellationToken)"/> raises it.
    /// <para>
    /// Deliberately NOT cached. The cache is keyed by address, and which address this is IS the
    /// question: a machine that moves between networks would otherwise be told where it used to be.
    /// </para>
    /// </remarks>
    /// <exception cref="CappedAnswerException">
    /// The answer came back with <c>cap_reached</c> true. It is also a <see cref="VpnDetectionException"/>.
    /// </exception>
    /// <exception cref="VpnDetectionException">
    /// The lookup failed. Read <see cref="VpnDetectionException.Kind"/>.
    /// </exception>
    public async Task<Result> MyIpAsync(
        LookupOptions? options, CancellationToken cancellationToken = default)
        => Raised(await Wire.ExecuteAsync(
            Wire.CheckRetries(options?.Retries) ?? retries,
            Wire.TimeoutFor(options?.RequestTimeout, requestTimeout),
            async ct => Result.Of(await wire.LookupMyIpAsync(AgentOf(options?.UserAgent), ct).ConfigureAwait(false)),
            cancellationToken).ConfigureAwait(false));

    /// <summary>What this client's key is entitled to, with the client's defaults.</summary>
    public Task<Entitlement> MyEntitlementAsync(CancellationToken cancellationToken = default)
        => MyEntitlementAsync(null, cancellationToken);

    /// <summary>
    /// What this client's key is entitled to, and how much of it has been used.
    /// </summary>
    /// <remarks>
    /// Named for what it answers rather than <c>Me</c>, which sits one letter from
    /// <see cref="MyIpAsync(CancellationToken)"/> and means something quite different: one is which
    /// address you are calling FROM, the other is what the key you are calling WITH may spend.
    /// <para>
    /// It answers for the key the client holds, so it needs one.
    /// </para>
    /// <para>
    /// Usage counts against your organization's quota, from <c>WindowStart</c> to <c>WindowEnd</c>,
    /// and it is the same number a lookup is gated on. It can lag by a few seconds, because
    /// requests are counted in memory and flushed in aggregate.
    /// </para>
    /// <para>
    /// Deliberately NOT cached: the whole point is what has been spent, and a cached answer is a
    /// wrong one within seconds of the next request.
    /// </para>
    /// </remarks>
    /// <exception cref="VpnDetectionException">
    /// The call failed. Read <see cref="VpnDetectionException.Kind"/>.
    /// </exception>
    public Task<Entitlement> MyEntitlementAsync(
        LookupOptions? options, CancellationToken cancellationToken = default)
    {
        if (AgentOf(options?.UserAgent) is not null)
        {
            // Nothing in the entitlement depends on an agent, so one passed here is a mistake.
            throw new VpnDetectionException(ErrorKind.BadRequest, "MyEntitlementAsync takes no user agent");
        }
        return Wire.ExecuteAsync(
            Wire.CheckRetries(options?.Retries) ?? retries,
            Wire.TimeoutFor(options?.RequestTimeout, requestTimeout),
            ct => wire.MyEntitlementAsync(ct),
            cancellationToken);
    }

    /// <summary>Classify many addresses concurrently, with the client's defaults.</summary>
    public Task<IReadOnlyDictionary<string, BatchResult>> LookupBatchAsync(
        IEnumerable<string> ips, CancellationToken cancellationToken = default)
        => LookupBatchAsync(ips, null, cancellationToken);

    /// <summary>
    /// Classify many addresses in as few requests as possible.
    /// </summary>
    /// <remarks>
    /// Bogons are answered locally and cached answers are reused; everything else goes to the
    /// batch endpoint in chunks of up to 1000 addresses and 3 MB, with at most <c>Concurrency</c> chunks in
    /// flight. Keyed by address rather than positional, so duplicates in the input collapse to a
    /// single entry and the caller never has to line two lists up. An address that fails carries
    /// its error as its value, so one bad entry cannot lose the rest of the answers: the API reports
    /// a per-entry failure with the status the single lookup would have answered, and a chunk that
    /// fails as a whole marks every address in it. Iteration order is the order the addresses were
    /// first seen in the input. The batch endpoint needs a paid plan: a free-plan key's request of two
    /// or more addresses is a <see cref="ErrorKind.BadRequest"/> (HTTP 402). A request of one address
    /// is answered as its lookup would be.
    /// </remarks>
    /// <exception cref="VpnDetectionException">
    /// <see cref="BatchOptions.Concurrency"/> is below 1, refused as
    /// <see cref="ErrorKind.BadRequest"/> before any request.
    /// </exception>
    public async Task<IReadOnlyDictionary<string, BatchResult>> LookupBatchAsync(
        IEnumerable<string> ips, BatchOptions? options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ips);
        Wire.CheckRetries(options?.Retries);
        var timeout = Wire.TimeoutFor(options?.RequestTimeout, requestTimeout);
        if (options?.Concurrency is < 1)
        {
            throw new VpnDetectionException(
                ErrorKind.BadRequest, $"concurrency must be at least 1, got {options.Concurrency}");
        }
        // An IPv4-mapped address is sent as the address it carries, and an IPv6 one as one text, with
        // the agent named for the address as it was asked, once per pair however many of its
        // spellings were asked, and answered under each one asked.
        var agents = options?.UserAgents;
        var asked = new List<string>();
        var askedKeys = new Dictionary<string, string>(StringComparer.Ordinal);
        var unique = new List<Pair>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var ip in ips)
        {
            if (ip is null || askedKeys.ContainsKey(ip))
            {
                continue;
            }
            var carried = Bogon.AsLookedUp(ip);
            if (!Bogon.IsBogon(carried))
            {
                carried = Bogon.Canonical(carried);
            }
            var agent = agents is not null && agents.TryGetValue(ip, out var named) ? AgentOf(named) : null;
            var pair = new Pair(carried, agent, KeyOf(carried, agent));
            asked.Add(ip);
            askedKeys[ip] = pair.Key;
            if (seen.Add(pair.Key))
            {
                unique.Add(pair);
            }
        }

        // A request keys user_agents by address, so one address asked with two agents (8.8.8.8 and
        // ::ffff:8.8.8.8, each named its own) takes a round per agent. Almost every batch is one.
        var rounds = new List<List<Pair>> { new() };
        var turns = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var pair in unique)
        {
            var turn = turns.TryGetValue(pair.Ip, out var last) ? last + 1 : 0;
            turns[pair.Ip] = turn;
            if (turn == rounds.Count)
            {
                rounds.Add(new List<Pair>());
            }
            rounds[turn].Add(pair);
        }

        var answers = new ConcurrentDictionary<string, BatchResult>(StringComparer.Ordinal);
        foreach (var round in rounds)
        {
            await LookupRoundAsync(round, options, timeout, answers, cancellationToken).ConfigureAwait(false);
        }

        var byAsked = new Dictionary<string, BatchResult>(StringComparer.Ordinal);
        foreach (var ip in asked)
        {
            var key = askedKeys[ip];
            var answer = answers[key];
            // Two spellings can share a pair even for a local answer or with the cache off.
            var anotherSpelling = unique.Count < asked.Count && !seen.Remove(key);
            var result = answer.Result ?? answer.Error?.Result;
            var own = result?.ForCaller(anotherSpelling);
            byAsked[ip] = own is not null && own != result ? Answered(own) : answer;
        }
        return new OrderedResults(asked, byAsked);
    }

    // An address as it is sent, the user agent sent with it, and what its answer is cached under.
    private readonly record struct Pair(string Ip, string? Agent, string Key);

    // A JSON writer replaces a lone surrogate. The reply then names a different string and
    // cannot be matched to the entry that was sent.
    private static bool HasBrokenSurrogate(string text)
    {
        var rest = text.AsSpan();
        while (true)
        {
            var next = rest.IndexOfAnyInRange('\ud800', '\udfff');
            if (next < 0)
            {
                return false;
            }
            if (next + 1 == rest.Length || !char.IsSurrogatePair(rest[next], rest[next + 1]))
            {
                return true;
            }
            rest = rest[(next + 2)..];
        }
    }

    // Answers one round of a batch, which holds each address once, into answers by KeyOf.
    private async Task LookupRoundAsync(
        List<Pair> round, BatchOptions? options, TimeSpan? timeout,
        ConcurrentDictionary<string, BatchResult> answers, CancellationToken cancellationToken)
    {
        var pending = new List<Pair>();
        // A pair already in the air is awaited rather than sent again, and every pair this batch
        // sends is boarded before a chunk is built, so a lookup arriving meanwhile awaits the
        // batch's answer.
        var joined = new List<(Pair Pair, TaskCompletionSource<Result> Flight)>();
        var boarded = new Dictionary<string, TaskCompletionSource<Result>>(StringComparer.Ordinal);
        foreach (var pair in round)
        {
            if (Bogon.IsBogon(pair.Ip))
            {
                answers[pair.Key] = BatchResult.Found(Result.Bogon(pair.Ip));
                continue;
            }
            if (HasBrokenSurrogate(pair.Ip))
            {
                answers[pair.Key] = BatchResult.Failed(new VpnDetectionException(
                    ErrorKind.BadRequest, "not a valid IP address"));
                continue;
            }
            if (cache is not null)
            {
                lock (flights)
                {
                    if (cache.TryGetValue(pair.Key, out Result? hit) && hit is not null)
                    {
                        answers[pair.Key] = Answered(hit);
                        continue;
                    }
                    if (flights.TryGetValue(pair.Key, out var inAir))
                    {
                        joined.Add((pair, inAir));
                        continue;
                    }
                    flights[pair.Key] = boarded[pair.Key] = NewFlight();
                }
            }
            pending.Add(pair);
        }

        var retries = options?.Retries ?? this.retries;
        try
        {
            // Built in here, so nothing thrown while measuring leaves a boarded address waiting.
            var chunks = ChunksOf(pending);
            // Parallel.ForEachAsync bounds itself, so a per-call concurrency cannot be capped by
            // the client's the way a shared limiter would cap it.
            await Parallel.ForEachAsync(
                chunks,
                new ParallelOptions
                {
                    MaxDegreeOfParallelism = options?.Concurrency ?? concurrency,
                    CancellationToken = cancellationToken,
                },
                async (chunk, ct) =>
                {
                    var answered = await LookupChunkAsync(chunk, retries, timeout, ct).ConfigureAwait(false);
                    foreach (var (key, answer) in answered)
                    {
                        answers[key] = answer;
                        if (boarded.TryGetValue(key, out var flight))
                        {
                            // A capped entry lands as its answer, so each lookup waiting on it raises for itself.
                            var landed = answer.Result ?? answer.Error?.Result;
                            Land(key, flight, landed, landed is null ? answer.Error : null);
                        }
                    }
                }).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            // A chunk that never answered, cancelled or not started, still releases whoever waits
            // on its addresses. Landing twice is harmless: a flight takes its first outcome only.
            foreach (var (key, flight) in boarded)
            {
                Land(key, flight, null, e);
            }
            throw;
        }

        foreach (var (pair, flight) in joined)
        {
            answers[pair.Key] = await AwaitFlightAsync(pair, flight, options, timeout, cancellationToken).ConfigureAwait(false);
        }
    }

    // The requests a round is sent in, each of at most BatchMax addresses and a body the API
    // reads, so over-long lines never take the rest down with them. One too long on its own is
    // sent alone, and the API's 413 is its error. Measured entry by entry, since many enormous
    // lines serialized together could run past what one array holds.
    private static List<List<Pair>> ChunksOf(List<Pair> pending)
    {
        // A batch's body before any entry is in it.
        var empty = "{\"ips\":[],\"user_agents\":{}}".Length;
        var chunks = new List<List<Pair>>();
        var chunk = new List<Pair>();
        long bytes = empty;
        foreach (var pair in pending)
        {
            var ip = SentBytes(pair.Ip);
            // Its text and a comma in `ips`, and the text again beside its agent in `user_agents`.
            var entry = ip + 1 + (pair.Agent is null ? 0 : ip + SentBytes(pair.Agent) + 2);
            if (chunk.Count == BatchMax || (chunk.Count > 0 && bytes + entry > BatchMaxBytes))
            {
                chunks.Add(chunk);
                chunk = new List<Pair>();
                bytes = empty;
            }
            chunk.Add(pair);
            bytes += entry;
        }
        if (chunk.Count > 0)
        {
            chunks.Add(chunk);
        }
        return chunks;
    }

    // What a string takes in a request body, quoted and escaped by the writer the request's body
    // goes through. Written directly, since a trimmed app has no reflection-based serialization.
    // One already longer than any body is not written at all.
    private static long SentBytes(string text)
    {
        if (text.Length > BatchMaxBytes)
        {
            return text.Length;
        }
        var written = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(written))
        {
            writer.WriteStringValue(text);
        }
        return written.WrittenCount;
    }

    // A batch's answer for a pair a lookup was already fetching. Should that lookup be cancelled,
    // the address is asked again, as a lookup of its own under this batch's options.
    private async Task<BatchResult> AwaitFlightAsync(
        Pair pair, TaskCompletionSource<Result> flight, BatchOptions? options, TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        try
        {
            try
            {
                return Answered(await flight.Task.WaitAsync(cancellationToken).ConfigureAwait(false));
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                var again = new LookupOptions { Retries = options?.Retries, RequestTimeout = timeout, UserAgent = pair.Agent };
                return BatchResult.Found(await LookupAsync(pair.Ip, again, cancellationToken).ConfigureAwait(false));
            }
        }
        catch (VpnDetectionException e)
        {
            return BatchResult.Failed(e);
        }
    }

    // One POST /batch, mapped back onto the pairs it was asked about, by KeyOf. A chunk-level
    // failure - the call refused, the transport failing, the retries exhausted - becomes every
    // address's error, exactly as it would have been had each been looked up alone. user_agents
    // goes only in a chunk where some address carries one.
    private async Task<Dictionary<string, BatchResult>> LookupChunkAsync(
        List<Pair> chunk, int retries, TimeSpan? timeout, CancellationToken cancellationToken)
    {
        var answers = new Dictionary<string, BatchResult>(StringComparer.Ordinal);
        var request = new BatchLookupRequest { Ips = chunk.Select(pair => pair.Ip).ToList() };
        var named = chunk.Where(pair => pair.Agent is not null)
            .ToDictionary(pair => pair.Ip, pair => pair.Agent!, StringComparer.Ordinal);
        if (named.Count > 0)
        {
            request.UserAgents = named;
        }
        BatchLookupResponse body;
        try
        {
            body = await Wire.ExecuteAsync(
                retries,
                timeout,
                ct => wire.LookupBatchAsync(request, ct),
                cancellationToken).ConfigureAwait(false);
        }
        catch (VpnDetectionException e)
        {
            foreach (var pair in chunk)
            {
                answers[pair.Key] = BatchResult.Failed(e);
            }
            return answers;
        }
        foreach (var (ip, _, key) in chunk)
        {
            if (body.Results.TryGetValue(ip, out var served))
            {
                var result = Result.Of(served, cache is not null);
                Remember(key, result);
                answers[key] = Answered(result);
                continue;
            }
            if (body.Errors.TryGetValue(ip, out var failed))
            {
                answers[key] = BatchResult.Failed(Wire.FromEntry(failed.Status, failed.Error));
                continue;
            }
            // The caller already has the key. Neither it nor a parser message that could quote
            // visitor input belongs in an exception a caller may log.
            var message = Unreadable(body.Results, ip) || Unreadable(body.Errors, ip)
                ? "the batch answer held an unreadable entry"
                : "the batch answer omitted an entry";
            answers[key] = BatchResult.Failed(new VpnDetectionException(
                ErrorKind.ServerError, message, body.Status, null, null));
        }
        return answers;
    }

    private static bool Unreadable<T>(IDictionary<string, T> map, string ip)
        => map is EntryMap<T> read && read.Unreadable.Contains(ip);

    /// <summary>Releases the cache, and the <see cref="HttpClient"/> if this client created it.</summary>
    public void Dispose()
    {
        cache?.Dispose();
        ownedHttpClient?.Dispose();
    }
}

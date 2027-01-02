using System.Text.Json.Serialization;

namespace VPNDetection;

/// <summary>Settings for a <see cref="VpnDetectionClient"/>. Every one of them has a working default.</summary>
public sealed class VpnDetectionClientOptions
{
    /// <summary>
    /// Your API key: create a free one in the console at https://app.vpndetection.io. A free key
    /// answers the core answer on its organization's quota, and past it each lookup raises
    /// <see cref="ErrorKind.QuotaExceeded"/> until the quota resets. A paid plan answers more
    /// fields. A batch needs a key on a paid plan. Serializing these options with System.Text.Json
    /// writes it as null; another serializer writes the key.
    /// </summary>
    /// <remarks>
    /// An empty or whitespace-only string triggers a warning on <see cref="Console.Error"/>
    /// when the first client is built from these options.
    /// </remarks>
    [JsonConverter(typeof(UnwrittenSecretConverter))]
    public string? ApiKey
    {
        get => apiKey;
        set
        {
            apiKey = value;
            warned = 0;
        }
    }

    private string? apiKey;
    private int warned;

    // A typed HttpClient registration can build many clients concurrently from the same options.
    internal void WarnIfBlank()
    {
        if (apiKey is not null && string.IsNullOrWhiteSpace(apiKey) && Interlocked.Exchange(ref warned, 1) == 0)
        {
            Console.Error.WriteLine("[vpndetection] ApiKey is blank. Check the setting that supplies your API key.");
        }
    }

    /// <summary>Where the API lives. Defaults to <see cref="VpnDetectionClient.DefaultBaseUrl"/>.</summary>
    /// <remarks>
    /// This is the only place the base URL is read. A borrowed <see cref="HttpClient"/>'s
    /// <see cref="HttpClient.BaseAddress"/> is ignored, because the request path is built here.
    /// One that is no <c>http</c> or <c>https</c> URL with a host, or that holds a query or a
    /// fragment, is an <see cref="ArgumentException"/> from the constructor, and so is one with an
    /// <c>@</c> past its host: write it as <c>%40</c>, and percent-encode a <c>/</c>, <c>?</c> or
    /// <c>#</c> in a password. Serializing these options with System.Text.Json leaves a
    /// <c>user:password@</c> out of it; another serializer writes it.
    /// </remarks>
    [JsonConverter(typeof(UnwrittenLoginConverter))]
    public string BaseUrl { get; set; } = VpnDetectionClient.DefaultBaseUrl;

    /// <summary>Set false to answer every lookup from the network.</summary>
    public bool CacheEnabled { get; set; } = true;

    /// <summary>Maximum number of addresses held, 1 or more. Default 10000.</summary>
    public long CacheSize { get; set; } = 10_000;

    /// <summary>
    /// How long an answer stays fresh. Default 1 hour. An answer whose
    /// <see cref="Result.CapReached"/> is true (none is today) stays a minute at most, since it can
    /// change as soon as the quota resets or the plan or cap does; each lookup it answers raises
    /// <see cref="CappedAnswerException"/> again. At least 1 ms; <see cref="Timeout.InfiniteTimeSpan"/>,
    /// or anything longer than 100 years, keeps an answer 100 years.
    /// </summary>
    public TimeSpan CacheTtl { get; set; } = TimeSpan.FromHours(1);

    // The cache's clock, which a test moves rather than waits on. Null is the system clock.
    internal Microsoft.Extensions.Internal.ISystemClock? CacheClock { get; set; }

    /// <summary>Concurrent batch requests - chunks of up to 1000 addresses and 3 MB - during a batch. Default 8.</summary>
    public int Concurrency { get; set; } = 8;

    /// <summary>Retry attempts for a transient failure. Default 2.</summary>
    public int Retries { get; set; } = 2;

    /// <summary>
    /// How long one attempt may take before it is abandoned. Default 30 seconds. Ignored when you
    /// supply your own <see cref="HttpClient"/>, which carries its own timeout.
    /// </summary>
    /// <remarks>
    /// Per ATTEMPT, so a retried call may take longer in total. It runs from connecting to the
    /// last byte of the answer, and overrides in either direction per call through
    /// <see cref="LookupOptions.RequestTimeout"/>, <see cref="BatchOptions.RequestTimeout"/> and the
    /// OAuth options. A dataset transfer is bounded only up to its response head, so a download
    /// that takes minutes is not abandoned for taking longer than a lookup would.
    /// </remarks>
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Use a specific <see cref="HttpClient"/>, for a proxy, a custom handler or a test double.
    /// </summary>
    /// <remarks>
    /// It MUST NOT follow redirects, or <see cref="DatabaseApi.DownloadUrlAsync(string, DatabaseFormat, CancellationToken)"/> would
    /// fetch the dataset instead of returning its link. A client supplied here is never disposed.
    /// System.Text.Json leaves it out of these options written as JSON, since its default headers may
    /// hold a token of yours.
    /// </remarks>
    [JsonIgnore]
    public HttpClient? HttpClient { get; set; }
}

/// <summary>
/// Per-call overrides for a single lookup. Anything left null falls back to the client's setting.
/// </summary>
public sealed class LookupOptions
{
    /// <summary>Retry attempts for a transient failure.</summary>
    public int? Retries { get; init; }

    /// <summary>How long one attempt of THIS call may take before it is abandoned.</summary>
    /// <remarks>
    /// Replaces <see cref="VpnDetectionClientOptions.RequestTimeout"/> in either direction. It also
    /// bounds a call on a borrowed <see cref="HttpClient"/>, which cannot be made to outlast that
    /// client's own timeout.
    /// </remarks>
    public TimeSpan? RequestTimeout { get; init; }

    /// <summary>
    /// The <c>User-Agent</c> of the request being decided on, sent as <c>user_agent</c> by
    /// <see cref="VpnDetectionClient.LookupAsync(string, LookupOptions?, CancellationToken)"/> and
    /// <see cref="VpnDetectionClient.MyIpAsync(LookupOptions?, CancellationToken)"/>.
    /// </summary>
    /// <remarks>
    /// On a plan that answers it, the answer then carries <see cref="Result.UserAgent"/>: the agent
    /// it names and whether this address bears it out. The answer is cached on the address and the
    /// agent together, apart from the address's plain answer and from another agent's. An empty
    /// agent is none, one longer than the API's 1024 characters is sent as it is, and a bogon is
    /// answered locally with no verdict. One that would put the URL past 65,519 characters once
    /// escaped (about 22,000 characters where each takes three) fails the call as
    /// <see cref="ErrorKind.BadRequest"/> with nothing sent.
    /// <see cref="VpnDetectionClient.MyEntitlementAsync(LookupOptions?, CancellationToken)"/> takes none.
    /// </remarks>
    public string? UserAgent { get; init; }
}

/// <summary>Per-call overrides for one batch. Anything left null falls back to the client's setting.</summary>
/// <remarks>
/// Deliberately NOT a subclass of <see cref="LookupOptions"/>. If it were, passing one to
/// <see cref="VpnDetectionClient.LookupAsync(string, LookupOptions?, CancellationToken)"/> would
/// compile and its <see cref="Concurrency"/> would be silently ignored; as two unrelated types the
/// compiler rejects it.
/// </remarks>
public sealed class BatchOptions
{
    /// <summary>Retry attempts for a transient failure, per address.</summary>
    public int? Retries { get; init; }

    /// <summary>Concurrent batch requests - chunks of up to 1000 addresses and 3 MB - for THIS batch only.</summary>
    public int? Concurrency { get; init; }

    /// <summary>How long one attempt at one chunk of THIS batch may take before it is abandoned.</summary>
    /// <remarks>
    /// Replaces <see cref="VpnDetectionClientOptions.RequestTimeout"/> in either direction, and a
    /// chunk that runs out of it marks every address in it with a retryable network error.
    /// </remarks>
    public TimeSpan? RequestTimeout { get; init; }

    /// <summary>
    /// Each address's <c>User-Agent</c>, keyed by the address exactly as it is passed in the batch,
    /// sent as <c>user_agents</c>.
    /// </summary>
    /// <remarks>
    /// Sent only in a chunk where some address carries one. Each address's answer is cached on the
    /// address and its agent together, as a lookup's is; an empty agent is none, and a bogon is
    /// answered locally with no verdict.
    /// </remarks>
    public IReadOnlyDictionary<string, string>? UserAgents { get; init; }
}

/// <summary>
/// Per-call overrides for one <see cref="OauthApi"/> request. Anything left null falls back to the
/// client's setting.
/// </summary>
public sealed class OauthOptions
{
    /// <summary>How long one attempt of THIS call may take before it is abandoned.</summary>
    /// <remarks>
    /// Bounded as <see cref="LookupOptions.RequestTimeout"/> is. On
    /// <see cref="OauthApi.PollDeviceTokenAsync(string, DeviceAuthorization, OauthOptions?, CancellationToken)"/>
    /// it bounds each poll, never the poll as a whole.
    /// </remarks>
    public TimeSpan? RequestTimeout { get; init; }
}

/// <summary>Which file one <see cref="DatabaseApi"/> download fetches.</summary>
public sealed class DownloadOptions
{
    /// <summary>
    /// One build of the dataset, by the name a <c>database.updated</c> webhook gives it, so the file
    /// is the one whose <c>sha256</c> the webhook carries. Null, the build that is live.
    /// </summary>
    /// <remarks>
    /// A build is kept 7 days; one pruned since is a <see cref="ErrorKind.BadRequest"/> with status
    /// 410, sent once.
    /// </remarks>
    public string? Build { get; init; }
}

/// <summary>What to ask for when starting a device sign-in.</summary>
/// <remarks>
/// Deliberately NOT a subclass of <see cref="OauthOptions"/>, so it cannot be handed to a method that
/// would silently ignore its scope.
/// </remarks>
public sealed class DeviceAuthorizationOptions
{
    /// <summary>
    /// The scopes to request, space-delimited and sent verbatim, such as
    /// <c>account.read apikeys.read apikeys.reveal</c>. The server narrows it to what the client
    /// may ask for.
    /// </summary>
    public string? Scope { get; init; }

    /// <summary>The RFC 8707 resource the token is meant for.</summary>
    public string? Resource { get; init; }

    /// <summary>How long one attempt of THIS call may take before it is abandoned.</summary>
    public TimeSpan? RequestTimeout { get; init; }
}

/// <summary>What a registration asks for beyond its redirect URIs. A name left null, or empty, is left out.</summary>
public sealed class RegisterOptions
{
    /// <summary>The name a person sees when asked to approve the client, such as <c>Example CLI</c>.</summary>
    public string? ClientName { get; init; }

    /// <summary>How long one attempt of THIS call may take before it is abandoned.</summary>
    public TimeSpan? RequestTimeout { get; init; }
}

/// <summary>
/// What to ask for in an authorization URL. A value left null, or empty, is left out of the URL.
/// </summary>
public sealed class AuthorizationUrlOptions
{
    /// <summary>The scopes to request, space-delimited, such as <c>apikeys.use</c>.</summary>
    public string? Scope { get; init; }

    /// <summary>
    /// A value of your own that the redirect brings back as it was sent. Check it before exchanging
    /// the code.
    /// </summary>
    public string? State { get; init; }

    /// <summary>The RFC 8707 resource the token is meant for.</summary>
    public string? Resource { get; init; }
}

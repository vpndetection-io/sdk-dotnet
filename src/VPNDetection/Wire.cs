using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;

namespace VPNDetection;

// The seam between the generated wire layer and this one: retries, and the generated
// WireException turned into a VpnDetectionException.
internal static class Wire
{
    private static readonly TimeSpan BackoffBase = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan BackoffCap = TimeSpan.FromSeconds(8);

    /// <summary>
    /// The longest wait this library takes: <c>HttpClient.Timeout</c>'s own ceiling, which
    /// <c>RequestTimeout</c> shares, the longest <c>Retry-After</c> a retry waits out, and the
    /// longest part of an OAuth poll's sleep.
    /// </summary>
    internal static readonly TimeSpan LongestWait = TimeSpan.FromMilliseconds(int.MaxValue);

    /// <summary>What every request names itself: <c>vpndetection-dotnet/&lt;version&gt;</c>.</summary>
    internal static readonly string UserAgent = "vpndetection-dotnet/" + VersionOf(typeof(Wire).Assembly);

    // Set on each request, the API's, OAuth's and the transfer's alike, never on a borrowed
    // HttpClient's defaults, which belong to the caller. A handler the caller passes in sees it
    // already set, so a wrapping program can put its own name first.
    internal static void Name(HttpRequestMessage request)
        => request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);

    // The package version the build wrote into the assembly, without the commit Source Link adds
    // after a `+`.
    internal static string VersionOf(Assembly assembly)
    {
        var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (string.IsNullOrEmpty(version))
        {
            return "devel";
        }
        var plus = version.IndexOf('+', StringComparison.Ordinal);
        return plus < 0 ? version : version[..plus];
    }

    // Retry-After is seconds as digits alone, or an HTTP date in one of RFC 9110's three forms,
    // always GMT. int.TryParse alone reads `+1` as a second, and DateTimeOffset.TryParse takes `1.5`
    // for a date and reads an ISO 8601 time in the machine's own zone.
    private const string Month = "(?<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)";
    private const string Time = "(?<hour>[0-9]{2}):(?<minute>[0-9]{2}):(?<second>[0-9]{2})";
    private const string Day = "(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)";

    // Sun, 06 Nov 1994 08:49:37 GMT
    private static readonly Regex ImfFixdate = new(
        $"^{Day}, (?<day>[0-9]{{2}}) {Month} (?<year>[0-9]{{4}}) {Time} GMT$", RegexOptions.CultureInvariant);

    // Sunday, 06-Nov-94 08:49:37 GMT
    private static readonly Regex Rfc850 = new(
        "^(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), "
        + $"(?<day>[0-9]{{2}})-{Month}-(?<year>[0-9]{{2}}) {Time} GMT$", RegexOptions.CultureInvariant);

    // Sun Nov  6 08:49:37 1994
    private static readonly Regex Asctime = new(
        $"^{Day} {Month} (?<day>[ 0-9][0-9]) {Time} (?<year>[0-9]{{4}})$", RegexOptions.CultureInvariant);

    private static readonly string[] Months =
        { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

    /// <summary>
    /// Runs a generated call, retrying a transient failure up to <paramref name="retries"/> times.
    /// A server-supplied <c>Retry-After</c> wins over the backoff schedule, and is also the only
    /// thing that makes a 429 retryable at all.
    /// </summary>
    /// <param name="timeout">
    /// The bound on each ATTEMPT, or null for none of this library's own, which leaves a borrowed
    /// <see cref="HttpClient"/> to its own timeout.
    /// </param>
    internal static async Task<T> ExecuteAsync<T>(
        int retries, TimeSpan? timeout, Func<CancellationToken, Task<T>> call,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            VpnDetectionException failure;
            try
            {
                return await AttemptAsync(timeout, call, cancellationToken).ConfigureAwait(false);
            }
            catch (WireException e)
            {
                failure = Translate(e);
            }
            catch (ClassifiedException e)
            {
                failure = e.Failure;
            }
            catch (HttpRequestException e)
            {
                failure = new VpnDetectionException(ErrorKind.Network, e.Message, null, null, e);
            }
            catch (IOException e)
            {
                // Raised while the generated layer read the body: one that ended short of its
                // Content-Length is HttpIOException, and a connection reset is the socket's own
                // IOException.
                failure = new VpnDetectionException(ErrorKind.Network, e.Message, null, null, e);
            }
            catch (Exception e) when (e is TimeoutException
                || (e is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                // The caller's token is not the one that fired, so this is a timeout - this
                // library's own, or a borrowed HttpClient's - rather than a cancellation anybody
                // asked for.
                failure = new VpnDetectionException(ErrorKind.Network, "the request timed out", null, null, e);
            }

            if (attempt >= retries || !failure.Retryable)
            {
                throw failure;
            }
            // `Retry-After` is the server's number, and Task.Delay throws ArgumentOutOfRangeException
            // past ~49.7 days, so `Retry-After: 4294968` failed the call with that raw exception
            // rather than this library's own. One past LongestWait is waited out on the client's own
            // backoff instead; the 429 is still a throttle, and the error keeps the value the server
            // sent.
            var asked = failure.RetryAfter is { } wait && wait <= LongestWait ? wait : (TimeSpan?)null;
            await Task.Delay(asked ?? Backoff(attempt), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The bound one call runs under: its own value if it named one, else the client's.</summary>
    internal static TimeSpan? TimeoutFor(TimeSpan? perCall, TimeSpan? client)
    {
        if (perCall is { } value)
        {
            CheckTimeout(value, nameof(LookupOptions.RequestTimeout));
        }
        return perCall ?? client;
    }

    /// <summary>
    /// A per-call retry count, refused when negative as the client's is, and before anything can
    /// answer locally: 5.9.0 read -1 as no retries, and a bogon or a cache hit answered it.
    /// </summary>
    internal static int? CheckRetries(int? perCall)
    {
        if (perCall is < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(LookupOptions.Retries), perCall, "a retry count must not be negative");
        }
        return perCall;
    }

    /// <summary>The rule <see cref="HttpClient.Timeout"/> applies, which this bound replaces.</summary>
    internal static void CheckTimeout(TimeSpan value, string name)
    {
        if (value != Timeout.InfiniteTimeSpan
            && (value <= TimeSpan.Zero || value > LongestWait))
        {
            throw new ArgumentOutOfRangeException(
                name, value, "a timeout must be positive, or Timeout.InfiniteTimeSpan");
        }
    }

    // One attempt against a deadline this library owns. Raced rather than left to the token alone:
    // cancelling releases the socket, but only a handler that HONORS the token then settles, and a
    // borrowed HttpClient's handlers need not.
    private static async Task<T> AttemptAsync<T>(
        TimeSpan? timeout, Func<CancellationToken, Task<T>> call, CancellationToken cancellationToken)
    {
        if (timeout is not { } limit || limit == Timeout.InfiniteTimeSpan)
        {
            return await call(cancellationToken).ConfigureAwait(false);
        }
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(limit);
        var pending = call(deadline.Token);
        try
        {
            return await pending.WaitAsync(limit, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // The attempt may still be running. Whatever it ends in is released rather than left
            // behind: a response nobody will read holds a connection, and an unread fault is
            // reported as unobserved.
            deadline.Cancel();
            _ = pending.ContinueWith(
                Release, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            throw;
        }
    }

    private static void Release<T>(Task<T> abandoned)
    {
        if (abandoned.IsCompletedSuccessfully)
        {
            (abandoned.Result as IDisposable)?.Dispose();
            return;
        }
        _ = abandoned.Exception;
    }

    internal static VpnDetectionException Translate(WireException e)
    {
        var retryAfter = RetryAfterOf(e.Headers);
        // A 2xx reaches here only when the generated layer could not read it - a proxy's HTML page,
        // a cut-off, empty or `null` body, an answer without a member it must carry - which is the
        // server's fault, retried like a 5xx.
        var kind = e.StatusCode is >= 200 and < 300 ? ErrorKind.ServerError : KindOf(e.StatusCode, retryAfter);
        return new VpnDetectionException(kind, MessageOf(e), e.StatusCode, retryAfter, e);
    }

    /// <summary>
    /// A per-entry failure inside a successful batch: the status the single lookup would have
    /// answered, and its message, with no headers at all - so a 429 here is a spent quota,
    /// which is the only kind the API puts in an entry.
    /// </summary>
    internal static VpnDetectionException FromEntry(int status, string message)
        => new(KindOf(status, null), message, status, null, null);

    /// <summary>
    /// What a status means, for the API and for object storage alike: both ends of a download run
    /// through here so the rule is written once.
    /// </summary>
    internal static ErrorKind KindOf(int status, TimeSpan? retryAfter) => status switch
    {
        400 => ErrorKind.BadRequest,
        401 => ErrorKind.Unauthorized,
        403 => ErrorKind.Forbidden,
        // Present means transient, absent means a quota is spent. Nothing else in the
        // response separates the two.
        429 => retryAfter is null ? ErrorKind.QuotaExceeded : ErrorKind.RateLimited,
        // Any other 4xx is a CLIENT error. Falling through to ServerError would make it retryable,
        // so a bad dataset ID would be retried twice before failing. Only 5xx and transport
        // failures are worth a retry. Classified on the RANGE, never on an enumerated list.
        _ => status < 500 ? ErrorKind.BadRequest : ErrorKind.ServerError,
    };

    // The two APIs behind this host answer with different envelopes: the lookups and the
    // entitlement use `error`, the database endpoints use `rc`. Both are read here so a caller never
    // has to know which one they hit. A documented refusal is parsed into its typed body and carries
    // no text, so one in the other envelope is read from the member the type left over: through the
    // text alone, a database call refused with `error`, and an entitlement refused at all, said
    // nothing but its status.
    private static string MessageOf(WireException e)
    {
        var message = e switch
        {
            WireException<LookupError> lookup => Named(lookup.Result?.Error, lookup.Result?.AdditionalProperties),
            WireException<EntitlementError> entitlement
                => Named(entitlement.Result?.Error, entitlement.Result?.AdditionalProperties),
            WireException<Error> database => WithRc(database.Result?.Rc, database.Result?.AdditionalProperties),
            WireException<AccountRc> account => WithRc(account.Result?.Rc, account.Result?.AdditionalProperties),
            WireException<AccountRefusal> refusal => WithRc(refusal.Result?.Rc, refusal.Result?.AdditionalProperties),
            _ => null,
        };
        // An undocumented status, or a body that would not parse, still reaches here with its text.
        return message ?? FieldFromJson(e.Response) ?? $"request failed with status {e.StatusCode}";
    }

    // A refusal declaring only rc may still carry an error, which takes precedence.
    private static string? WithRc(string? rc, IDictionary<string, object>? rest)
        => FromRest(rest, "error") ?? (string.IsNullOrEmpty(rc) ? null : rc);

    private static string? Named(string? declared, IDictionary<string, object>? rest)
    {
        if (!string.IsNullOrEmpty(declared))
        {
            return declared;
        }
        return FromRest(rest, "error") ?? FromRest(rest, "rc");
    }

    private static string? FromRest(IDictionary<string, object>? rest, string field)
        => rest is not null && rest.TryGetValue(field, out var value)
            && value is JsonElement { ValueKind: JsonValueKind.String } text
            && !string.IsNullOrEmpty(text.GetString())
            ? text.GetString()
            : null;

    private static string? FieldFromJson(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }
            foreach (var field in new[] { "error", "rc" })
            {
                if (doc.RootElement.TryGetProperty(field, out var value)
                    && value.ValueKind == JsonValueKind.String)
                {
                    return value.GetString();
                }
            }
        }
        catch (JsonException)
        {
            // A non-JSON body is not worth failing over; the generic message covers it.
        }
        return null;
    }

    // The generated client collects headers into a plain Dictionary keyed by the exact casing the
    // server sent, so this has to match case-insensitively rather than index by name.
    private static TimeSpan? RetryAfterOf(IReadOnlyDictionary<string, IEnumerable<string>>? headers)
    {
        if (headers is null)
        {
            return null;
        }
        string? value = null;
        foreach (var header in headers)
        {
            if (string.Equals(header.Key, "Retry-After", StringComparison.OrdinalIgnoreCase))
            {
                value = header.Value?.FirstOrDefault();
                break;
            }
        }
        return ParseRetryAfter(value);
    }

    /// <summary>
    /// A <c>Retry-After</c> value as a wait, or null when it is in neither of its two forms, which
    /// on a 429 reads as a spent quota. Seconds past <see cref="int.MaxValue"/> are no wait
    /// either.
    /// </summary>
    internal static TimeSpan? ParseRetryAfter(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        value = value.Trim();
        // NumberStyles.None takes ASCII digits and nothing else: no sign, no point, no space.
        if (int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
        {
            return TimeSpan.FromSeconds(seconds);
        }
        if (HttpDate(value) is not { } when)
        {
            return null;
        }
        var wait = when - DateTimeOffset.UtcNow;
        return wait > TimeSpan.Zero ? wait : TimeSpan.Zero;
    }

    // The instant an HTTP date names, or null when it is in none of the three forms or names no
    // real time, such as 31 November. The day of the week is read but not checked against the date.
    private static DateTimeOffset? HttpDate(string value)
    {
        int year;
        var m = ImfFixdate.Match(value);
        if (!m.Success)
        {
            m = Asctime.Match(value);
        }
        if (m.Success)
        {
            year = int.Parse(m.Groups["year"].Value, CultureInfo.InvariantCulture);
        }
        else if ((m = Rfc850.Match(value)).Success)
        {
            year = FullYear(int.Parse(m.Groups["year"].Value, CultureInfo.InvariantCulture));
        }
        else
        {
            return null;
        }
        try
        {
            return new DateTimeOffset(
                year,
                Array.IndexOf(Months, m.Groups["month"].Value) + 1,
                int.Parse(m.Groups["day"].Value.Trim(), CultureInfo.InvariantCulture),
                int.Parse(m.Groups["hour"].Value, CultureInfo.InvariantCulture),
                int.Parse(m.Groups["minute"].Value, CultureInfo.InvariantCulture),
                int.Parse(m.Groups["second"].Value, CultureInfo.InvariantCulture),
                TimeSpan.Zero);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    // RFC 850's two-digit year, read as RFC 9110 says: one that would land more than 50 years ahead
    // is the most recent past year ending in those digits.
    private static int FullYear(int twoDigits)
    {
        var now = DateTime.UtcNow.Year;
        var year = now - (now % 100) + twoDigits;
        return year > now + 50 ? year - 100 : year;
    }

    // The same header off object storage's response, read as it arrived. The typed
    // headers.RetryAfter goes through .NET's own HTTP date reader, which takes an offset, `UTC`, no
    // zone, a two-digit year and one-digit fields, so through 5.11.0 a 429 dated any of those ways
    // was waited out rather than read as a spent quota (measured 2026-11-11).
    internal static TimeSpan? RetryAfterOf(System.Net.Http.Headers.HttpResponseHeaders headers)
        => headers.NonValidated.TryGetValues("Retry-After", out var values)
            ? ParseRetryAfter(values.FirstOrDefault())
            : null;

    private static TimeSpan Backoff(int attempt)
    {
        var wait = BackoffBase * Math.Pow(2, Math.Min(attempt, 16));
        return wait > BackoffCap ? BackoffCap : wait;
    }
}

// A failure an attempt has already classified, carried out of it so ExecuteAsync retries it by the
// same rule as a generated call's. A VpnDetectionException thrown inside an attempt escapes
// unretried, so a failure that must be retried wraps itself in this.
internal sealed class ClassifiedException(VpnDetectionException failure)
    : Exception(failure.Message, failure)
{
    internal VpnDetectionException Failure { get; } = failure;
}

public partial class BatchLookupResponse
{
    /// <summary>The status the answer came with, set as it is read.</summary>
    internal int Status { get; set; }
}

// The generated client emits no auth plumbing at all and knows nothing about redirects, so both
// go on through the two hooks it does leave open.
internal partial class WireClient
{
    private string? apiAuthority;

    internal string? ApiKey { get; set; }

    // NSwag also starts every member at a default, so `{}` read as an answer: a lookup of nulls, an
    // empty plan, an empty catalog (5.4.1, measured 2026-10-13). And System.Text.Json sets a null
    // into a reference-typed member, or into a list or map, without a word, so a database's `name`,
    // a version's `id`, `formats: [null]`, a location's `country` and the plan's `key` came back as
    // null (5.9.0, measured 2026-10-25). Every member the spec requires and never sends as null is
    // required on the wire instead and refused as null at any depth, and a list or map the spec
    // allows to be absent still holds no null, which a body breaking either fails as an answer this
    // client cannot read.
    //
    // System.Text.Json reads a DateTimeOffset in more forms than the spec's `date-time`: 5.9.0 took
    // a date alone as midnight, a time with no offset in the machine's own zone, `+05` and a time
    // without seconds (measured 2026-10-25). Its DateOnly reader takes `full-date` alone.
    //
    // NSwag's JsonStringEnumConverter read a NUMBER, a numeric string and any case as an enum, so
    // 5.10.1 read `"standing": 0` and `"LICENSED"` as `Licensed` (measured 2026-10-29), and an enum
    // refused a value the API added, so 5.15.0 failed on a `tier` of `data` (measured 2026-11-17).
    // scripts/normalize_generated.py opens every enum an answer carries into a class holding the
    // value as served, read from a JSON string alone (VocabularyConverter), the one in a list included.
    static partial void UpdateJsonSerializerSettings(JsonSerializerOptions settings)
    {
        settings.Converters.Add(new Rfc3339DateTimeConverter());
        settings.TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { RequireAnswerMembers } };
    }

    // By the generated type that carries them, from each schema's `required` list less the members
    // it marks nullable; a test holds this to the generated types' own nullability. The three
    // envelopes are matched by their one member, since NSwag names them Response, Response2 and
    // Response3, and the checksum answer's other two by its type, which that test also checks.
    internal static readonly IReadOnlyDictionary<Type, string[]> AnswerMembers = new Dictionary<Type, string[]>
    {
        [typeof(LookupResponse)] = ["ip"],
        [typeof(Location)] = ["continent",
            "continent_name",
            "country",
            "country_name",
            "timezone",
            "currency_code",
            "currency_name",
            "currency_symbol",
            "flag_emoji",
            "flag_unicode"],
        [typeof(Asn)] = ["asn", "name", "domain", "prefix", "country", "rpki_status"],
        [typeof(WebDetail)] = ["port",
            "tls_ok",
            "session_ok",
            "status_code",
            "server",
            "location",
            "title",
            "cert_subject_cn",
            "cert_subject_o",
            "cert_issuer_dn",
            "cert_browser_trusted",
            "tls_version",
            "first_seen",
            "last_seen"],
        [typeof(Company)] = ["name", "domain"],
        [typeof(AbuseContact)] = ["email"],
        [typeof(UserAgentVerdict)] = ["agent", "kind", "verdict"],
        [typeof(BatchLookupResponse)] = ["results", "errors"],
        [typeof(BatchLookupError)] = ["status", "error"],
        [typeof(Entitlement)] = ["org_id", "apikey", "plan", "usage"],
        [typeof(EntitlementApikey)] = ["id", "allowed_cidrs"],
        [typeof(EntitlementPlan)] = ["key", "name", "tier"],
        [typeof(EntitlementUsage)] = ["requests", "quota", "window_start", "window_end"],
        [typeof(Database)] = ["base", "name", "summary", "in_term", "standing", "open", "versions"],
        [typeof(DatabaseVersion)] = ["id", "version", "formats"],
        [typeof(DatabaseFormatSize)] = ["format"],
        [typeof(DatabaseMetadata)] = ["id", "updated", "entries", "schema"],
        [typeof(DatabaseMetadataColumn)] = ["name", "type"],
        [typeof(DatabaseMetadataColumnValue)] = ["value", "label", "description"],
        [typeof(DbChecksums)] = ["md5", "sha1", "sha256", "sha512"],
        [typeof(Download)] = ["dataset_id", "format", "outcome", "sample", "open", "created"],
        [typeof(Response2)] = ["id", "format", "checksums"],
    };

    // Members the spec requires whose generated property stays nullable, so the public type is the
    // one earlier releases shipped (scripts/generator_input.py); the table above still requires them.
    internal static readonly IReadOnlyDictionary<Type, string[]> HeldOptional = new Dictionary<Type, string[]>
    {
        [typeof(Asn)] = ["country", "rpki_status"],
    };

    // Every type a lookup's answer is made of. The spec marks no member of any of them nullable.
    internal static readonly HashSet<Type> LookupTypes =
    [
        typeof(LookupResponse), typeof(VpnDetail), typeof(ClassDetail), typeof(ProxyDetail), typeof(IspproxyDetail),
        typeof(PubproxyDetail), typeof(CarrierDetail), typeof(SatelliteDetail), typeof(SshDetail), typeof(SmtpDetail),
        typeof(WebDetail), typeof(DnsResolverDetail), typeof(BitTorrentDetail), typeof(BotDetail), typeof(Location),
        typeof(Asn), typeof(Company), typeof(AbuseContact), typeof(UserAgentVerdict),
    ];

    // The AS's `type`, which the free plan's answer lacks, is optional in the spec and typed as never
    // null. Its public type is nullable and reads null where the wire left it out, so it is not in the
    // table above, and one that is there as null is still no answer this client can read. No member of
    // a lookup's answer is nullable either (LookupTypes).
    internal static readonly IReadOnlyDictionary<Type, string[]> OptionalNeverNull = new Dictionary<Type, string[]>
    {
        [typeof(Asn)] = ["type"],
    };

    internal static readonly HashSet<string> EnvelopeMembers = ["databases", "downloads", "checksums"];

    // Members the spec gives `format: date` whose generated property stays a string, so the public
    // type is the one earlier releases shipped (scripts/generator_input.py). Each is still read as a
    // calendar day alone, as the DateOnly members are: through 6.3.0 any string came back as served.
    internal static readonly IReadOnlyDictionary<Type, string[]> DayMembers = new Dictionary<Type, string[]>
    {
        [typeof(BotDetail)] = ["first_seen", "last_seen"],
        [typeof(SshDetail)] = ["first_seen", "last_seen"],
        [typeof(SmtpDetail)] = ["first_seen", "last_seen"],
        [typeof(WebDetail)] = ["first_seen", "last_seen"],
        [typeof(DnsResolverDetail)] = ["first_seen", "last_seen"],
        [typeof(BitTorrentDetail)] = ["first_seen", "last_seen"],
    };

    // RFC 3339's `full-date` and nothing else: ASCII digits, no time, no zone, no final newline, and
    // a day the calendar has.
    private static readonly Regex FullDate = new(@"^[0-9]{4}-[0-9]{2}-[0-9]{2}\z", RegexOptions.CultureInvariant);

    internal static string Day(string value, string name)
        => FullDate.IsMatch(value)
            && DateOnly.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)
            ? value
            : throw new JsonException($"`{name}` is not a calendar day as YYYY-MM-DD");

    private static void RequireAnswerMembers(JsonTypeInfo info)
    {
        if (info.Kind != JsonTypeInfoKind.Object || info.Type.Assembly != typeof(WireClient).Assembly)
        {
            return;
        }
        var members = AnswerMembers.TryGetValue(info.Type, out var named) ? named : [];
        var neverNull = OptionalNeverNull.TryGetValue(info.Type, out var optional) ? optional : [];
        var nullability = new NullabilityInfoContext();
        foreach (var property in info.Properties)
        {
            // A batch's entries are read one by one, so an entry this client cannot read is that
            // address's error alone: 6.2.1 failed every address of the chunk for one, and sent the
            // chunk again (measured 2026-11-21). A map that is no object still fails the chunk.
            if (info.Type == typeof(BatchLookupResponse))
            {
                property.CustomConverter = property.Name switch
                {
                    "results" => new EntryMapConverter<LookupResponse>(),
                    "errors" => new EntryMapConverter<BatchLookupError>(),
                    _ => property.CustomConverter,
                };
            }
            // An unset or empty map is left out rather than written as null or {}, so a chunk where
            // no address carries a user agent is the request it always was.
            if (info.Type == typeof(BatchLookupRequest) && property.Name == "user_agents")
            {
                property.ShouldSerialize = (_, value) => value is IDictionary<string, string> { Count: > 0 };
            }
            if (info.Type == typeof(DatabaseMetadata) && property.Name == "sample" && property.Set is { } setSample)
            {
                property.Set = (target, value) => setSample(target, SampleRows(value));
            }
            if (DayMembers.TryGetValue(info.Type, out var days) && days.Contains(property.Name)
                && property.Set is { } setDay)
            {
                var day = property.Name;
                property.Set = (target, value) => setDay(target, value is string text ? Day(text, day) : value);
            }
            var name = property.Name;
            // The spec marks no member of a lookup's answer nullable, so a null one is refused at any
            // depth: `"vpn":null` read as a plan that serves no detail, and `"vpn":{"provider":null}`
            // as one that serves no provider.
            var absentOnly = neverNull.Contains(name)
                || (LookupTypes.Contains(info.Type) && !members.Contains(name) && !property.IsExtensionData);
            if (absentOnly && property.Set is { } served)
            {
                // A member that is there is read as served, and one that is null or of another type
                // is still no answer this client can read: absent reads null, a present null is refused.
                property.Set = (target, value) => served(target, NotNull(value, name));
                continue;
            }
            if (property.Set is not { } set || property.PropertyType.IsValueType)
            {
                property.IsRequired |= members.Contains(property.Name);
                continue;
            }
            if (members.Contains(name) || EnvelopeMembers.Contains(name))
            {
                property.IsRequired = true;
                property.Set = (target, value) => set(target, NotNull(value, name));
            }
            else if (property.AttributeProvider is PropertyInfo declared
                && nullability.Create(declared).GenericTypeArguments is { Length: > 0 } entries
                && entries.All(entry => entry.ReadState == NullabilityState.NotNull || entry.Type.IsValueType))
            {
                // Absent is allowed, a null inside it is not: `protocols: [null]` came back as served.
                property.Set = (target, value) => set(target, value is null ? null : Entries(value, name));
            }
        }
    }

    // IsRequired asks only that a member be there, and System.Text.Json sets a null into a
    // reference-typed member, or into a list or map, without a word.
    private static object NotNull(object? value, string name)
    {
        switch (value)
        {
            case null:
                throw new JsonException($"`{name}` is null, or holds a null");
            case System.Collections.IDictionary map:
                foreach (var entry in map.Values)
                {
                    NotNull(entry, name);
                }
                break;
            case System.Collections.IEnumerable list and not string:
                foreach (var entry in list)
                {
                    NotNull(entry, name);
                }
                break;
        }
        return value;
    }

    // A sample row is an object whatever its columns, and the generated type holds it as `object`,
    // so 5.10.1 handed a row of null, 1, "x" or [] back as served (measured 2026-10-29).
    private static object? SampleRows(object? value)
    {
        foreach (var rows in (value as System.Collections.IDictionary)?.Values ?? Array.Empty<object>())
        {
            foreach (var row in rows as System.Collections.IEnumerable ?? Array.Empty<object>())
            {
                if (row is not JsonElement { ValueKind: JsonValueKind.Object })
                {
                    throw new JsonException("`sample` holds a row that is not an object");
                }
            }
        }
        return value;
    }

    private static object Entries(object value, string name)
    {
        var entries = value is System.Collections.IDictionary map ? map.Values : value as System.Collections.IEnumerable;
        foreach (var entry in entries ?? Array.Empty<object>())
        {
            if (entry is null)
            {
                throw new JsonException($"`{name}` holds a null");
            }
        }
        return value;
    }

    // The longest URL .NET 8 can build: one character more and `new Uri` throws a raw
    // UriFormatException, where .NET 10 builds any length.
    private const int LongestUrl = 65_519;

    // Asked by every generated call before it builds its Uri, so a caller's text too long for one is
    // this library's own error on every runtime, with nothing sent. The message names what is long
    // and never quotes it.
    partial void PrepareRequest(HttpClient client, HttpRequestMessage request, StringBuilder urlBuilder)
    {
        if (urlBuilder.Length <= LongestUrl)
        {
            return;
        }
        // A database call holds the caller's text in its query. Elsewhere the longer half says which
        // it was, the address in the path or the agent after it.
        var url = urlBuilder.ToString();
        var query = url.IndexOf('?', StringComparison.Ordinal);
        var what = url.Contains("api/v1/database/", StringComparison.Ordinal) ? "database ID or build"
            : query >= 0 && url.Length - query > query ? "user agent"
            : "address";
        throw new VpnDetectionException(ErrorKind.BadRequest, $"the {what} is too long to send");
    }

    partial void PrepareRequest(HttpClient client, HttpRequestMessage request, string url)
    {
        Wire.Name(request);
        if (!string.IsNullOrEmpty(ApiKey))
        {
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + ApiKey);
        }
    }

    // The download endpoint answers 302 and this library hands the link back rather than the
    // bytes. An HttpClient that follows redirects gets object storage's 200 instead, which the
    // generated code takes for success, and .NET follows them by DEFAULT, so a borrowed client is
    // the dangerous case.
    partial void ProcessResponse(HttpClient client, HttpResponseMessage response)
    {
        if (!response.IsSuccessStatusCode)
        {
            return;
        }
        var final = response.RequestMessage?.RequestUri;
        var api = ApiAuthority();
        if (final is null || !final.IsAbsoluteUri || api.Length == 0)
        {
            return;
        }
        if (!string.Equals(final.Authority, api, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"the API redirected to {final.Authority} and the HttpClient followed it; "
                + "set AllowAutoRedirect = false on its handler so a dataset download returns a "
                + "link instead of gigabytes of data");
        }
        // The download link answers 302 and nothing else, so a 2xx from it is no link: the
        // server's fault, retried with its status like any answer this client cannot read.
        if (final.AbsolutePath.EndsWith("/api/v1/database/download", StringComparison.Ordinal))
        {
            throw new WireException(
                "expected a redirect to object storage", (int)response.StatusCode, null,
                new Dictionary<string, IEnumerable<string>>(), null);
        }
    }

    private string ApiAuthority()
        => apiAuthority ??= Uri.TryCreate(BaseUrl, UriKind.Absolute, out var parsed)
            ? parsed.Authority
            : string.Empty;
}

/// <summary>
/// A map of batch entries whose every entry was read on its own: the ones that could not be read
/// are named in <see cref="Unreadable"/>, each with the reason, and left out of the map.
/// </summary>
internal sealed class EntryMap<T> : Dictionary<string, T>
{
    internal EntryMap()
        : base(StringComparer.Ordinal)
    {
    }

    internal Dictionary<string, string> Unreadable { get; } = new(StringComparer.Ordinal);
}

/// <summary>
/// Reads a batch's <c>results</c> or <c>errors</c> entry by entry with the same options, so the
/// required members and every converter still apply to each one, into an <see cref="EntryMap{T}"/>.
/// </summary>
internal sealed class EntryMapConverter<T> : JsonConverter<IDictionary<string, T>>
    where T : class
{
    public override IDictionary<string, T> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException($"a batch map is a {reader.TokenType}, not an object");
        }
        var map = new EntryMap<T>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            var key = reader.GetString()!;
            reader.Read();
            using var entry = JsonDocument.ParseValue(ref reader);
            try
            {
                if (entry.Deserialize<T>(options) is { } value)
                {
                    map[key] = value;
                }
                else
                {
                    map.Unreadable[key] = "the entry is null";
                }
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException or ArgumentException)
            {
                map.Unreadable[key] = e.Message;
            }
        }
        return map;
    }

    public override void Write(Utf8JsonWriter writer, IDictionary<string, T> value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        foreach (var (key, entry) in value)
        {
            writer.WritePropertyName(key);
            JsonSerializer.Serialize(writer, entry, options);
        }
        writer.WriteEndObject();
    }
}

/// <summary>
/// RFC 3339's <c>date-time</c> and nothing else: seconds and an offset required, an offset hour of
/// at most 23, and a day, hour or second that does not exist refused by the constructor. ASCII
/// digits and <c>\z</c>, since .NET's <c>\d</c> takes any script's digits and <c>$</c> a trailing
/// newline: 5.10.1 read a date-time ending in one, and failed with a raw FormatException on an
/// Arabic-Indic digit (measured 2026-10-29).
/// </summary>
internal sealed partial class Rfc3339DateTimeConverter : JsonConverter<DateTimeOffset>
{
    [GeneratedRegex(@"\A([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))\z")]
    private static partial Regex Form();

    public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var text = reader.TokenType == JsonTokenType.String ? reader.GetString() : null;
        return text is not null && Parse(text) is { } value
            ? value
            : throw new JsonException($"not an RFC 3339 date-time: {text ?? reader.TokenType.ToString()}");
    }

    public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options)
        => writer.WriteStringValue(value.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz", CultureInfo.InvariantCulture));

    internal static DateTimeOffset? Parse(string text)
    {
        var m = Form().Match(text);
        if (!m.Success)
        {
            return null;
        }
        int At(int group) => int.Parse(m.Groups[group].Value, NumberStyles.None, CultureInfo.InvariantCulture);
        var offset = TimeSpan.Zero;
        if (!m.Groups[8].Success)
        {
            if (At(10) > 23 || At(11) > 59)
            {
                return null;
            }
            offset = new TimeSpan(At(10), At(11), 0) * (m.Groups[9].Value == "-" ? -1 : 1);
        }
        try
        {
            // DateTimeOffset holds an offset of at most 14 hours, and RFC 3339 allows 23:59, so one
            // past it is read as the same instant at UTC.
            var local = new DateTime(At(1), At(2), At(3), At(4), At(5), At(6));
            var value = offset.Duration() <= TimeSpan.FromHours(14)
                ? new DateTimeOffset(local, offset)
                : new DateTimeOffset(local - offset, TimeSpan.Zero);
            var fraction = m.Groups[7].Value;
            return fraction.Length == 0
                ? value
                : value.AddTicks(long.Parse(fraction.PadRight(7, '0')[..7], NumberStyles.None, CultureInfo.InvariantCulture));
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}

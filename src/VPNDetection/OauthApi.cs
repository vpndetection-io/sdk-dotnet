using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace VPNDetection;

/// <summary>
/// Sign a person in with OAuth, by the device flow or the authorization code flow, reached through
/// <see cref="VpnDetectionClient.Oauth"/>.
/// </summary>
/// <remarks>
/// <para>Only a client we registered, such as our CLI, can use the device flow. It starts a sign-in with
/// <see cref="DeviceAuthorizationAsync(string, DeviceAuthorizationOptions?, CancellationToken)"/>, shows
/// the person <see cref="DeviceAuthorization.VerificationUri"/> and <see cref="DeviceAuthorization.UserCode"/>,
/// and waits in <see cref="PollDeviceTokenAsync(string, DeviceAuthorization, CancellationToken)"/> while
/// they approve it in a browser.</para>
/// <para>Any other app uses the authorization code flow: it sends them to
/// <see cref="AuthorizationUrl(string, string, string, AuthorizationUrlOptions?)"/> with a pair from
/// <see cref="CreatePkce"/>, and trades the code the redirect brings back in
/// <see cref="ExchangeAuthorizationCodeAsync(string, string, string, string, CancellationToken)"/>. Its client
/// ID is the https URL of a client metadata document it serves, or the ID that
/// <see cref="RegisterAsync(IReadOnlyList{string}, RegisterOptions?, CancellationToken)"/> returns.</para>
/// <para>No request here carries the client's API key, and none needs one: build the client without
/// a key to sign someone in.</para>
/// </remarks>
public sealed class OauthApi
{
    private const string DeviceCodeGrant = "urn:ietf:params:oauth:grant-type:device_code";

    /// <summary>The only PKCE method the server accepts.</summary>
    internal const string PkceMethod = "S256";

    // Refuses a lone surrogate rather than sending U+FFFD in its place.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // The resolver is named because a trimmed app turns the default one, by reflection, off.
    private static readonly JsonSerializerOptions Decoding = new() { TypeInfoResolver = new DefaultJsonTypeInfoResolver() };

    private static readonly string[] MetadataRequired = { "issuer", "authorization_endpoint", "token_endpoint" };

    private static readonly string[] DeviceRequired =
        { "device_code", "user_code", "verification_uri", "expires_in", "interval" };

    private static readonly string[] TokenRequired = { "access_token", "token_type", "expires_in" };

    private static readonly string[] RegisterRequired =
        { "client_id", "client_id_issued_at", "client_name", "redirect_uris", "token_endpoint_auth_method" };

    private readonly HttpClient http;
    private readonly string baseUrl;
    // Where AuthorizationUrl sends a person's browser, which never carries a login.
    private readonly string browserBaseUrl;
    private readonly int retries;
    private readonly TimeSpan? timeout;

    internal OauthApi(HttpClient http, string baseUrl, string browserBaseUrl, int retries, TimeSpan? timeout)
    {
        this.http = http;
        this.baseUrl = baseUrl;
        this.browserBaseUrl = browserBaseUrl;
        this.retries = retries;
        this.timeout = timeout;
    }

    // The poll's wait and its monotonic clock, replaced together by the tests so the deadline reads
    // the same time the waits spent.
    internal Func<TimeSpan, CancellationToken, Task> Sleep { get; set; } = Task.Delay;

    internal Func<TimeSpan> Now { get; set; } = () => Stopwatch.GetElapsedTime(0);

    /// <summary>The authorization server's metadata document (RFC 8414).</summary>
    public Task<OauthMetadata> MetadataAsync(CancellationToken cancellationToken = default)
        => MetadataAsync(null, cancellationToken);

    /// <inheritdoc cref="MetadataAsync(CancellationToken)"/>
    public Task<OauthMetadata> MetadataAsync(OauthOptions? options, CancellationToken cancellationToken = default)
        => Wire.ExecuteAsync(
            retries,
            Wire.TimeoutFor(options?.RequestTimeout, timeout),
            async ct => Decode<OauthMetadata>(
                await SendAsync(HttpMethod.Get, "/.well-known/oauth-authorization-server", null, ct)
                    .ConfigureAwait(false),
                MetadataRequired),
            cancellationToken);

    /// <summary>Start a device sign-in, with no scope of its own.</summary>
    public Task<DeviceAuthorization> DeviceAuthorizationAsync(
        string clientId, CancellationToken cancellationToken = default)
        => DeviceAuthorizationAsync(clientId, null, cancellationToken);

    /// <summary>
    /// Start a device sign-in: the codes to show the person, and the one to poll with.
    /// </summary>
    /// <remarks>
    /// Consumes nothing, so a transient failure is retried like any other call. Answers
    /// <c>slow_down</c> as an <see cref="OauthException"/> when this address starts too many.
    /// </remarks>
    public Task<DeviceAuthorization> DeviceAuthorizationAsync(
        string clientId, DeviceAuthorizationOptions? options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        var form = new List<KeyValuePair<string, string>> { new("client_id", clientId) };
        if (options?.Scope is { } scope)
        {
            form.Add(new("scope", scope));
        }
        if (options?.Resource is { } resource)
        {
            form.Add(new("resource", resource));
        }
        return Wire.ExecuteAsync(
            retries,
            Wire.TimeoutFor(options?.RequestTimeout, timeout),
            async ct => Decode<DeviceAuthorization>(
                await SendAsync(HttpMethod.Post, "/oauth/device_authorization", form, ct).ConfigureAwait(false),
                DeviceRequired),
            cancellationToken);
    }

    /// <summary>Exchange an approved device code for tokens, once.</summary>
    public Task<TokenResponse> ExchangeDeviceCodeAsync(
        string clientId, string deviceCode, CancellationToken cancellationToken = default)
        => ExchangeDeviceCodeAsync(clientId, deviceCode, null, cancellationToken);

    /// <summary>Exchange an approved device code for tokens, once.</summary>
    /// <remarks>
    /// <para>Never retried: the server spends the code on approval, so a retry after a lost success
    /// loses the tokens. <c>authorization_pending</c> and <c>slow_down</c> arrive as an
    /// <see cref="OauthException"/>; <see cref="PollDeviceTokenAsync(string, DeviceAuthorization, CancellationToken)"/>
    /// is the loop around them.</para>
    /// <para><see cref="TokenResponse.Apikey"/> is the key the person picked, when its secret can be
    /// read back.</para>
    /// </remarks>
    public Task<TokenResponse> ExchangeDeviceCodeAsync(
        string clientId, string deviceCode, OauthOptions? options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(deviceCode);
        return ExchangeAsync(
            new() { new("grant_type", DeviceCodeGrant), new("device_code", deviceCode), new("client_id", clientId) },
            options,
            cancellationToken);
    }

    /// <summary>Exchange a refresh token for a new pair, once.</summary>
    public Task<TokenResponse> ExchangeRefreshTokenAsync(
        string clientId, string refreshToken, CancellationToken cancellationToken = default)
        => ExchangeRefreshTokenAsync(clientId, refreshToken, null, cancellationToken);

    /// <summary>Exchange a refresh token for a new pair, once.</summary>
    /// <remarks>
    /// Never retried: the server spends the refresh token before minting the new pair, so keep the
    /// <see cref="TokenResponse.RefreshToken"/> this answers. A refresh names the key
    /// (<see cref="TokenResponse.ApikeyId"/>) but never reveals it.
    /// </remarks>
    public Task<TokenResponse> ExchangeRefreshTokenAsync(
        string clientId, string refreshToken, OauthOptions? options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(refreshToken);
        return ExchangeAsync(
            new() { new("grant_type", "refresh_token"), new("refresh_token", refreshToken), new("client_id", clientId) },
            options,
            cancellationToken);
    }

    /// <summary>Revoke a token, with the client's defaults.</summary>
    public Task RevokeAsync(string clientId, string token, CancellationToken cancellationToken = default)
        => RevokeAsync(clientId, token, null, cancellationToken);

    /// <summary>
    /// Revoke a token. A refresh token ends the whole sign-in and every token it issued, which is
    /// how a machine signs out.
    /// </summary>
    /// <remarks>The server answers success for any token, known or not.</remarks>
    public Task RevokeAsync(
        string clientId, string token, OauthOptions? options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(token);
        var form = new List<KeyValuePair<string, string>> { new("token", token), new("client_id", clientId) };
        return Wire.ExecuteAsync(
            retries,
            Wire.TimeoutFor(options?.RequestTimeout, timeout),
            async ct =>
            {
                await SendAsync(HttpMethod.Post, "/oauth/revoke", form, ct, readBody: false).ConfigureAwait(false);
                return true;
            },
            cancellationToken);
    }

    /// <summary>Register a client for the authorization code flow, with no name of its own.</summary>
    public Task<ClientRegistration> RegisterAsync(
        IReadOnlyList<string> redirectUris, CancellationToken cancellationToken = default)
        => RegisterAsync(redirectUris, null, cancellationToken);

    /// <summary>
    /// Register a client for the authorization code flow, for an app that cannot serve a Client ID
    /// Metadata Document, and get its <c>client_id</c>.
    /// </summary>
    /// <remarks>
    /// Each redirect URI must be https on a public host name, or http on a loopback address, which then
    /// matches on any port; the server refuses any other with an <see cref="OauthException"/> coded
    /// <c>invalid_redirect_uri</c>. Nothing is kept until a person approves the client, so registering
    /// again costs nothing, and a transient failure is retried like any other call.
    /// </remarks>
    /// <exception cref="ArgumentException">No redirect URI, an empty one, or a value with no UTF-8 form.</exception>
    public Task<ClientRegistration> RegisterAsync(
        IReadOnlyList<string> redirectUris, RegisterOptions? options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(redirectUris);
        if (redirectUris.Count == 0)
        {
            throw new ArgumentException("redirectUris must list at least one URI", nameof(redirectUris));
        }
        var uris = new JsonArray();
        for (var i = 0; i < redirectUris.Count; i++)
        {
            var name = $"redirectUris[{i}]";
            // Cast, so that a string node is added: the generic Add<T> needs the reflection a trimmed app
            // turns off.
            uris.Add((JsonNode?)Utf8(Required(redirectUris[i], name), name));
        }
        var body = new JsonObject { ["redirect_uris"] = uris };
        if (options?.ClientName is { Length: > 0 } clientName)
        {
            body["client_name"] = Utf8(clientName, "clientName");
        }
        var json = body.ToJsonString();
        return Wire.ExecuteAsync(
            retries,
            Wire.TimeoutFor(options?.RequestTimeout, timeout),
            async ct => Decode<ClientRegistration>(
                await SendAsync(HttpMethod.Post, "/oauth/register", null, ct, json: json).ConfigureAwait(false),
                RegisterRequired),
            cancellationToken);
    }

    /// <summary>
    /// The URL to open in the person's browser for the authorization code flow. Makes no request.
    /// </summary>
    /// <remarks>
    /// Once they decide, the server redirects to <paramref name="redirectUri"/> with a <c>code</c> for
    /// <see cref="ExchangeAuthorizationCodeAsync(string, string, string, string, CancellationToken)"/>
    /// and the <c>state</c> given here, or with an <c>error</c>. Every value is percent-encoded over
    /// UTF-8, leaving only <c>A-Z a-z 0-9 - . _ ~</c> literal.
    /// </remarks>
    /// <param name="clientId">The client ID.</param>
    /// <param name="redirectUri">Where the server sends the person back.</param>
    /// <param name="codeChallenge">The <see cref="Pkce.Challenge"/> of a pair from <see cref="CreatePkce"/>.</param>
    /// <param name="options">The scope, state and resource to ask for.</param>
    /// <exception cref="ArgumentException">A required value is empty, or a value has no UTF-8 form.</exception>
    public string AuthorizationUrl(
        string clientId, string redirectUri, string codeChallenge, AuthorizationUrlOptions? options = null)
    {
        var query = new StringBuilder();
        AppendParameter(query, "response_type", "code");
        AppendParameter(query, "client_id", Required(clientId, nameof(clientId)));
        AppendParameter(query, "redirect_uri", Required(redirectUri, nameof(redirectUri)));
        AppendParameter(query, "code_challenge", Required(codeChallenge, nameof(codeChallenge)));
        AppendParameter(query, "code_challenge_method", PkceMethod);
        foreach (var (name, value) in new[]
                 { ("scope", options?.Scope), ("state", options?.State), ("resource", options?.Resource) })
        {
            if (!string.IsNullOrEmpty(value))
            {
                AppendParameter(query, name, value);
            }
        }
        return $"{browserBaseUrl}/oauth/authorize?{query}";
    }

    /// <summary>Exchange the code a sign-in's redirect brought back for tokens, once.</summary>
    public Task<TokenResponse> ExchangeAuthorizationCodeAsync(
        string clientId, string code, string codeVerifier, string redirectUri,
        CancellationToken cancellationToken = default)
        => ExchangeAuthorizationCodeAsync(clientId, code, codeVerifier, redirectUri, null, cancellationToken);

    /// <summary>Exchange the code a sign-in's redirect brought back for tokens, once.</summary>
    /// <remarks>
    /// <paramref name="codeVerifier"/> is the <see cref="Pkce.Verifier"/> whose challenge went into the
    /// authorization URL, and <paramref name="redirectUri"/> that URL's, exactly. Never retried: the
    /// server spends the code on first read, before it checks the verifier, so a retry could only be
    /// refused.
    /// </remarks>
    public Task<TokenResponse> ExchangeAuthorizationCodeAsync(
        string clientId, string code, string codeVerifier, string redirectUri, OauthOptions? options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(codeVerifier);
        ArgumentNullException.ThrowIfNull(redirectUri);
        return ExchangeAsync(
            new()
            {
                new("grant_type", "authorization_code"), new("code", code), new("redirect_uri", redirectUri),
                new("client_id", clientId), new("code_verifier", codeVerifier),
            },
            options,
            cancellationToken);
    }

    /// <summary>
    /// A fresh PKCE pair for one sign-in: 32 bytes from the system's secure random source as the
    /// verifier, with its challenge.
    /// </summary>
    public Pkce CreatePkce()
    {
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        return new Pkce(verifier, PkceChallenge(verifier));
    }

    /// <summary>The <c>S256</c> challenge for a PKCE verifier: its SHA-256, as unpadded base64url.</summary>
    public string PkceChallenge(string verifier)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        return Base64Url(SHA256.HashData(StrictUtf8.GetBytes(verifier)));
    }

    /// <summary>Wait for the person to approve a device sign-in, with the client's defaults.</summary>
    public Task<TokenResponse> PollDeviceTokenAsync(
        string clientId, DeviceAuthorization device, CancellationToken cancellationToken = default)
        => PollDeviceTokenAsync(clientId, device, null, cancellationToken);

    /// <summary>
    /// Wait for the person to approve a device sign-in, and answer its tokens.
    /// </summary>
    /// <remarks>
    /// <para>Waits <see cref="DeviceAuthorization.Interval"/> seconds before every poll, the first
    /// included, and five more for the rest of the call after each <c>slow_down</c>, but never past
    /// <see cref="DeviceAuthorization.ExpiresIn"/>: a wait that would end later ends then. Ends with
    /// <see cref="OauthAccessDeniedException"/> when the person refuses, and with
    /// <see cref="OauthExpiredTokenException"/> when the code expires; one raised without a status
    /// means the code's lifetime, counted from this call, ran out locally.</para>
    /// <para>Any other failure ends the poll unchanged, and calling again with the same
    /// <paramref name="device"/> is safe until it expires. Cancel through
    /// <paramref name="cancellationToken"/>.</para>
    /// </remarks>
    public async Task<TokenResponse> PollDeviceTokenAsync(
        string clientId, DeviceAuthorization device, OauthOptions? options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(device);
        _ = Wire.TimeoutFor(options?.RequestTimeout, timeout);

        var interval = TimeSpan.FromSeconds(device.Interval >= 1 ? device.Interval : 5);
        var deadline = Now() + TimeSpan.FromSeconds(device.ExpiresIn);
        while (true)
        {
            // Slept AFTER each answer rather than on a ticker: every poll restarts the server's own
            // five second clock, early or not. Never past the deadline: an interval that would end
            // after it, served that way or widened by slow_down, sleeps only the time left, and the
            // local expiry follows with no request sent.
            var left = deadline - Now();
            var toDeadline = left <= interval;
            await SleepFor(toDeadline ? (left > TimeSpan.Zero ? left : TimeSpan.Zero) : interval, cancellationToken)
                .ConfigureAwait(false);
            // A wait that ran to the deadline ends the poll without reading the clock again:
            // Task.Delay wakes before the Stopwatch has moved its delay, so through 5.10.2 the poll
            // often asked once more at its deadline (measured 2026-11-06).
            if (toDeadline || Now() >= deadline)
            {
                throw new OauthExpiredTokenException(null, null);
            }
            try
            {
                return await ExchangeDeviceCodeAsync(clientId, device.DeviceCode, options, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OauthException e) when (e.ErrorCode == "authorization_pending")
            {
            }
            catch (OauthException e) when (e.ErrorCode == "slow_down")
            {
                interval += TimeSpan.FromSeconds(5);
            }
        }
    }

    // Task.Delay refuses a wait past about 49.7 days, and an expires_in near the top of an int asks
    // for decades, so a wait that long is slept in parts.
    private async Task SleepFor(TimeSpan wait, CancellationToken cancellationToken)
    {
        while (wait > Wire.LongestWait)
        {
            await Sleep(Wire.LongestWait, cancellationToken).ConfigureAwait(false);
            wait -= Wire.LongestWait;
        }
        await Sleep(wait, cancellationToken).ConfigureAwait(false);
    }

    private Task<TokenResponse> ExchangeAsync(
        List<KeyValuePair<string, string>> form, OauthOptions? options, CancellationToken cancellationToken)
        => Wire.ExecuteAsync(
            0,
            Wire.TimeoutFor(options?.RequestTimeout, timeout),
            async ct => Decode<TokenResponse>(
                await SendAsync(HttpMethod.Post, "/oauth/token", form, ct).ConfigureAwait(false),
                TokenRequired),
            cancellationToken);

    // One attempt, sent straight through the HttpClient. The generated client is no use here: its
    // PrepareRequest attaches the API key, it sends an absent optional field as an empty pair, and
    // it cannot read an OAuth error whose description is not a string, nor a revoke with no body.
    private async Task<Answer> SendAsync(
        HttpMethod method, string path, List<KeyValuePair<string, string>>? form, CancellationToken cancellationToken,
        bool readBody = true, string? json = null)
    {
        using var request = new HttpRequestMessage(method, baseUrl + path);
        Wire.Name(request);
        request.Headers.Accept.ParseAdd("application/json");
        if (form is not null)
        {
            // Values are escaped with Uri.EscapeDataString, so a `+` travels as %2B.
            request.Content = new FormUrlEncodedContent(form);
        }
        else if (json is not null)
        {
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }
        using var response = await http
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        var status = (int)response.StatusCode;
        if (response.IsSuccessStatusCode && !readBody)
        {
            return new Answer(status, string.Empty);
        }
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (response.IsSuccessStatusCode)
        {
            return new Answer(status, body);
        }
        if (status is >= 400 and < 500 && RefusalOf(body, status) is { } refusal)
        {
            throw refusal;
        }
        // Anything else is classified, and retried, exactly as a generated call's failure is.
        // As they arrived: .NET's typed headers would rewrite a Retry-After date it alone accepts into a
        // well-formed one.
        var headers = new Dictionary<string, IEnumerable<string>>();
        foreach (var header in response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated))
        {
            headers[header.Key] = header.Value;
        }
        throw new WireException("the authorization server refused the request", status, body, headers, null);
    }

    private static string Required(string value, string name)
    {
        ArgumentNullException.ThrowIfNull(value, name);
        return value.Length > 0 ? value : throw new ArgumentException($"{name} must not be empty", name);
    }

    private static string Utf8(string value, string name)
    {
        try
        {
            StrictUtf8.GetByteCount(value);
        }
        catch (EncoderFallbackException e)
        {
            throw new ArgumentException($"{name} has no UTF-8 form", name, e);
        }
        return value;
    }

    // Every byte of the value's UTF-8 as %XX but A-Z a-z 0-9 - . _ ~, so a space is %20 and never +.
    private static void AppendParameter(StringBuilder query, string name, string value)
    {
        byte[] bytes;
        try
        {
            bytes = StrictUtf8.GetBytes(value);
        }
        catch (EncoderFallbackException e)
        {
            throw new ArgumentException($"{name} has no UTF-8 form", name, e);
        }
        query.Append(query.Length == 0 ? "" : "&").Append(name).Append('=');
        foreach (var b in bytes)
        {
            if (b is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z' or >= (byte)'0' and <= (byte)'9'
                or (byte)'-' or (byte)'.' or (byte)'_' or (byte)'~')
            {
                query.Append((char)b);
            }
            else
            {
                query.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            }
        }
    }

    private static string Base64Url(byte[] bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // Only a JSON object with a STRING `error` is an OAuth refusal; any other 4xx body is not one.
    private static OauthException? RefusalOf(string body, int status)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("error", out var code)
                || code.ValueKind != JsonValueKind.String)
            {
                return null;
            }
            var description = root.TryGetProperty("error_description", out var d)
                && d.ValueKind == JsonValueKind.String
                ? d.GetString()
                : null;
            return OauthException.Of(code.GetString()!, description, status);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // A 2xx that does not parse, or lacks a member the type always carries, is the server failing
    // rather than a refusal. The generated models cannot tell a missing expires_in from a zero.
    private static T Decode<T>(Answer answer, string[] required)
        where T : class
    {
        try
        {
            using var doc = JsonDocument.Parse(answer.Body);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object
                && required.All(name => root.TryGetProperty(name, out var value)
                    && value.ValueKind != JsonValueKind.Null)
                && !HoldsNullEntry(root)
                && root.Deserialize<T>(Decoding) is { } decoded)
            {
                return decoded;
            }
        }
        catch (JsonException)
        {
            // Reported below, with the status.
        }
        // Carried out of the attempt, so an operation that takes the client's retries retries it
        // as it would a 5xx, while an exchange, which runs with none, fails at once.
        throw new ClassifiedException(new VpnDetectionException(
            ErrorKind.ServerError,
            $"the authorization server answered {answer.Status} without a valid {typeof(T).Name}",
            answer.Status));
    }

    // No OAuth answer's list may hold a null, and System.Text.Json sets one into a list of strings
    // without a word: through 5.11.0 `redirect_uris: [null]` came back from RegisterAsync, and a null
    // in any of the metadata's five lists from MetadataAsync (measured 2026-11-11).
    private static bool HoldsNullEntry(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.Array => element.EnumerateArray()
            .Any(entry => entry.ValueKind == JsonValueKind.Null || HoldsNullEntry(entry)),
        JsonValueKind.Object => element.EnumerateObject().Any(member => HoldsNullEntry(member.Value)),
        _ => false,
    };

    private readonly record struct Answer(int Status, string Body);
}

/// <summary>
/// One sign-in's PKCE pair, from <see cref="OauthApi.CreatePkce"/>: <see cref="Challenge"/> goes into
/// the authorization URL, <see cref="Verifier"/> only to the exchange. <see cref="ToString"/> leaves
/// the verifier out.
/// </summary>
public sealed class Pkce
{
    internal Pkce(string verifier, string challenge)
    {
        Verifier = verifier;
        Challenge = challenge;
    }

    /// <summary>32 random bytes as 43 characters of unpadded base64url.</summary>
    public string Verifier { get; }

    /// <summary>The verifier's SHA-256, as unpadded base64url.</summary>
    public string Challenge { get; }

    /// <summary><c>S256</c>, the only method the server accepts.</summary>
    public string Method => OauthApi.PkceMethod;

    /// <inheritdoc/>
    public override string ToString() => $"Pkce {{ Challenge = {Challenge}, Method = {Method} }}";
}

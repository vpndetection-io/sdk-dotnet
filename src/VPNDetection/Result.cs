using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace VPNDetection;

/// <summary>
/// What a lookup answers.
/// </summary>
/// <remarks>
/// <para>A <c>null</c> flag is one your plan does not include. It never means "we could not check",
/// so null and <c>false</c> are genuinely different answers: null is "not in your plan",
/// <c>false</c> is "checked, and no". Write <c>result.IsHosting ?? false</c> when you only care
/// whether the address is flagged, and compare against <c>null</c> when the difference matters.
/// <see cref="IsVpn"/> is a <c>bool?</c> too: it is null on an answer that does not carry it, such as one
/// with <c>cap_reached</c> true, which
/// <see cref="VpnDetectionClient.LookupAsync(string, CancellationToken)"/> raises as
/// <see cref="CappedAnswerException"/> and carries as <see cref="VpnDetectionException.Result"/>.</para>
/// <para>A detail object that is present but empty (<see cref="Web"/>'s empty list) means the flag
/// above it is false. A populated one always carries every one of its keys.</para>
/// </remarks>
public sealed class Result
{
    private static readonly JsonSerializerOptions CopyOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
        // A JSON number outside double's range can read as infinity. Keep the parsed value
        // in our private copy without changing what the API client accepts.
        NumberHandling = JsonNumberHandling.AllowNamedFloatingPointLiterals,
        Converters = { new ExtraFieldConverter() },
    };

    // An unknown field can hold an escaped string a .NET string cannot represent. Keep the
    // JSON as received instead of asking the writer to decode each of its strings again.
    private sealed class ExtraFieldConverter : JsonConverter<JsonElement>
    {
        public override JsonElement Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => JsonElement.ParseValue(ref reader);

        public override void Write(Utf8JsonWriter writer, JsonElement value, JsonSerializerOptions options)
            => writer.WriteRawValue(value.GetRawText());
    }

    private readonly LookupResponse raw;
    private readonly byte[]? saved;

    private Result(LookupResponse raw, bool isBogon, bool forCache = false)
    {
        this.raw = raw;
        this.IsBogon = isBogon;
        // Write the answer once, before either the cache or another waiting caller can read it.
        if (forCache)
        {
            saved = JsonSerializer.SerializeToUtf8Bytes(raw, CopyOptions);
        }
    }

    internal static Result Of(LookupResponse body, bool forCache = false)
        => new(body, body.IsBogon ?? false, forCache);

    // Every nested object can be edited. Only an unshared answer can be handed out as it is.
    internal Result ForCaller(bool anotherSpelling = false)
    {
        if (saved is null && !anotherSpelling)
        {
            return this;
        }
        var snapshot = saved ?? JsonSerializer.SerializeToUtf8Bytes(raw, CopyOptions);
        return Of(JsonSerializer.Deserialize<LookupResponse>(snapshot, CopyOptions)!);
    }

    /// <summary>
    /// The answer a bogon gets, in the full shape the API serves at its widest plan:
    /// <see cref="IsBogon"/> true and every other flag present and false, every detail object
    /// present and empty, and the location and AS with every field empty, as the API answers a bogon.
    /// </summary>
    /// <remarks>
    /// This is deliberately the WIDEST shape regardless of your plan, so do not infer which fields
    /// your plan includes from a bogon answer.
    /// </remarks>
    internal static Result Bogon(string ip) => new(
        new LookupResponse
        {
            Ip = ip,
            IsBogon = true,
            IsVpn = false,
            IsHosting = false,
            IsRelay = false,
            IsTor = false,
            IsCdn = false,
            IsResproxy = false,
            IsDcproxy = false,
            IsMobproxy = false,
            IsIspproxy = false,
            IsPubproxy = false,
            IsAnycast = false,
            IsCarrier = false,
            IsSatellite = false,
            IsSsh = false,
            IsSmtp = false,
            IsWeb = false,
            IsDnsResolver = false,
            IsBittorrent = false,
            IsBot = false,
            Vpn = new VpnDetail(),
            Hosting = new ClassDetail(),
            Relay = new ClassDetail(),
            Tor = new ClassDetail(),
            Cdn = new ClassDetail(),
            Resproxy = new ProxyDetail(),
            Dcproxy = new ProxyDetail(),
            Mobproxy = new ProxyDetail(),
            Ispproxy = new IspproxyDetail(),
            Pubproxy = new PubproxyDetail(),
            Carrier = new CarrierDetail(),
            Satellite = new SatelliteDetail(),
            Ssh = new SshDetail(),
            Smtp = new SmtpDetail(),
            Web = Array.Empty<WebDetail>(),
            DnsResolver = new DnsResolverDetail(),
            Bittorrent = new BitTorrentDetail(),
            Bot = new BotDetail(),
            Location = new Location
            {
                Continent = "",
                ContinentName = "",
                Country = "",
                CountryName = "",
                Timezone = "",
                CurrencyCode = "",
                CurrencyName = "",
                CurrencySymbol = "",
                FlagEmoji = "",
                FlagUnicode = "",
                Region = "",
                RegionCode = "",
                City = "",
                PostalCode = "",
                Latitude = 0,
                Longitude = 0,
                AccuracyRadius = 0,
                GeonameId = "",
                DmaCode = "",
                LastChanged = "",
            },
            Asn = new Asn { Number = 0, Name = "", Domain = "", Type = "", Prefix = "", Country = "", RpkiStatus = "" },
            Company = new Company { Name = "", Domain = "", Type = "", Country = "" },
            Hostname = "",
            Abuse = new AbuseContact
            {
                Email = "",
                Name = "",
                Phone = "",
                Address = "",
                Country = "",
                Network = "",
                Validated = false,
                UnvalidatedSince = "",
            },
        },
        true);

    /// <summary>The address that was looked up, normalized.</summary>
    public string Ip => raw.Ip;

    /// <summary>
    /// Whether the address is VPN infrastructure. In the core answer, so on every answer a free
    /// key gets. Null on an answer that does not carry it, such as one with <c>cap_reached</c> true,
    /// which a call raises as <see cref="CappedAnswerException"/> and carries as
    /// <see cref="VpnDetectionException.Result"/>: a null then means "not in this answer", never
    /// "not a VPN".
    /// </summary>
    public bool? IsVpn => raw.IsVpn;

    /// <summary>
    /// True for reserved space (private, loopback, documentation and the like), which the client
    /// answers locally without a request. A served answer carries the API's own <c>is_bogon</c>,
    /// and this reads it.
    /// </summary>
    public bool IsBogon { get; }

    /// <summary>Whether the address belongs to a hosting or cloud provider. On a paid plan.</summary>
    public bool? IsHosting => raw.IsHosting;

    /// <summary>Whether the address is a privacy relay egress. On every answer, a free key's included.</summary>
    public bool? IsRelay => raw.IsRelay;

    /// <summary>Whether the address is a Tor node. On every answer, a free key's included.</summary>
    public bool? IsTor => raw.IsTor;

    /// <summary>Whether the address belongs to a CDN. On a paid plan.</summary>
    public bool? IsCdn => raw.IsCdn;

    /// <summary>Whether the address was seen in a residential proxy pool in the last 90 days. On a paid plan.</summary>
    public bool? IsResproxy => raw.IsResproxy;

    /// <summary>Whether the address is one a datacenter proxy service sells or runs on, a proxy company's own ranges included, seen in the last 90 days. On a paid plan.</summary>
    public bool? IsDcproxy => raw.IsDcproxy;

    /// <summary>Whether the address was seen in a mobile proxy pool in the last 90 days. On a paid plan.</summary>
    public bool? IsMobproxy => raw.IsMobproxy;

    /// <summary>
    /// Whether the address is one an ISP proxy service sells or runs on: a proxy server in a datacenter,
    /// on address space an internet service provider registers or announces, listed in the last 90 days.
    /// On a paid plan.
    /// </summary>
    public bool? IsIspproxy => raw.IsIspproxy;

    /// <summary>
    /// Whether a public proxy, one anyone can connect through, was seen listening on the address or
    /// sending its traffic out from it in the last 90 days. On a paid plan.
    /// </summary>
    public bool? IsPubproxy => raw.IsPubproxy;

    /// <summary>
    /// Whether the address is announced from many places at once, as a public DNS resolver's or a
    /// CDN's edge is. On every answer, a free key's included.
    /// </summary>
    public bool? IsAnycast => raw.IsAnycast;

    /// <summary>Whether the address is a mobile carrier's, where many phones can share one address. On a paid plan.</summary>
    public bool? IsCarrier => raw.IsCarrier;

    /// <summary>Whether the address is a satellite operator's. On a paid plan.</summary>
    public bool? IsSatellite => raw.IsSatellite;

    /// <summary>Whether an SSH server answered on the address. On a paid plan.</summary>
    public bool? IsSsh => raw.IsSsh;

    /// <summary>Whether a mail server answered on the address. On a paid plan.</summary>
    public bool? IsSmtp => raw.IsSmtp;

    /// <summary>Whether a web server answered on the address, on port 80 or 443. On a paid plan.</summary>
    public bool? IsWeb => raw.IsWeb;

    /// <summary>Whether an open DNS resolver answered on the address. On a paid plan.</summary>
    public bool? IsDnsResolver => raw.IsDnsResolver;

    /// <summary>Whether a BitTorrent client was seen on the address in the last 90 days. On a paid plan.</summary>
    public bool? IsBittorrent => raw.IsBittorrent;

    /// <summary>
    /// Whether an automated client uses the address, such as a search engine's or an AI company's
    /// crawler, an uptime monitor, an internet scanner or a webhook sender. On a paid plan.
    /// </summary>
    public bool? IsBot => raw.IsBot;

    /// <summary>Detail behind <see cref="IsVpn"/>. Empty when it is false. On a paid plan.</summary>
    public VpnDetail? Vpn => raw.Vpn;

    /// <summary>Detail behind <see cref="IsHosting"/>. Empty when it is false. On a paid plan.</summary>
    public ClassDetail? Hosting => raw.Hosting;

    /// <summary>Detail behind <see cref="IsRelay"/>. Empty when it is false. On every answer, a free key's included.</summary>
    public ClassDetail? Relay => raw.Relay;

    /// <summary>Detail behind <see cref="IsTor"/>. Empty when it is false. On every answer, a free key's included.</summary>
    public ClassDetail? Tor => raw.Tor;

    /// <summary>Detail behind <see cref="IsCdn"/>. Empty when it is false. On a paid plan.</summary>
    public ClassDetail? Cdn => raw.Cdn;

    /// <summary>Detail behind <see cref="IsResproxy"/>. Empty when it is false. On a paid plan.</summary>
    public ProxyDetail? Resproxy => raw.Resproxy;

    /// <summary>Detail behind <see cref="IsDcproxy"/>. Empty when it is false. On a paid plan.</summary>
    public ProxyDetail? Dcproxy => raw.Dcproxy;

    /// <summary>Detail behind <see cref="IsMobproxy"/>. Empty when it is false. On a paid plan.</summary>
    public ProxyDetail? Mobproxy => raw.Mobproxy;

    /// <summary>Detail behind <see cref="IsIspproxy"/>. Empty when it is false. On a paid plan.</summary>
    public IspproxyDetail? Ispproxy => raw.Ispproxy;

    /// <summary>Detail behind <see cref="IsPubproxy"/>. Empty when it is false. On a paid plan.</summary>
    public PubproxyDetail? Pubproxy => raw.Pubproxy;

    /// <summary>Detail behind <see cref="IsCarrier"/>. Empty when it is false. On a paid plan.</summary>
    public CarrierDetail? Carrier => raw.Carrier;

    /// <summary>Detail behind <see cref="IsSatellite"/>. Empty when it is false. On a paid plan.</summary>
    public SatelliteDetail? Satellite => raw.Satellite;

    /// <summary>Detail behind <see cref="IsSsh"/>. Empty when it is false. On a paid plan.</summary>
    public SshDetail? Ssh => raw.Ssh;

    /// <summary>Detail behind <see cref="IsSmtp"/>. Empty when it is false. On a paid plan.</summary>
    public SmtpDetail? Smtp => raw.Smtp;

    /// <summary>
    /// Detail behind <see cref="IsWeb"/>: a row per port that answered, lowest first, and empty when
    /// it is false. On a paid plan.
    /// </summary>
    public IReadOnlyList<WebDetail>? Web => raw.Web;

    /// <summary>Detail behind <see cref="IsDnsResolver"/>. Empty when it is false. On a paid plan.</summary>
    public DnsResolverDetail? DnsResolver => raw.DnsResolver;

    /// <summary>Detail behind <see cref="IsBittorrent"/>. Empty when it is false. On a paid plan.</summary>
    public BitTorrentDetail? Bittorrent => raw.Bittorrent;

    /// <summary>
    /// Detail behind <see cref="IsBot"/>: whose bot uses the address, the bots it serves, what they
    /// do and whether the operator vouches for the address. Empty when it is false. On a paid plan.
    /// </summary>
    public BotDetail? Bot => raw.Bot;

    /// <summary>
    /// When the lookup sent a user agent (<see cref="LookupOptions.UserAgent"/>,
    /// <see cref="BatchOptions.UserAgents"/>), on a plan that answers it: the agent it names, what
    /// kind of client that is, and its <see cref="UserAgentVerdict.Verdict"/>. Null when none was
    /// sent, on a plan that does not serve it, and on a bogon, which is answered locally.
    /// </summary>
    public UserAgentVerdict? UserAgent => raw.UserAgent;

    /// <summary>
    /// Where the address is, on every answer, a free key's included: the country and its currency on
    /// every plan, and the region, city and coordinates on a paid one, null on a plan without them.
    /// A field your plan includes is an empty string or zero where it is not known.
    /// </summary>
    public Location? Location => raw.Location;

    /// <summary>
    /// The AS announcing the address, on every answer, a free key's included, its country and RPKI
    /// status included: <see cref="VPNDetection.Asn.Number"/> is 0 where none does. Its
    /// <see cref="VPNDetection.Asn.Type"/> is a paid plan's, and is null on an answer without it.
    /// </summary>
    public Asn? Asn => raw.Asn;

    /// <summary>The organization the address belongs to. On a paid plan.</summary>
    public Company? Company => raw.Company;

    /// <summary>
    /// The name the address's reverse DNS (PTR) record points to, empty when it has none. On every
    /// answer, a free key's included.
    /// </summary>
    public string? Hostname => raw.Hostname;

    /// <summary>Where to report abuse from the address. On a paid plan.</summary>
    public AbuseContact? Abuse => raw.Abuse;

    /// <summary>
    /// No longer returned, and kept until the next major version so that code reading it still
    /// compiles. An answer with <c>true</c> (none is today) never
    /// reaches a caller as a returned <see cref="Result"/>: the call raises
    /// <see cref="CappedAnswerException"/> carrying it as <see cref="VpnDetectionException.Result"/>.
    /// Null on an answer that does not carry it.
    /// </summary>
    public bool? CapReached => raw.CapReached;

    /// <summary>The response exactly as it came off the wire.</summary>
    /// <remarks>
    /// Editing this answer leaves the cached copy and other callers’ answers unchanged.
    /// </remarks>
    public LookupResponse Raw => raw;

    /// <inheritdoc/>
    public override string ToString()
        => $"{Ip} isVpn={IsVpn} isBogon={IsBogon}";
}

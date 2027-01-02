using System.Net;
using System.Text;
using System.Text.Json;

using VPNDetection;
using VPNDetection.Middleware;

// Run the same calls with trimming on and off. Every response is local.
using var data = JsonDocument.Parse(File.ReadAllText(args[0]));
var corpus = data.RootElement;
var lookup = corpus.GetProperty("lookup").EnumerateArray()
    .Single(c => c.GetProperty("name").GetString() == "max-full-shape")
    .GetProperty("body");
var ip = lookup.GetProperty("ip").GetString()!;
var oauth = corpus.GetProperty("oauth").GetProperty("responses");
string Served(string name) => oauth.GetProperty(name)[0].GetProperty("body").GetRawText();
var routes = new Dictionary<string, string>
{
    ["/" + ip] = lookup.GetRawText(),
    ["/batch"] = "{\"results\":{\"" + ip + "\":" + lookup.GetRawText() + "},\"errors\":{}}",
    ["/api/v1/database/list"] = """
        {"databases":[{
          "base":"vpn_ip_extended","name":"VPN IP Extended","summary":"s","license_type":"standard",
          "in_term":true,"open":false,"standing":"licensed",
          "versions":[{"id":"vpn_ip_extended_v1","version":1,"formats":[{"format":"mmdb","bytes":1234}]}]
        }]}
        """,
    ["/api/v1/database/checksum"] = """
        {"id":"vpn_ip_extended_v1","format":"mmdb","checksums":{"md5":"m","sha1":"s1","sha256":"s256","sha512":"s512"}}
        """,
    ["/api/v1/database/metadata"] = corpus.GetProperty("databaseMetadata").GetRawText(),
    ["/api/v1/entitlement"] = """
        {
          "org_id":"85bb51e4-2eb6-4a31-8e4d-02ba8b98fe61",
          "apikey":{"id":"0ab424cc-7619-4dad-b027-afacdc2cedb0","allowed_cidrs":[]},
          "plan":{"key":"test","name":"Test","tier":"test"},
          "usage":{"requests":5,"quota":50,"window_start":"2026-10-04T07:00:00Z","window_end":"2026-11-04T07:00:00Z"}
        }
        """,
    ["/.well-known/oauth-authorization-server"] = Served("metadata"),
    ["/oauth/device_authorization"] = Served("deviceAuthorization"),
    ["/oauth/token"] = Served("token"),
    ["/oauth/register"] = """
        {"client_id":"registered","client_id_issued_at":1,"client_name":"app",
         "redirect_uris":["https://app.example.test/callback"],"token_endpoint_auth_method":"none"}
        """,
};
using var http = new HttpClient(new Canned(routes));
using var client = new VpnDetectionClient(http, new VpnDetectionClientOptions { ApiKey = "k", Retries = 0 });

var first = await client.LookupAsync(ip);
Print(first);
first.Vpn!.ProviderName = "edited";
Print(await client.LookupAsync(ip));
// Use a separate client to send a batch even after the first client cached the address.
using var other = new VpnDetectionClient(http, new VpnDetectionClientOptions { ApiKey = "k", Retries = 0 });
var entry = (await other.LookupBatchAsync([ip]))[ip];
Print(entry.Result ?? throw new InvalidOperationException("the batch failed"));

var entitlement = await client.MyEntitlementAsync();
Console.WriteLine($"entitlement {entitlement.Plan.Tier} {entitlement.Usage.Requests}");
var database = (await client.Database.ListAsync()).Single().Versions.Single();
var checksums = await client.Database.ChecksumsAsync(database.Id, DatabaseFormat.Mmdb);
Console.WriteLine($"database {database.Id} {checksums.Sha256}");
var columns = (await client.Database.MetadataAsync("vpn_provider_v3")).Schema["csvgz"];
var choice = columns[1].Values![1];
Console.WriteLine($"columns {columns[0].Name} {columns[1].Name} {choice.Value} {choice.Label} {choice.Description}");

// OAuth builds and reads its own JSON. Never print tokens or codes.
var metadata = await client.Oauth.MetadataAsync();
var registration = await client.Oauth.RegisterAsync(["https://app.example.test/callback"]);
var device = await client.Oauth.DeviceAuthorizationAsync("cli");
var token = await client.Oauth.ExchangeRefreshTokenAsync("cli", "refresh");
Console.WriteLine($"oauth {metadata.TokenEndpoint} {registration.ClientId} {device.UserCode.Length} {token.ExpiresIn}");

static void Print(Result answer)
{
    var provider = new Condition { ["vpn"] = new Condition { ["provider_name"] = "Mullvad" } };
    if (!Condition.Matches([provider], answer))
    {
        throw new InvalidOperationException("the provider condition did not match");
    }
    Console.WriteLine($"{answer.Ip} vpn={answer.IsVpn} tor={answer.IsTor} hosting={answer.IsHosting}");
    Console.WriteLine($"{answer.Vpn?.ProviderName} {answer.Vpn?.LastSeen} {answer.Vpn?.Confidence}");
}

internal sealed class Canned(IReadOnlyDictionary<string, string> routes) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
        => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(routes[request.RequestUri!.AbsolutePath], Encoding.UTF8, "application/json"),
            RequestMessage = request,
        });
}

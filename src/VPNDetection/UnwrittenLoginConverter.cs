using System.Text.Json;
using System.Text.Json.Serialization;

namespace VPNDetection;

/// <summary>
/// Reads a URL from JSON as any string, and writes it without its <c>user:password@</c>.
/// </summary>
/// <remarks>
/// The options use it on <c>BaseUrl</c>. A URL whose login cannot be told apart from the rest, which
/// the client refuses anyway, is written as null. It is public so that a source-generated serializer
/// in your app can use it: one that cannot reach a converter ignores it and writes the login.
/// </remarks>
public sealed class UnwrittenLoginConverter : JsonConverter<string>
{
    /// <inheritdoc/>
    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => reader.GetString();

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
    {
        var url = value;
        var host = url.IndexOf("://", StringComparison.Ordinal) + 3;
        // Only a scheme comes before the `://` that starts a host: any other one may be a password's.
        if (host >= 3 && Uri.CheckSchemeName(url[..(host - 3)].TrimStart()))
        {
            var end = url.IndexOfAny(['/', '\\', '?', '#'], host);
            var at = url[host..(end < 0 ? url.Length : end)].LastIndexOf('@');
            url = at < 0 ? url : url.Remove(host, at + 1);
        }
        // An @ that is left may end a password, as in `https://alice:123/456@host`.
        writer.WriteStringValue(url.Contains('@') ? null : url);
    }
}

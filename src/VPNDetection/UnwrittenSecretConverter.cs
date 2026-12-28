using System.Text.Json;
using System.Text.Json.Serialization;

namespace VPNDetection;

/// <summary>
/// Reads a secret from JSON as any string, and writes it as null.
/// </summary>
/// <remarks>
/// The options use it on <c>ApiKey</c>, since settings a program logs or dumps as JSON are where a
/// key leaks. It is public so that a source-generated serializer in your app can use it: one that
/// cannot reach a converter ignores it and writes the key.
/// </remarks>
public sealed class UnwrittenSecretConverter : JsonConverter<string>
{
    /// <inheritdoc/>
    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => reader.GetString();

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        => writer.WriteNullValue();
}

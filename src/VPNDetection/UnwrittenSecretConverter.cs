using System.Text.Json;
using System.Text.Json.Serialization;

namespace VPNDetection;

// Options are settings a program may log or dump as JSON, and a key written there is a key leaked.
// So it is read from JSON as any string is, and written as null.
internal sealed class UnwrittenSecretConverter : JsonConverter<string>
{
    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => reader.GetString();

    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        => writer.WriteNullValue();
}

using System.Buffers;
using System.Buffers.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NineLives.Core.Serialization;

/// <summary>
/// Decodes a file straight into an array of its size. The built-in converter does it in a second one, which it takes
/// from a pool that keeps it: 32 MB for each of the largest uploads.
/// </summary>
public sealed class Base64ContentConverter : JsonConverter<byte[]>
{
    public override byte[] Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        // White space and characters that are written as "\u002B" are rare, and the built-in one knows them all
        if (reader.TokenType != JsonTokenType.String || reader.HasValueSequence || reader.ValueIsEscaped || !Base64.IsValid(reader.ValueSpan, out var length))
        {
            return reader.GetBytesFromBase64();
        }

        var content = new byte[length];
        return Base64.DecodeFromUtf8(reader.ValueSpan, content, out _, out var written) == OperationStatus.Done && written == length ? content : reader.GetBytesFromBase64();
    }

    public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteBase64StringValue(value);
    }
}

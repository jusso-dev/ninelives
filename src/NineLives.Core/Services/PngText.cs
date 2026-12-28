using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the notes in a PNG picture. Some programs keep a whole document there, so that the picture can be edited again.
/// </summary>
/// <param name="Text">Each note on a line of its own.</param>
/// <param name="Rest">The file with nothing in the places of the notes and of the numbers around them, which look like letters now and then.</param>
/// <param name="IsComplete">False when there is more than is read, or some of it is damaged.</param>
internal sealed record PngText(string Text, byte[] Rest, bool IsComplete)
{
    private const int MaxText = 4 * 1024 * 1024;

    /// <summary>Null when the file is no such picture, or has no notes.</summary>
    public static PngText? Read(byte[] file)
    {
        const int header = 8;
        const int checksum = 4;
        if (!file.AsSpan().StartsWith((ReadOnlySpan<byte>)[0x89, (byte)'P', (byte)'N', (byte)'G', 0x0D, 0x0A, 0x1A, 0x0A]))
        {
            return null;
        }

        var text = new StringBuilder();
        var isComplete = true;
        byte[]? rest = null;
        for (var at = header; at + header <= file.Length;)
        {
            var length = (int)Math.Min(BinaryPrimitives.ReadUInt32BigEndian(file.AsSpan(at)), (uint)(file.Length - at - header));
            var type = file.AsSpan(at + checksum, 4);
            if (type.SequenceEqual("IEND"u8))
            {
                break;
            }

            var end = at + header + length;
            if (type.SequenceEqual("tEXt"u8) || type.SequenceEqual("zTXt"u8) || type.SequenceEqual("iTXt"u8))
            {
                isComplete &= ReadNote(type[0], file.AsSpan(at + header, length), text);
                rest ??= [.. file];
                rest.AsSpan(at, Math.Min(file.Length, end + checksum) - at).Clear();
            }

            at = end + checksum;
        }

        return rest is null ? null : new PngText(text.ToString(), rest, isComplete);
    }

    private static bool ReadNote(byte kind, ReadOnlySpan<byte> note, StringBuilder text)
    {
        // A name, and in the newest kind also a language and the name in that language
        if (note.IndexOf((byte)0) is not (>= 0 and var name))
        {
            return true;
        }

        var content = note[(name + 1)..];
        var isPacked = kind == 'z';
        if (kind == 'z')
        {
            content = content.Length > 0 ? content[1..] : content;
        }
        else if (kind == 'i')
        {
            if (content.Length < 2)
            {
                return true;
            }

            isPacked = content[0] == 1;
            content = content[2..];
            for (var i = 0; i < 2; i++)
            {
                content = content[(content.IndexOf((byte)0) + 1)..];
            }
        }

        var left = Math.Max(0, MaxText - text.Length);
        if (!isPacked)
        {
            text.Append((kind == 'i' ? Encoding.UTF8 : Encoding.Latin1).GetString(content[..Math.Min(content.Length, left)])).Append('\n');
            return content.Length <= left;
        }

        var packed = content.ToArray();
        var (unpacked, isWhole) = Unpack(new ZLibStream(new MemoryStream(packed, writable: false), CompressionMode.Decompress), left);
        if (unpacked.Length == 0 && !isWhole)
        {
            // draw.io leaves out the first and the last bytes
            (unpacked, isWhole) = Unpack(new DeflateStream(new MemoryStream(packed, writable: false), CompressionMode.Decompress), left);
        }

        text.Append((kind == 'i' ? Encoding.UTF8 : Encoding.Latin1).GetString(unpacked)).Append('\n');
        return isWhole;
    }

    /// <summary>What could be unpacked, and whether that is all of it.</summary>
    internal static (byte[] Content, bool IsWhole) Unpack(Stream packed, int limit)
    {
        using var output = new MemoryStream();
        using var stream = new LimitedStream(packed, Math.Max(0, limit));
        try
        {
            stream.CopyTo(output);
            return (output.ToArray(), !stream.IsCutOff);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            return (output.ToArray(), false);
        }
    }
}

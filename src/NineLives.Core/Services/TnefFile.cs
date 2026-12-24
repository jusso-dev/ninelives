using System.Buffers.Binary;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Lists the attachments in a winmail.dat, in which Outlook and Exchange send formatted emails to others of their kind.
/// Outlook shows them like any other attachment, and other programs show one file that nobody can open.
/// </summary>
internal static class TnefFile
{
    private const int HeaderLength = 6;
    private const int AttributeHeaderLength = 9;
    private const int ChecksumLength = 2;
    private const uint AttachmentBegins = 0x00069002;
    private const uint AttachmentTitle = 0x00018010;
    private const uint AttachmentData = 0x0006800F;

    public static bool IsTnef(ReadOnlySpan<byte> content) => content.Length > HeaderLength && content.StartsWith((ReadOnlySpan<byte>)[0x78, 0x9F, 0x3E, 0x22]);

    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(byte[] file)
    {
        var name = string.Empty;
        ArraySegment<byte>? data = null;
        var hasBegun = false;
        for (long at = HeaderLength; at + AttributeHeaderLength <= file.Length;)
        {
            var id = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan((int)at + 1));
            var length = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan((int)at + 5));
            var start = at + AttributeHeaderLength;
            if (start + length > file.Length)
            {
                throw new InvalidDataException("The file ends in the middle of an attribute.");
            }

            var value = new ArraySegment<byte>(file, (int)start, (int)length);
            switch (id)
            {
                case AttachmentBegins:
                    if (hasBegun)
                    {
                        yield return Attachment(name, data);
                    }

                    (name, data, hasBegun) = (string.Empty, null, true);
                    break;
                case AttachmentTitle:
                    name = Encoding.Latin1.GetString(value).TrimEnd('\0');
                    break;
                case AttachmentData:
                    data = value;
                    break;
            }

            at = start + length + ChecksumLength;
        }

        if (hasBegun || data is not null)
        {
            yield return Attachment(name, data);
        }
    }

    /// <summary>The formatted text of the message, which replaces the plain one in Outlook. Empty when there is none.</summary>
    public static string ReadBody(ReadOnlySpan<byte> file)
    {
        const int sizesInFront = 8;
        const int maxTexts = 20;
        var text = new StringBuilder();
        for (var (at, texts) = (0, 0); texts < maxTexts && file[at..].IndexOf("LZFu"u8) is var next and >= 0; texts++)
        {
            // Only one of them is the text, and which one is not checked
            if (at + next >= sizesInFront)
            {
                text.Append(RtfText.Read(RtfText.Decompress(file[(at + next - sizesInFront)..])).Text).Append('\n');
            }

            at += next + 1;
        }

        return text.ToString();
    }

    /// <summary>An attached message is kept in another form, which is not read, so there is a name without content.</summary>
    private static (string Name, Func<Stream>? Open) Attachment(string name, ArraySegment<byte>? data) =>
        (name.Length > 0 ? name : "unnamed-attachment", () => data is { } content
            ? new MemoryStream(content.Array!, content.Offset, content.Count, writable: false)
            : throw new InvalidDataException("The attachment is stored in a form that is not read."));
}

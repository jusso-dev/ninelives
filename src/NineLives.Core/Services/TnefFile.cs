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
                    if (data is { } previous)
                    {
                        yield return Attachment(name, previous);
                    }

                    (name, data) = (string.Empty, null);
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

        if (data is { } last)
        {
            yield return Attachment(name, last);
        }
    }

    /// <summary>The formatted text of the message, which replaces the plain one in Outlook. Empty when there is none.</summary>
    public static string ReadBody(ReadOnlySpan<byte> file)
    {
        const int sizesInFront = 8;
        var signature = file.IndexOf("LZFu"u8);
        return signature < sizesInFront ? string.Empty : RtfText.Read(RtfText.Decompress(file[(signature - sizesInFront)..])).Text;
    }

    private static (string Name, Func<Stream>? Open) Attachment(string name, ArraySegment<byte> data) =>
        (name.Length > 0 ? name : "unnamed-attachment", () => new MemoryStream(data.Array!, data.Offset, data.Count, writable: false));
}

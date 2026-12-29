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
        if (file.Length < HeaderLength + AttributeHeaderLength + ChecksumLength)
        {
            throw new InvalidDataException("The TNEF container is truncated.");
        }

        var name = string.Empty;
        ArraySegment<byte>? data = null;
        var hasBegun = false;
        var attributesRead = 0;
        long at = HeaderLength;
        string? corruption = null;
        for (; at + AttributeHeaderLength <= file.Length;)
        {
            var level = file[at];
            if (level is not (1 or 2))
            {
                corruption = "The TNEF container has an invalid attribute level.";
                break;
            }

            var id = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan((int)at + 1));
            var length = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan((int)at + 5));
            var start = at + AttributeHeaderLength;
            if (start + length > file.Length)
            {
                corruption = "The file ends in the middle of an attribute.";
                break;
            }

            attributesRead++;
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

            if (start + length + ChecksumLength > file.Length)
            {
                corruption = "The TNEF attribute checksum is truncated.";
                at = file.Length;
                break;
            }

            at = start + length + ChecksumLength;
        }

        // Flush any buffered complete attachment BEFORE reporting tail corruption so a trailing byte cannot hide a malicious payload.
        if (hasBegun || data is not null)
        {
            yield return Attachment(name, data);
        }

        if (corruption is not null)
        {
            throw new InvalidDataException(corruption);
        }

        if (attributesRead == 0 || at != file.Length)
        {
            throw new InvalidDataException("The TNEF container has trailing truncated bytes.");
        }
    }

    /// <summary>
    /// The formatted text of the message, which replaces the plain one in Outlook. It is a document with links, fields and
    /// objects, or the page it was made from.
    /// </summary>
    public static IReadOnlyList<(string Name, Func<Stream>? Open)> ReadBodies(ReadOnlySpan<byte> file)
    {
        const int sizesInFront = 8;
        const int maxTexts = 20;
        var bodies = new List<(string, Func<Stream>?)>();
        for (var (at, texts) = (0, 0); texts < maxTexts && IndexOfText(file[at..]) is var next and >= 0; texts++)
        {
            // Only one of them is the text, and which one is not checked
            if (at + next >= sizesInFront)
            {
                var source = RtfText.Decompress(file[(at + next - sizesInFront)..]);
                var (text, isHtml) = RtfText.Read(source);
                if (source.Length > 0)
                {
                    bodies.Add(isHtml ? ("message.html", ArchiveFiles.InMemory(Encoding.UTF8.GetBytes(text))) : ("message.rtf", ArchiveFiles.InMemory(Encoding.Latin1.GetBytes(source))));
                }
            }

            at += next + 1;
        }

        return bodies;
    }

    /// <summary>The marks of compressed text and of text that is not compressed.</summary>
    private static int IndexOfText(ReadOnlySpan<byte> file)
    {
        var compressed = file.IndexOf("LZFu"u8);
        var plain = (compressed < 0 ? file : file[..compressed]).IndexOf("MELA"u8);
        return plain < 0 ? compressed : plain;
    }

    /// <summary>An attached message is kept in another form, which is not read, so there is a name without content.</summary>
    private static (string Name, Func<Stream>? Open) Attachment(string name, ArraySegment<byte>? data) =>
        (name.Length > 0 ? name : "unnamed-attachment", () => data is { } content
            ? new MemoryStream(content.Array!, content.Offset, content.Count, writable: false)
            : throw new InvalidDataException("The attachment is stored in a form that is not read."));
}

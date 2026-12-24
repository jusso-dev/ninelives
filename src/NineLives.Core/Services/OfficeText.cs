using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the links and commands in the body of an Office document. A link does not have to be a relationship: Word also
/// follows field codes, which can be split over many runs, and Excel follows formulas.
/// </summary>
internal static partial class OfficeText
{
    /// <summary>The main part can have any name, so every XML part counts.</summary>
    public static bool IsDocumentPart(string name) => name.EndsWith(".xml", StringComparison.OrdinalIgnoreCase);

    /// <param name="listing">Receives commands, one per line, in a form the detection rules can match.</param>
    /// <param name="text">Receives everything that contains an address, one field or paragraph per line.</param>
    /// <returns>The number of characters read, or null when the part is too long to be read completely.</returns>
    public static long? Read(Stream part, long maxCharacters, StringBuilder listing, StringBuilder text)
    {
        var limited = new CountingStream(part, maxCharacters);
        var field = new StringBuilder();
        var paragraph = new StringBuilder();
        var element = string.Empty;
        try
        {
            using var reader = XmlReader.Create(limited, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, CheckCharacters = false });
            while (reader.Read())
            {
                switch (reader.NodeType)
                {
                    case XmlNodeType.Element:
                        element = reader.LocalName;
                        if (element == "fldChar")
                        {
                            // The start or the end of a field, which can be nested in another one
                            AddField(field, listing, text);
                        }
                        else if (element == "ddeLink")
                        {
                            field.Append("DDE ").Append(reader.GetAttribute("ddeService")).Append(' ').Append(reader.GetAttribute("ddeTopic"));
                            AddField(field, listing, text);
                        }

                        ReadAttributes(reader, listing, text);
                        break;

                    case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace:
                        (element is "instrText" or "delInstrText" or "f" ? field : paragraph).Append(reader.Value);
                        break;

                    case XmlNodeType.EndElement:
                        if (reader.LocalName is "p" or "si" or "c" or "tr" or "f")
                        {
                            AddField(field, listing, text);
                            AddText(paragraph, text);
                        }

                        element = string.Empty;
                        break;
                }
            }
        }
        catch (Exception ex) when (ex is XmlException or InvalidDataException or IOException or NotSupportedException)
        {
            // Office refuses a damaged part, or it was cut off at the limit. What was read before still counts.
        }

        AddField(field, listing, text);
        AddText(paragraph, text);
        return limited.IsCutOff ? null : limited.Count;
    }

    private static void ReadAttributes(XmlReader reader, StringBuilder listing, StringBuilder text)
    {
        while (reader.MoveToNextAttribute())
        {
            if (reader.LocalName == "instr")
            {
                AddField(new StringBuilder(reader.Value), listing, text);
            }
            else if (reader.Prefix != "xmlns" && reader.Name != "xmlns" && reader.Value.Contains("://", StringComparison.Ordinal))
            {
                text.Append(reader.Value).Append('\n');
            }
        }

        reader.MoveToElement();
    }

    private static void AddField(StringBuilder field, StringBuilder listing, StringBuilder text)
    {
        if (field.Length == 0)
        {
            return;
        }

        var instruction = field.ToString();
        if (DdeField().IsMatch(instruction))
        {
            listing.Append("office field: ").Append(ArchiveInspector.Printable(instruction.Trim())).Append('\n');
        }

        AddText(field, text);
    }

    private static void AddText(StringBuilder content, StringBuilder text)
    {
        var value = content.ToString();
        content.Clear();
        if (value.Contains("://", StringComparison.Ordinal) || value.Contains("www.", StringComparison.OrdinalIgnoreCase))
        {
            text.Append(value).Append('\n');
        }
    }

    [GeneratedRegex(@"^\W*DDE(?:AUTO)?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DdeField();

    /// <summary>Ends early at the limit, because a small archive can expand to gigabytes.</summary>
    private sealed class CountingStream(Stream inner, long limit) : Stream
    {
        public long Count { get; private set; }

        public bool IsCutOff { get; private set; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => Count;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (Count >= limit)
            {
                IsCutOff = inner.ReadByte() >= 0;
                return 0;
            }

            var read = inner.Read(buffer, offset, (int)Math.Min(count, limit - Count));
            Count += read;
            return read;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

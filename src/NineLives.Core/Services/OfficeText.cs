using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the links and commands of an Office document. A link does not have to be a relationship: Word also follows
/// field codes, which can be split over many runs, and Excel follows formulas.
/// </summary>
internal static partial class OfficeText
{
    // Real documents stay below 100. The reader needs memory for every open element.
    private const int MaxDepth = 1000;

    /// <summary>The line for an ActiveX control. Its settings are in a form that only the control itself understands.</summary>
    public const string Control = "object class: control ";

    /// <summary>A document type is ignored like Office ignores it. Entities it defines are an error further down.</summary>
    public static readonly XmlReaderSettings Settings = new() { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, CheckCharacters = false };

    /// <summary>True for Microsoft Office and OpenDocument files. Names of parts are not case-sensitive.</summary>
    public static bool IsDocument(ZipArchive archive) =>
        archive.Entries.Any(e => e.FullName.Equals("[Content_Types].xml", StringComparison.OrdinalIgnoreCase) || e.FullName.Equals("content.xml", StringComparison.OrdinalIgnoreCase));

    /// <summary>A list in the document says what each part is, and the main part can have any name. So every XML part counts.</summary>
    /// <param name="start">The first bytes of the part, in any encoding.</param>
    public static bool IsDocumentPart(string name, ReadOnlySpan<byte> start) =>
        Path.GetExtension(name).ToLowerInvariant() is ".xml" or ".rels" or ".vml" || IsMarkup(start);

    /// <summary>
    /// True when the first element of an XML file is a page or a drawing. What is in front of it can be of any length, and
    /// the file need not be well-formed further down, because a browser is not that strict.
    /// </summary>
    public static bool IsPage(Stream part) => IsPageName(ReadRoot(part).Name);

    private static bool IsPageName(string element) => element.Equals("html", StringComparison.OrdinalIgnoreCase) || element.Equals("svg", StringComparison.OrdinalIgnoreCase);

    /// <summary>Returns the name of the first element and its namespace, or empty text when there is none.</summary>
    public static (string Name, string Namespace) ReadRoot(Stream part)
    {
        try
        {
            using var reader = XmlReader.Create(part, Settings);
            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element)
                {
                    return (reader.LocalName, reader.NamespaceURI);
                }
            }
        }
        catch (Exception ex) when (ex is XmlException or InvalidDataException or IOException or NotSupportedException)
        {
            // Then no program gets any further
        }

        return (string.Empty, string.Empty);
    }

    /// <summary>True when the first character is an opening angle bracket.</summary>
    public static bool IsMarkup(ReadOnlySpan<byte> start) =>
        start.TrimStart((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF, 0xFF, 0xFE, 0, (byte)' ', (byte)'\r', (byte)'\n', (byte)'\t']).StartsWith("<"u8);

    /// <param name="listing">Receives commands and external parts, one per line, in a form the detection rules can match.</param>
    /// <param name="targets">Receives the addresses of external parts.</param>
    /// <param name="text">Receives everything that contains an address, one field or paragraph per line.</param>
    /// <returns>Whether the part could be read to its end, and nothing else has to read it.</returns>
    public static bool Read(Stream part, StringBuilder listing, StringBuilder targets, StringBuilder text)
    {
        var field = new StringBuilder();
        var paragraph = new StringBuilder();
        var element = string.Empty;
        var isComplete = true;
        try
        {
            using var reader = XmlReader.Create(part, Settings);
            while (reader.Read())
            {
                if (reader.Depth > MaxDepth)
                {
                    isComplete = false;
                    break;
                }

                switch (reader.NodeType)
                {
                    case XmlNodeType.Element:
                        element = reader.LocalName;

                        // Has more to it than links and text, so whoever asked has to read it as a page, too
                        isComplete &= reader.Depth > 0 || !IsPageName(element);
                        switch (element)
                        {
                            case "fldChar":
                                // The start or the end of a field, which can be nested in another one
                                AddField(field, listing, text);
                                break;
                            case "ddeLink":
                                field.Append("DDE ").Append(reader.GetAttribute("ddeService")).Append(' ').Append(reader.GetAttribute("ddeTopic"));
                                AddField(field, listing, text);
                                break;
                            case "br" or "cr" or "tab" or "line-break" or "s":
                                paragraph.Append('\n');
                                break;
                            case "ocx":
                                listing.Append(Control).Append(ArchiveInspector.Printable(reader.GetAttribute("classid", reader.NamespaceURI) ?? string.Empty)).Append('\n');
                                break;
                            case "Relationship":
                                AddRelationship(reader, listing, targets);
                                break;
                            case "attachedTemplate" or "sourceFileName" when reader.GetAttribute("val", reader.NamespaceURI) is { } address && RtfDocument.IsRemote(address):
                                // Without a relationship in the format of Word 2003
                                listing.Append(element == "attachedTemplate" ? "external attachedTemplate: " : "external frame: ").Append(ArchiveInspector.Printable(address)).Append('\n');
                                break;
                        }

                        ReadAttributes(reader, listing, text);
                        break;

                    case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace:
                        (element is "instrText" or "delInstrText" ? field : paragraph).Append(reader.Value);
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
            isComplete = false;
        }

        AddField(field, listing, text);
        AddText(paragraph, text);
        return isComplete;
    }

    private static void AddRelationship(XmlReader reader, StringBuilder listing, StringBuilder targets)
    {
        if (string.Equals(reader.GetAttribute("TargetMode"), "External", StringComparison.OrdinalIgnoreCase) && reader.GetAttribute("Target") is { Length: > 0 } target)
        {
            var type = reader.GetAttribute("Type") ?? string.Empty;
            listing.Append("external ").Append(ArchiveInspector.Printable(type[(type.LastIndexOf('/') + 1)..])).Append(": ").Append(ArchiveInspector.Printable(target)).Append('\n');
            targets.Append(target).Append('\n');
        }
    }

    private static void ReadAttributes(XmlReader reader, StringBuilder listing, StringBuilder text)
    {
        while (reader.MoveToNextAttribute())
        {
            if (reader.LocalName == "instr")
            {
                AddField(new StringBuilder(reader.Value), listing, text);
            }
            else if (reader.LocalName.Equals("formula", StringComparison.OrdinalIgnoreCase) && DdeFormula().IsMatch(reader.Value))
            {
                AddField(new StringBuilder("DDE ").Append(reader.Value), listing, text);
            }
            else if (reader.Prefix != "xmlns" && reader.Name != "xmlns" && reader.Value.Contains("://", StringComparison.Ordinal))
            {
                text.Append(reader.Value).Append('\n');
            }
        }

        reader.MoveToElement();
    }

    public static void AddField(StringBuilder field, StringBuilder listing, StringBuilder text)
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
        if (content.Length == 0)
        {
            return;
        }

        var value = content.ToString();
        content.Clear();
        if (value.Contains("://", StringComparison.Ordinal) || value.Contains("www.", StringComparison.OrdinalIgnoreCase))
        {
            text.Append(value).Append('\n');
        }
    }

    /// <summary>A program, a bar and a topic in Excel ("=cmd|'/c calc'!A0"), or the function for it in LibreOffice.</summary>
    [GeneratedRegex(@"^[\s=+\-@]*(?:\w{1,20}:=)?\s*(?:'?[\w.:\\ \-]{1,200}\||DDE\()", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    public static partial Regex DdeFormula();

    [GeneratedRegex(@"^\W*DDE(?:AUTO)?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DdeField();
}

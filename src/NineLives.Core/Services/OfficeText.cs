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
    private const int MaxManifest = 1024 * 1024;

    /// <summary>The rules need one line of a kind. A document can have millions of them.</summary>
    public const int MaxListing = 1024 * 1024;
    private const int MaxScript = 1_000_000;
    /// <summary>As much of what somebody reads as is searched for a request.</summary>
    public const int MaxShown = 4 * 1024 * 1024;

    /// <summary>In front of something that is loaded from outside the organisation, which a rule looks for.</summary>
    public const string External = "external ";

    /// <summary>The same from a server of the organisation, which is only not part of the document.</summary>
    public const string Internal = "internal ";

    /// <summary>The line for an address that is loaded when the document is shown.</summary>
    public const string LoadedAddress = "address that is loaded: ";

    /// <summary>The line for an address that is opened with a click.</summary>
    public const string LinkedAddress = "address of a link: ";

    /// <summary>The line for an ActiveX control. Its settings are in a form that only the control itself understands.</summary>
    public const string Control = "object class: control ";

    /// <summary>A formula opens an address, and the name of the site is in another cell.</summary>
    public const string UnknownSite = "formula with an unknown site\n";

    /// <summary>The namespace of the first element of a document of LibreOffice, and of what all kinds of them have in common.</summary>
    public const string OpenDocument = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";

    /// <summary>In front of the event of a LibreOffice document that starts a macro.</summary>
    public const string AutomaticMacro = "macro that starts with the document: ";

    /// <summary>A document type is ignored like Office ignores it. Entities it defines are an error further down.</summary>
    private static readonly XmlReaderSettings Settings = new() { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, CheckCharacters = false };

    /// <summary>True for Microsoft Office and OpenDocument files. Names of parts are not case-sensitive.</summary>
    public static bool IsDocument(ZipArchive archive) =>
        archive.Entries.Any(e => e.FullName.Equals("[Content_Types].xml", StringComparison.OrdinalIgnoreCase) || e.FullName.Equals("content.xml", StringComparison.OrdinalIgnoreCase)) ||
        // An extension of LibreOffice has nothing else in common with the others, and signed files have such a list, too
        (archive.Entries.FirstOrDefault(e => e.FullName.Equals("META-INF/manifest.xml", StringComparison.OrdinalIgnoreCase)) is { } manifest &&
            Encoding.UTF8.GetString(ArchiveFiles.ReadStart(manifest, MaxManifest) ?? []).Contains("/vnd.sun.star.", StringComparison.OrdinalIgnoreCase));

    /// <summary>A list in the document says what each part is, and the main part can have any name. So every XML part counts.</summary>
    /// <param name="start">The first bytes of the part, in any encoding.</param>
    public static bool IsDocumentPart(string name, ReadOnlySpan<byte> start) =>
        Path.GetExtension(name).ToLowerInvariant() is ".xml" or ".rels" or ".vml" || IsMarkup(start);

    /// <summary>
    /// True when the first element of an XML file is a page or a drawing. What is in front of it can be of any length, and
    /// the file need not be well-formed further down, because a browser is not that strict.
    /// </summary>
    public static bool IsPage(Stream part) => IsPageName(ReadRoot(part).Name);

    public static bool IsPageName(string element) => element.Equals("html", StringComparison.OrdinalIgnoreCase) || element.Equals("svg", StringComparison.OrdinalIgnoreCase);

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
    /// <param name="script">Receives the source code of macros of LibreOffice, which is a text in the file.</param>
    /// <param name="shown">Receives what somebody reads who opens it, one paragraph per line.</param>
    /// <returns>Whether the part could be read to its end, and nothing else has to read it.</returns>
    public static bool Read(Stream part, StringBuilder listing, StringBuilder targets, StringBuilder text, StringBuilder script, AnalysisBudget budget, StringBuilder? shown = null)
    {
        try
        {
            using var reader = XmlReader.Create(part, Settings);
            return Read(reader, listing, targets, text, script, budget, shown);
        }
        catch (Exception ex) when (ex is XmlException or InvalidDataException or IOException or NotSupportedException)
        {
            // Not even its beginning can be read
            return false;
        }
    }

    public static bool Read(XmlReader reader, StringBuilder listing, StringBuilder targets, StringBuilder text, StringBuilder script, AnalysisBudget budget, StringBuilder? shown = null)
    {
        var field = new StringBuilder();
        var paragraph = new StringBuilder();

        // The same without what Word hides, and with blanks where the page has some. It is searched as well when it is another one.
        var seen = new StringBuilder();
        var isHidden = false;
        var isOther = false;
        var isDrawing = false;
        var element = string.Empty;
        var isComplete = true;
        var scripts = -1;
        StringBuilder? code = null;
        var module = -1;
        void AddMacro()
        {
            if (code is not null && !string.IsNullOrWhiteSpace(code.ToString()))
            {
                listing.Append(LegacyOffice.Macros).Append('\n');
                script.Append(code, 0, Math.Min(code.Length, Math.Max(0, MaxScript - script.Length))).Append('\n');
                isComplete &= script.Length <= MaxScript;
            }

            code = null;
        }

        try
        {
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
                            case "dde-source" or "dde-connection-decl" when IsOpenDocument(reader) && string.Equals(reader.GetAttribute("dde-application", OpenDocument), "soffice", StringComparison.OrdinalIgnoreCase):
                                // Cells from another document, which LibreOffice writes like this
                                AddTarget("externalLinkPath", reader.GetAttribute("dde-topic", OpenDocument) ?? string.Empty, listing, budget);
                                break;
                            case "dde-source" or "dde-connection-decl" when IsOpenDocument(reader):
                                field.Append("DDE ").Append(reader.GetAttribute("dde-application", OpenDocument)).Append(' ').Append(reader.GetAttribute("dde-topic", OpenDocument));
                                AddField(field, listing, text);
                                break;
                            case "br" or "cr" or "tab" or "line-break" or "s":
                                paragraph.Append('\n');
                                seen.Append(element is "tab" or "s" ? ' ' : '\n');
                                isOther |= element is "tab" or "s";
                                break;
                            case "r":
                                isHidden = false;
                                break;
                            case "vanish" when reader.GetAttribute("val", reader.NamespaceURI) is not ("0" or "false" or "off"):
                                isHidden = true;
                                break;
                            case "ocx":
                                listing.Append(Control).Append(ArchiveInspector.Printable(reader.GetAttribute("classid", reader.NamespaceURI) ?? string.Empty)).Append('\n');
                                break;
                            case "scripts" when scripts < 0 && !reader.IsEmptyElement && IsOpenDocument(reader):
                            case "script" when scripts < 0 && !reader.IsEmptyElement && IsOpenOffice(reader):
                                scripts = reader.Depth;
                                break;
                            case "event-listener" when scripts >= 0 && IsOpenDocument(reader):
                            case "event" when scripts >= 0 && IsOpenOffice(reader):
                                // Those of the document itself run when it is opened, shown or closed. Others need a click.
                                listing.Append(AutomaticMacro).Append(ArchiveInspector.Printable(reader.GetAttribute("event-name", reader.NamespaceURI) ?? string.Empty)).Append('\n');
                                break;
                            case "event-listener" or "event" when (IsOpenDocument(reader) || IsOpenOffice(reader)) && reader.GetAttribute("macro-name", reader.NamespaceURI) is { Length: > 0 }:
                                listing.Append(LegacyOffice.Macros).Append('\n');
                                break;
                            case "module" or "source-code" when code is null && !reader.IsEmptyElement && IsOpenOffice(reader):
                                (code, module) = (new StringBuilder(), reader.Depth);
                                break;
                            case "Relationship":
                                AddRelationship(reader, listing, targets, budget);
                                break;
                            case "attachedTemplate" or "sourceFileName" when reader.GetAttribute("val", reader.NamespaceURI) is { } address && RtfDocument.IsRemote(address):
                                // Without a relationship in the format of Word 2003
                                AddTarget(element == "attachedTemplate" ? element : "frame", address, listing, budget);
                                break;
                        }

                        ReadAttributes(reader, listing, text);
                        break;

                    case XmlNodeType.Text when element is "lpwstr" or "lpstr" or "bstr" or "_AssemblyLocation" && AddIn().Match(reader.Value) is { Success: true } addIn && RtfDocument.IsRemote(addIn.Groups[1].Value):
                        // A property of the document names a program that Office installs when it is opened
                        AddTarget("addIn", addIn.Groups[1].Value, listing, budget);
                        break;

                    case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace when code is not null:
                        // Elements and comments in the code are passed over
                        code.Append(reader.Value);
                        break;

                    case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace:
                        (element is "instrText" or "delInstrText" ? field : paragraph).Append(reader.Value);

                        isOther |= isHidden || element == "delText";
                        seen.Append(isHidden || element is "delText" or "instrText" or "delInstrText" ? string.Empty : reader.Value).Append(IsInWord(element) || element is "Text" or "cp" or "pp" or "tp" or "fld" or "s" or "tab" or "line-break" ? string.Empty : "\n");

                        // A word can be in several pieces with different formats. The values of other elements are separate.
                        paragraph.Append(IsInWord(element) ? string.Empty : "\n");
                        break;

                    case XmlNodeType.EndElement:
                        scripts = reader.Depth == scripts ? -1 : scripts;
                        if (code is not null && reader.Depth == module)
                        {
                            AddMacro();
                        }

                        if (reader.LocalName == "f")
                        {
                            ReadFormula(paragraph.ToString(), listing, text);
                            paragraph.Clear();
                            seen.Clear();
                        }

                        if (reader.LocalName == "Text")
                        {
                            // Visio
                            seen.Append('\n');
                            isDrawing = true;
                        }

                        if (reader.LocalName is "p" or "si" or "c" or "tr" or "f")
                        {
                            AddField(field, listing, text);
                            AddShown();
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

        AddMacro();
        AddField(field, listing, text);
        AddText(paragraph, text);
        if (isDrawing)
        {
            AddShown();
        }

        return isComplete;

        void AddShown()
        {
            if (shown?.Length < MaxShown)
            {
                shown.Append(paragraph).Append('\n').Append(isOther || isDrawing ? seen.Append('\n') : seen.Clear());
            }

            seen.Clear();
            isOther = false;
        }
    }

    private static bool IsInWord(string element) => element is "" or "t" or "delText" or "instrText" or "delInstrText" or "p" or "h" or "r" or "span" or "a";

    /// <summary>
    /// Lists what a document loads. Word also notes where a template on this computer is, and organisations keep theirs on
    /// their own servers, neither of which is unusual.
    /// </summary>
    public static void AddTarget(string kind, string target, StringBuilder listing, AnalysisBudget budget)
    {
        if (listing.Length > MaxListing)
        {
            return;
        }

        var place = NetworkShare.IsShare(target) ? NetworkShare.IsExternal(target, budget.OwnDomains) ? External : Internal
            : RtfDocument.IsRemote(target) ? External
            : "local ";
        listing.Append(place).Append(ArchiveInspector.Printable(kind)).Append(": ").Append(ArchiveInspector.Printable(target)).Append('\n');
        if (NetworkShare.IsShare(target))
        {
            // Excel asks before it reads another workbook, and a link needs a click
            listing.Append(kind is "hyperlink" or "externalLinkPath" ? LinkedAddress : LoadedAddress).Append(ArchiveInspector.Printable(target)).Append('\n');
        }
    }

    private static void AddRelationship(XmlReader reader, StringBuilder listing, StringBuilder targets, AnalysisBudget budget)
    {
        if (string.Equals(reader.GetAttribute("TargetMode"), "External", StringComparison.OrdinalIgnoreCase) && reader.GetAttribute("Target") is { Length: > 0 } target)
        {
            var type = reader.GetAttribute("Type") ?? string.Empty;
            AddTarget(type[(type.LastIndexOf('/') + 1)..], target, listing, budget);
            targets.Append(target).Append('\n');
        }
    }

    /// <summary>What the listing says was not read, or null.</summary>
    public static string? GapOf(string listing) => !listing.Contains(UnknownSite, StringComparison.Ordinal) ? null
        : $"A formula in the document opens an address and takes the name of the site from somewhere else, so where it leads {AnalysisGap.Marker}.";

    private static bool IsOpenDocument(XmlReader reader) => reader.NamespaceURI.StartsWith("urn:oasis:names:tc:opendocument:", StringComparison.Ordinal);

    private static bool IsOpenOffice(XmlReader reader) => reader.NamespaceURI.StartsWith("http://openoffice.org/", StringComparison.Ordinal);

    /// <summary>An address that runs a macro, behind a link, a button or an event, and the kinds of code that an extension installs.</summary>
    [GeneratedRegex(@"^\s{0,20}(?:vnd\.sun\.star\.script:|macro:/|application/vnd\.sun\.star\.(?:uno-component|basic-library|framework-script))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunsMacro();

    private static void ReadAttributes(XmlReader reader, StringBuilder listing, StringBuilder text)
    {
        var element = reader.LocalName;
        while (reader.MoveToNextAttribute())
        {
            if (reader.LocalName == "instr")
            {
                AddField(new StringBuilder(reader.Value), listing, text);
            }
            else if (RunsMacro().IsMatch(reader.Value))
            {
                listing.Append(LegacyOffice.Macros).Append('\n');
            }
            else if (reader.LocalName.Equals("formula", StringComparison.OrdinalIgnoreCase))
            {
                ReadFormula(reader.Value, listing, text);
            }
            else if (element is not ("Relationship" or "absPath" or "attachedTemplate" or "sourceFileName") && listing.Length <= MaxListing && NetworkShare.IsShare(reader.Value))
            {
                // Pictures are loaded, data only when someone agrees. Excel also notes where it has saved the file.
                listing.Append(element is "imagedata" or "fill" or "image" or "object" or "plugin" or "template" or "script" ? LoadedAddress : LinkedAddress).Append(ArchiveInspector.Printable(reader.Value)).Append('\n');
            }
            else if (reader.Prefix != "xmlns" && reader.Name != "xmlns" && reader.Value.Contains("://", StringComparison.Ordinal))
            {
                text.Append(reader.Value).Append('\n');
            }
        }

        reader.MoveToElement();
    }

    private static void ReadFormula(string formula, StringBuilder listing, StringBuilder text)
    {
        var (joined, hidesSite) = SpreadsheetFormula.Read(formula);
        AddFormula(formula, listing);
        if (joined != formula)
        {
            AddFormula(joined, listing);
        }

        listing.Append(hidesSite && listing.Length <= MaxListing ? UnknownSite : string.Empty);
        AddText(new StringBuilder(joined), text);
    }

    /// <summary>
    /// Lists a formula that gets its value from another program, which Excel starts when it is not running, or from a file on
    /// another computer, before which it asks.
    /// </summary>
    public static void AddFormula(string formula, StringBuilder listing)
    {
        if (listing.Length <= MaxListing && DdeFormula().IsMatch(formula))
        {
            listing.Append("office field: DDE ").Append(ArchiveInspector.Printable(formula.Trim())).Append('\n');
        }

        foreach (Match share in NetworkShare.InText().Matches(formula))
        {
            if (listing.Length > MaxListing)
            {
                break;
            }

            listing.Append(LinkedAddress).Append(ArchiveInspector.Printable(share.Value)).Append('\n');
        }
    }

    public static void AddField(StringBuilder field, StringBuilder listing, StringBuilder text)
    {
        if (field.Length == 0)
        {
            return;
        }

        var instruction = field.ToString();
        if (LoadingField().Match(instruction) is { Success: true } kind)
        {
            // Switches can be in front of the address, with values of their own, and a linked object has its class there
            foreach (Match argument in FieldArgument().Matches(instruction))
            {
                // A backslash is written twice in the command of a field, but not everyone does
                var written = argument.Groups["value"].Value;
                var address = written.Replace(@"\\", @"\", StringComparison.Ordinal);
                address = NetworkShare.IsShare(address) ? address : written;
                if (listing.Length <= MaxListing && (NetworkShare.IsShare(address) || address.Contains(':', StringComparison.Ordinal)))
                {
                    listing.Append(kind.Groups["link"].Success ? LinkedAddress : LoadedAddress).Append(ArchiveInspector.Printable(address)).Append('\n');
                }
            }
        }

        if (listing.Length <= MaxListing && DdeField().IsMatch(instruction))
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

    /// <summary>
    /// A program, a bar, a topic and an exclamation mark ("=cmd|'/c calc'!A0"), anywhere in a formula, or the function for
    /// it in LibreOffice. In a sentence, there is a blank behind an exclamation mark.
    /// </summary>
    [GeneratedRegex(@"(?<![\w.|])[A-Za-z_][\w.\\:]{0,60}'?\|(?:'[^'\n]{0,1000}'!|[^\s'|,;!""]{1,200}!(?=\S))|\bDDE\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DdeFormula();

    [GeneratedRegex(@"^\W*(?:(?<link>HYPERLINK)|INCLUDEPICTURE|INCLUDETEXT|INCLUDE|IMPORT|LINK|RD|DATABASE)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LoadingField();

    /// <summary>In quotes, which Word also accepts in their printed form, or one word.</summary>
    [GeneratedRegex(@"[""\u201C-\u201E](?<value>[^""\u201C-\u201E]{0,2000})[""\u201C-\u201E]?|(?<value>[^\s""\u201C-\u201E]{3,2000})", RegexOptions.CultureInvariant)]
    private static partial Regex FieldArgument();

    [GeneratedRegex(@"^\s*(\S{5,1000}\.vsto)(?:\||\s*$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AddIn();

    [GeneratedRegex(@"^\W*DDE(?:AUTO)?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DdeField();
}

using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace NineLives.Core.Services;

/// <param name="Text">The file in the character set that it names, without its document type.</param>
/// <param name="IsComplete">False when there are more abbreviations than are replaced, or some of a kind that is not known.</param>
internal sealed record XmlContents(string Text, bool IsComplete);

/// <summary>How far an XML file could be read.</summary>
internal enum XmlEnd
{
    Whole,

    /// <summary>It is not well-formed. A browser shows what comes before the error.</summary>
    Error,

    /// <summary>It is nested too deeply.</summary>
    Limit
}

/// <summary>
/// Turns an XML file into text that any reader understands. A document type can define abbreviations (entities), which
/// hide words from everything that only looks at the file. .NET replaces them too, but it also builds a model of the
/// rest of a document type, and a few hundred bytes of that are enough to end the process.
/// </summary>
internal static partial class XmlText
{
    public const int MaxLength = 16 * 1024 * 1024;
    private const int MaxDepth = 1000;
    private const int MaxEntities = 10_000;
    private const int MaxName = 200;

    // Abbreviations can contain others, so that a few lines stand for gigabytes
    private const int MaxReplaced = 1024 * 1024;
    private const int MaxNesting = 20;

    private static readonly XmlReaderSettings Settings = new() { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, CheckCharacters = false };

    public static XmlContents Read(byte[] file)
    {
        var text = Decode(file);
        if (FindDocumentType(text) is not { } type)
        {
            return new XmlContents(text, file.Length <= MaxLength);
        }

        var definitions = WithoutComments(text[type.Start..type.End]);
        var isComplete = file.Length <= MaxLength && !UnknownDefinition().IsMatch(definitions);
        var entities = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Match entity in Entity().Matches(definitions))
        {
            if (entities.Count >= MaxEntities)
            {
                isComplete = false;
                break;
            }

            // The first definition counts. Numbers of characters are replaced here, and names where the text is used.
            entities.TryAdd(entity.Groups["name"].Value, CharacterReference().Replace(entity.Groups["value"].Value, m => Character(m) ?? m.Value));
        }

        var replaced = new StringBuilder(text.Length);
        var left = MaxReplaced;
        replaced.Append(text, 0, type.Start);
        Replace(text.AsSpan(type.End), entities, replaced, ref left, ref isComplete, nesting: 0);
        return new XmlContents(replaced.ToString(), isComplete);
    }

    /// <summary>.NET refuses other versions of XML, which only allow a few more characters.</summary>
    public static XmlReader Open(string xml) => XmlReader.Create(new StringReader(VersionOnly().Replace(xml, string.Empty, 1)), Settings);

    /// <summary>Calls a function for each node.</summary>
    /// <param name="read">Returns true to stop.</param>
    public static XmlEnd ForEach(string xml, Func<XmlReader, bool> read)
    {
        try
        {
            using var reader = Open(xml);
            while (reader.Read())
            {
                if (reader.Depth > MaxDepth)
                {
                    return XmlEnd.Limit;
                }

                if (read(reader))
                {
                    break;
                }
            }

            return XmlEnd.Whole;
        }
        catch (Exception ex) when (ex is XmlException or InvalidOperationException or NotSupportedException or ArgumentException)
        {
            return XmlEnd.Error;
        }
    }

    /// <summary>The values of all attributes and elements, one on each line, or null when it is no XML.</summary>
    /// <param name="withIcons">False to leave out the names of files that only a picture is taken from.</param>
    public static string? Values(string xml, bool withIcons = true)
    {
        var values = new StringBuilder();
        var isWanted = true;
        var end = ForEach(xml, reader =>
        {
            isWanted = reader.NodeType is XmlNodeType.Element ? withIcons || !reader.LocalName.StartsWith("icon", StringComparison.OrdinalIgnoreCase) : isWanted || reader.NodeType is XmlNodeType.EndElement;
            if (isWanted && reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA)
            {
                values.Append(reader.Value).Append('\n');
            }

            while (isWanted && reader.NodeType is XmlNodeType.Element or XmlNodeType.Attribute && reader.MoveToNextAttribute())
            {
                values.Append(reader.Value).Append('\n');
            }

            return values.Length > MaxLength;
        });
        return end == XmlEnd.Whole ? values.ToString() : null;
    }

    private static string Decode(byte[] file)
    {
        const int maxDeclaration = 200;
        var content = file.AsSpan(0, Math.Min(file.Length, MaxLength));
        if (StaticArtifactAnalyzer.ReadUtf16(content) is { } text)
        {
            return text;
        }

        var declaration = Encoding.Latin1.GetString(content[..Math.Min(content.Length, maxDeclaration)]);
        if (content.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
        {
            return Encoding.UTF8.GetString(content[3..]);
        }

        // Text with one byte for a letter is not in UTF-16, whatever it says
        var encoding = EmailParser.EncodingOf(Declaration().Match(declaration).Groups[1].Value);
        return (encoding is UnicodeEncoding or UTF32Encoding ? Encoding.UTF8 : encoding).GetString(content);
    }

    /// <summary>Goes past declarations and comments. Returns null when an element comes first.</summary>
    private static (int Start, int End)? FindDocumentType(string text)
    {
        const string mark = "<!DOCTYPE";
        for (var at = 0; at < text.Length;)
        {
            var next = text.AsSpan(at).IndexOfAnyExcept(" \t\r\n\uFEFF");
            if (next < 0 || text[at += next] != '<')
            {
                return null;
            }

            if (string.Compare(text, at, mark, 0, mark.Length, StringComparison.OrdinalIgnoreCase) == 0)
            {
                return (at, FindEnd(text, at + mark.Length));
            }

            var end = string.CompareOrdinal(text, at, "<!--", 0, 4) == 0 ? "-->" : string.CompareOrdinal(text, at, "<?", 0, 2) == 0 ? "?>" : null;
            if (end is null || text.IndexOf(end, at, StringComparison.Ordinal) is var closing && closing < 0)
            {
                return null;
            }

            at = closing + end.Length;
        }

        return null;
    }

    private static int FindEnd(string text, int at)
    {
        for (var isInside = false; at < text.Length; at++)
        {
            switch (text[at])
            {
                case '"' or '\'':
                    at = text.IndexOf(text[at], at + 1) is var quote and >= 0 ? quote : text.Length;
                    break;
                case '<' when string.CompareOrdinal(text, at, "<?", 0, 2) == 0:
                    at = text.IndexOf("?>", at, StringComparison.Ordinal) is var instruction and >= 0 ? instruction + 1 : text.Length;
                    break;
                case '<' when string.CompareOrdinal(text, at, "<!--", 0, 4) == 0:
                    at = text.IndexOf("-->", at, StringComparison.Ordinal) is var comment and >= 0 ? comment + 2 : text.Length;
                    break;
                case '[':
                    isInside = true;
                    break;
                case ']':
                    isInside = false;
                    break;
                case '>' when !isInside:
                    return at + 1;
            }
        }

        return text.Length;
    }

    private static string WithoutComments(string text)
    {
        var rest = new StringBuilder();
        for (var at = 0; ;)
        {
            var start = text.IndexOf("<!--", at, StringComparison.Ordinal);
            rest.Append(text, at, (start < 0 ? text.Length : start) - at);
            if (start < 0 || text.IndexOf("-->", start, StringComparison.Ordinal) is var end && end < 0)
            {
                return rest.ToString();
            }

            at = end + 3;
        }
    }

    private static void Replace(ReadOnlySpan<char> text, Dictionary<string, string> entities, StringBuilder output, ref int left, ref bool isComplete, int nesting)
    {
        while (text.IndexOf('&') is var start and >= 0)
        {
            output.Append(text[..start]);
            text = text[start..];
            var length = text[..Math.Min(text.Length, MaxName)].IndexOf(';');
            var name = length > 1 ? text[1..length].ToString() : string.Empty;
            if (entities.TryGetValue(name, out var value))
            {
                left -= value.Length + 1;
                if (left < 0 || nesting >= MaxNesting)
                {
                    isComplete = false;
                    text = text[(length + 1)..];
                    continue;
                }

                Replace(value, entities, output, ref left, ref isComplete, nesting + 1);
                text = text[(length + 1)..];
            }
            else if (name.Length > 0 && name[0] != '#' && name is not ("amp" or "lt" or "gt" or "quot" or "apos") && WebUtility.HtmlDecode($"&{name};") is var known && known.Length < name.Length + 2)
            {
                // Browsers know the names of characters without a definition
                output.Append(known);
                text = text[(length + 1)..];
            }
            else
            {
                output.Append('&');
                text = text[1..];
            }
        }

        output.Append(text);
    }

    private static string? Character(Match reference)
    {
        var isHex = reference.Groups["hex"].Success;
        return int.TryParse(isHex ? reference.Groups["hex"].Value : reference.Groups["number"].Value, isHex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out var code) && Rune.IsValid(code)
            ? new Rune(code).ToString() : null;
    }

    [GeneratedRegex(@"^\uFEFF?\s*<\?xml[^>]{0,150}?\bencoding\s*=\s*[""']([\w.\-]{1,40})", RegexOptions.CultureInvariant)]
    private static partial Regex Declaration();

    [GeneratedRegex(@"<!ENTITY\s+(?<name>[^\s%""'<>&;]{1,200})\s+(?:""(?<value>[^""]*)""|'(?<value>[^']*)')", RegexOptions.CultureInvariant)]
    private static partial Regex Entity();

    [GeneratedRegex(@"&#(?:x(?<hex>[0-9A-Fa-f]{1,6})|(?<number>[0-9]{1,7}));", RegexOptions.CultureInvariant)]
    private static partial Regex CharacterReference();

    [GeneratedRegex(@"^\uFEFF?\s*<\?xml\s[^>]{0,200}\?>", RegexOptions.CultureInvariant)]
    private static partial Regex VersionOnly();

    /// <summary>
    /// Definitions that are used in other definitions, and attributes with a value that every element of a kind gets.
    /// Those for the spelling of names say nothing about the content.
    /// </summary>
    [GeneratedRegex(@"<!ENTITY\s+%|%[\w.\-]{1,200};|\s(?!xmlns|xml:|id\s)[A-Za-z_:][\w:.\-]{0,200}\s+(?:CDATA|ID|IDREFS?|ENTITY|ENTITIES|NMTOKENS?|(?:NOTATION\s*)?\([^()]{0,2000}\))\s+(?:#FIXED\s+)?[""']", RegexOptions.CultureInvariant)]
    private static partial Regex UnknownDefinition();
}

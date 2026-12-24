using System.Text;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>
/// Finds and reads web pages in XML. A browser shows and runs them in any XML file, with any prefix, and replaces
/// abbreviations that the file defines, which hides the page from everything that only looks at the text.
/// </summary>
internal static class PageXml
{
    private const int MaxDepth = 1000;
    private const int MaxLength = 16 * 1024 * 1024;
    private const string Xhtml = "http://www.w3.org/1999/xhtml";
    private const string Svg = "http://www.w3.org/2000/svg";

    /// <summary>Abbreviations can contain others, so that a few lines stand for gigabytes. The limit makes that an error.</summary>
    private static readonly XmlReaderSettings Settings = new()
    {
        DtdProcessing = DtdProcessing.Parse,
        XmlResolver = null,
        CheckCharacters = false,
        MaxCharactersFromEntities = 1024 * 1024
    };

    /// <summary>A drawing alone is nothing unusual in a document, and it cannot do anything without a script.</summary>
    public static bool IsPageElement(XmlReader reader) =>
        reader.NodeType == XmlNodeType.Element && (reader.NamespaceURI == Xhtml || (reader.NamespaceURI == Svg && reader.LocalName is "script" or "foreignObject"));

    /// <summary>True for XML with elements of a web page in it, whatever its first element is.</summary>
    public static bool IsIn(byte[] file) => Read(file, IsPageElement);

    /// <summary>Returns the elements and the text with all abbreviations replaced, without prefixes.</summary>
    public static string Expand(byte[] file)
    {
        var page = new StringBuilder();
        Read(file, reader =>
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                    page.Append('<').Append(reader.LocalName);
                    while (reader.MoveToNextAttribute())
                    {
                        page.Append(' ').Append(reader.LocalName).Append("=\"").Append(reader.Value.Replace("\"", "&quot;", StringComparison.Ordinal)).Append('"');
                    }

                    page.Append('>');
                    reader.MoveToElement();
                    break;
                case XmlNodeType.EndElement:
                    page.Append("</").Append(reader.LocalName).Append('>');
                    break;
                case XmlNodeType.Text or XmlNodeType.CDATA:
                    page.Append(reader.Value);
                    break;
            }

            return page.Length > MaxLength;
        });
        return page.ToString();
    }

    private static bool Read(byte[] file, Func<XmlReader, bool> isDone)
    {
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(file, 0, Math.Min(file.Length, MaxLength), writable: false), Settings);
            while (reader.Read() && reader.Depth <= MaxDepth)
            {
                if (isDone(reader))
                {
                    return true;
                }
            }
        }
        catch (Exception ex) when (ex is XmlException or InvalidOperationException or NotSupportedException)
        {
            // A browser stops here as well, and shows what came before
        }

        return false;
    }
}

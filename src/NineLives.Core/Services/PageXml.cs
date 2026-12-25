using System.Net;
using System.Text;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>Finds and reads web pages in XML. A browser shows and runs them in any XML file, and with any prefix.</summary>
internal static class PageXml
{
    private const string Xhtml = "http://www.w3.org/1999/xhtml";
    private const string Svg = "http://www.w3.org/2000/svg";

    /// <summary>A drawing alone is nothing unusual in a document, and it cannot do anything without a script.</summary>
    public static bool IsPageElement(XmlReader reader) =>
        reader.NodeType == XmlNodeType.Element && (reader.NamespaceURI == Xhtml || (reader.NamespaceURI == Svg && reader.LocalName is "script" or "foreignObject"));

    /// <summary>
    /// True for XML with elements of a web page in it, whatever its first element is. Also when it is nested so deeply that
    /// there can be some further in.
    /// </summary>
    public static bool IsIn(string xml)
    {
        var holdsPage = false;
        var end = XmlText.ForEach(xml, reader => holdsPage = IsPageElement(reader));
        return holdsPage || end == XmlEnd.Limit;
    }

    /// <summary>
    /// Returns the elements without prefixes and with everything decoded. In XML, that includes scripts, whose text is
    /// taken as it is on other pages. A browser shows what comes before an error, so it is there as well.
    /// </summary>
    public static (string Page, XmlEnd End) Plain(string xml)
    {
        var page = new StringBuilder();
        var element = string.Empty;
        var end = XmlText.ForEach(xml, reader =>
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                    element = reader.IsEmptyElement ? string.Empty : reader.LocalName;
                    page.Append('<').Append(reader.LocalName);
                    while (reader.MoveToNextAttribute())
                    {
                        page.Append(' ').Append(reader.LocalName).Append("=\"").Append(reader.Value.Replace("\"", "&quot;", StringComparison.Ordinal)).Append('"');
                    }

                    page.Append('>');
                    reader.MoveToElement();
                    break;
                case XmlNodeType.EndElement:
                    element = string.Empty;
                    page.Append("</").Append(reader.LocalName).Append('>');
                    break;
                case XmlNodeType.Text or XmlNodeType.CDATA:
                    // A page can show markup as text, and there it is none
                    page.Append(element is "script" or "style" ? reader.Value : WebUtility.HtmlEncode(reader.Value));
                    break;
            }

            return page.Length > XmlText.MaxLength;
        });
        return (page.ToString(), page.Length > XmlText.MaxLength ? XmlEnd.Limit : end);
    }
}

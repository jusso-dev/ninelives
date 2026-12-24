using System.Xml;
using System.Xml.Linq;

namespace NineLives.Security.Saml;

/// <summary>The prefixes of an element and its attributes, in the order in which they were written.</summary>
internal sealed record WrittenPrefixes(string Element, string[] Attributes);

/// <summary>
/// Loads XML whose signature will be checked. LINQ to XML keeps namespaces but forgets which prefix was written, and the
/// signature covers the prefix. That matters when two prefixes name the same namespace, as in the assertions of Keycloak:
/// <c>&lt;saml:Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion"&gt;</c>.
/// </summary>
internal static class SignedXmlDocument
{
    // Canonicalization runs before any signature is trusted, recurses once per level and does work for every
    // attribute in scope of every element. Real responses are about 10 levels deep.
    private const int MaxDepth = 32;
    private const int MaxElements = 10_000;
    private const int MaxAttributesPerElement = 64;
    private const int MaxAttributeLength = 4096;

    /// <exception cref="XmlException">The document is malformed, or its shape is not that of a real response.</exception>
    public static XDocument Load(byte[] xml, XmlReaderSettings settings)
    {
        var prefixes = new List<WrittenPrefixes>();
        using (var reader = XmlReader.Create(new MemoryStream(xml, writable: false), settings))
        {
            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element)
                {
                    prefixes.Add(ReadPrefixes(reader, prefixes.Count));
                }
            }
        }

        using var documentReader = XmlReader.Create(new MemoryStream(xml, writable: false), settings);
        var document = XDocument.Load(documentReader, LoadOptions.PreserveWhitespace);
        foreach (var (element, written) in document.Descendants().Zip(prefixes))
        {
            element.AddAnnotation(written);
        }

        return document;
    }

    private static WrittenPrefixes ReadPrefixes(XmlReader reader, int elementsBefore)
    {
        var prefix = reader.Prefix;
        var ordinary = reader.Depth < MaxDepth && elementsBefore < MaxElements && reader.AttributeCount <= MaxAttributesPerElement;
        var attributes = new string[ordinary ? reader.AttributeCount : 0];
        for (var i = 0; i < attributes.Length && ordinary; i++)
        {
            reader.MoveToAttribute(i);
            attributes[i] = reader.Prefix;
            ordinary = reader.Value.Length <= MaxAttributeLength;
        }

        reader.MoveToElement();
        return ordinary
            ? new WrittenPrefixes(prefix, attributes)
            : throw new XmlException("It is nested too deeply or has too many elements or attributes.");
    }
}

using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace NineLives.Security.Saml;

/// <summary>
/// Pure .NET Native AOT implementation of Exclusive XML Canonicalization 1.0
/// (http://www.w3.org/2001/10/xml-exc-c14n# and #WithComments) over System.Xml.Linq.XElement.
/// Zero reflection and zero dependency on System.Security.Cryptography.Xml.
/// </summary>
public static class ExclusiveXmlCanonicalizer
{
    public const string ExcC14NAlgorithm = "http://www.w3.org/2001/10/xml-exc-c14n#";
    public const string ExcC14NWithCommentsAlgorithm = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

    private const string XmlNamespaceUri = "http://www.w3.org/XML/1998/namespace";
    private const string XmlnsNamespaceUri = "http://www.w3.org/2000/xmlns/";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>
    /// Parses a whitespace-delimited InclusiveNamespaces PrefixList string into a prefix set.
    /// Maps "#default" to the empty string "".
    /// </summary>
    public static HashSet<string> ParsePrefixList(string? prefixList)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(prefixList))
        {
            return result;
        }

        var parts = prefixList.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            result.Add(part == "#default" ? string.Empty : part);
        }

        return result;
    }

    /// <summary>
    /// Canonicalizes an <see cref="XElement"/> using Exclusive XML Canonicalization 1.0 and returns UTF-8 bytes.
    /// </summary>
    public static byte[] Canonicalize(
        XElement element,
        ISet<string>? inclusiveNamespacesPrefixList = null,
        XElement? excludedElement = null,
        bool withComments = false)
    {
        var canonicalXml = CanonicalizeToString(element, inclusiveNamespacesPrefixList, excludedElement, withComments);
        return Utf8NoBom.GetBytes(canonicalXml);
    }

    /// <summary>
    /// Canonicalizes an <see cref="XElement"/> using Exclusive XML Canonicalization 1.0 and returns the canonical string.
    /// </summary>
    public static string CanonicalizeToString(
        XElement element,
        ISet<string>? inclusiveNamespacesPrefixList = null,
        XElement? excludedElement = null,
        bool withComments = false)
    {
        ArgumentNullException.ThrowIfNull(element);

        var ancestorNamespaces = CollectAncestorNamespaces(element);
        var renderedNamespaces = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [string.Empty] = string.Empty
        };

        var sb = new StringBuilder(1024);
        WriteElement(
            element,
            ancestorNamespaces,
            renderedNamespaces,
            inclusiveNamespacesPrefixList,
            excludedElement,
            withComments,
            sb);

        return sb.ToString();
    }

    private static Dictionary<string, string> CollectAncestorNamespaces(XElement element)
    {
        var chain = new Stack<XElement>();
        var current = element.Parent;
        while (current is not null)
        {
            chain.Push(current);
            current = current.Parent;
        }

        var inScope = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [string.Empty] = string.Empty
        };

        while (chain.Count > 0)
        {
            var ancestor = chain.Pop();
            ApplyElementNamespaceDeclarations(ancestor, inScope);
        }

        return inScope;
    }

    private static void ApplyElementNamespaceDeclarations(XElement element, Dictionary<string, string> namespaces)
    {
        foreach (var attr in element.Attributes())
        {
            if (!attr.IsNamespaceDeclaration)
            {
                continue;
            }

            if (attr.Name.NamespaceName == XmlnsNamespaceUri)
            {
                namespaces[attr.Name.LocalName] = attr.Value;
            }
            else if (attr.Name.LocalName == "xmlns")
            {
                namespaces[string.Empty] = attr.Value;
            }
        }
    }

    private static void WriteElement(
        XElement element,
        Dictionary<string, string> parentInScopeNamespaces,
        Dictionary<string, string> parentRenderedNamespaces,
        ISet<string>? inclusivePrefixes,
        XElement? excludedElement,
        bool withComments,
        StringBuilder sb)
    {
        if (ReferenceEquals(element, excludedElement))
        {
            return;
        }

        // Compute effective in-scope namespaces for this element
        var inScope = new Dictionary<string, string>(parentInScopeNamespaces, StringComparer.Ordinal);
        ApplyElementNamespaceDeclarations(element, inScope);

        // Track rendered namespaces for this element's subtree
        var rendered = new Dictionary<string, string>(parentRenderedNamespaces, StringComparer.Ordinal);

        // Determine element's own prefix
        var written = element.Annotation<WrittenPrefixes>();
        var elementPrefix = written?.Element ?? ResolveElementPrefix(element, inScope);
        var elementQualifiedName = string.IsNullOrEmpty(elementPrefix)
            ? element.Name.LocalName
            : $"{elementPrefix}:{element.Name.LocalName}";

        // Collect visibly utilized prefixes
        var utilizedPrefixes = new HashSet<string>(StringComparer.Ordinal)
        {
            elementPrefix
        };

        // Collect regular (non-namespace) attributes and their visibly utilized prefixes
        var regularAttributes = new List<(XAttribute Attribute, string Prefix)>();
        var attributeIndex = -1;
        foreach (var attr in element.Attributes())
        {
            attributeIndex++;
            if (attr.IsNamespaceDeclaration)
            {
                continue;
            }

            var attrNs = attr.Name.NamespaceName;
            var attrPrefix = string.Empty;
            if (!string.IsNullOrEmpty(attrNs))
            {
                if (attrNs == XmlNamespaceUri)
                {
                    attrPrefix = "xml";
                }
                else
                {
                    attrPrefix = written?.Attributes[attributeIndex] ?? ResolveAttributePrefix(element, attrNs, inScope);
                    utilizedPrefixes.Add(attrPrefix);
                }
            }

            regularAttributes.Add((attr, attrPrefix));
        }

        // Add any InclusiveNamespaces prefixes that are currently in scope
        if (inclusivePrefixes is { Count: > 0 })
        {
            foreach (var prefix in inclusivePrefixes)
            {
                if (prefix == "xml")
                {
                    continue;
                }

                if (inScope.ContainsKey(prefix))
                {
                    utilizedPrefixes.Add(prefix);
                }
            }
        }

        // Determine which namespace declarations must be rendered on this element
        var nsToEmit = new List<(string Prefix, string Uri)>();
        foreach (var prefix in utilizedPrefixes)
        {
            if (prefix == "xml")
            {
                continue;
            }

            var effectiveUri = inScope.GetValueOrDefault(prefix, string.Empty);
            var hasRendered = rendered.TryGetValue(prefix, out var renderedUri);

            if (string.IsNullOrEmpty(prefix))
            {
                // Default namespace: emit xmlns="..." if different from currently rendered default namespace
                var currentDefault = hasRendered ? renderedUri! : string.Empty;
                if (!string.Equals(effectiveUri, currentDefault, StringComparison.Ordinal))
                {
                    nsToEmit.Add((string.Empty, effectiveUri));
                    rendered[string.Empty] = effectiveUri;
                }
            }
            else if (!string.IsNullOrEmpty(effectiveUri))
            {
                // Non-empty prefix: emit xmlns:prefix="uri" if not rendered or mapped to a different URI
                if (!hasRendered || !string.Equals(effectiveUri, renderedUri, StringComparison.Ordinal))
                {
                    nsToEmit.Add((prefix, effectiveUri));
                    rendered[prefix] = effectiveUri;
                }
            }
        }

        // Sort namespace declarations: default namespace ("") first, then lexicographically by prefix
        nsToEmit.Sort(static (a, b) =>
        {
            if (a.Prefix.Length == 0 && b.Prefix.Length > 0) return -1;
            if (a.Prefix.Length > 0 && b.Prefix.Length == 0) return 1;
            return StringComparer.Ordinal.Compare(a.Prefix, b.Prefix);
        });

        // Sort regular attributes by (NamespaceURI, LocalName) using ordinal comparison
        regularAttributes.Sort(static (a, b) =>
        {
            var nsCompare = StringComparer.Ordinal.Compare(
                a.Attribute.Name.NamespaceName,
                b.Attribute.Name.NamespaceName);
            if (nsCompare != 0)
            {
                return nsCompare;
            }

            return StringComparer.Ordinal.Compare(
                a.Attribute.Name.LocalName,
                b.Attribute.Name.LocalName);
        });

        // Write opening tag
        sb.Append('<');
        sb.Append(elementQualifiedName);

        foreach (var (prefix, uri) in nsToEmit)
        {
            if (string.IsNullOrEmpty(prefix))
            {
                sb.Append(" xmlns=\"");
            }
            else
            {
                sb.Append(" xmlns:");
                sb.Append(prefix);
                sb.Append("=\"");
            }

            AppendEscapedAttributeValue(sb, uri);
            sb.Append('"');
        }

        foreach (var (attr, prefix) in regularAttributes)
        {
            sb.Append(' ');
            if (!string.IsNullOrEmpty(prefix))
            {
                sb.Append(prefix);
                sb.Append(':');
            }

            sb.Append(attr.Name.LocalName);
            sb.Append("=\"");
            AppendEscapedAttributeValue(sb, attr.Value);
            sb.Append('"');
        }

        sb.Append('>');

        // Write child nodes
        foreach (var node in element.Nodes())
        {
            switch (node.NodeType)
            {
                case XmlNodeType.Element:
                    WriteElement(
                        (XElement)node,
                        inScope,
                        rendered,
                        inclusivePrefixes,
                        excludedElement,
                        withComments,
                        sb);
                    break;

                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                    AppendEscapedText(sb, ((XText)node).Value);
                    break;

                case XmlNodeType.Comment:
                    if (withComments)
                    {
                        sb.Append("<!--");
                        sb.Append(((XComment)node).Value);
                        sb.Append("-->");
                    }
                    break;

                case XmlNodeType.ProcessingInstruction:
                    var pi = (XProcessingInstruction)node;
                    sb.Append("<?");
                    sb.Append(pi.Target);
                    if (!string.IsNullOrEmpty(pi.Data))
                    {
                        sb.Append(' ');
                        sb.Append(pi.Data);
                    }
                    sb.Append("?>");
                    break;
            }
        }

        // Always write explicit closing tag (never self-closing)
        sb.Append("</");
        sb.Append(elementQualifiedName);
        sb.Append('>');
    }

    private static string ResolveElementPrefix(XElement element, Dictionary<string, string> inScope)
    {
        var ns = element.Name.NamespaceName;
        if (string.IsNullOrEmpty(ns))
        {
            return string.Empty;
        }

        // Walk from element up through ancestors to find the nearest declaration binding this namespace URI.
        // This mirrors XML lexical scoping when both default and prefixed bindings exist across levels.
        for (var current = element; current is not null; current = current.Parent)
        {
            string? foundPrefix = null;
            var foundDefault = false;

            foreach (var attr in current.Attributes())
            {
                if (!attr.IsNamespaceDeclaration || !string.Equals(attr.Value, ns, StringComparison.Ordinal))
                {
                    continue;
                }

                if (attr.Name.NamespaceName == XmlnsNamespaceUri)
                {
                    var candidatePrefix = attr.Name.LocalName;
                    if (inScope.TryGetValue(candidatePrefix, out var activeUri) &&
                        string.Equals(activeUri, ns, StringComparison.Ordinal))
                    {
                        foundPrefix ??= candidatePrefix;
                    }
                }
                else if (attr.Name.LocalName == "xmlns")
                {
                    if (inScope.TryGetValue(string.Empty, out var activeDefault) &&
                        string.Equals(activeDefault, ns, StringComparison.Ordinal))
                    {
                        foundDefault = true;
                    }
                }
            }

            if (foundPrefix is not null)
            {
                return foundPrefix;
            }

            if (foundDefault)
            {
                return string.Empty;
            }
        }

        // Fallback to XElement's own lookup
        var prefix = element.GetPrefixOfNamespace(element.Name.Namespace);
        if (!string.IsNullOrEmpty(prefix))
        {
            return prefix;
        }

        if (inScope.TryGetValue(string.Empty, out var defaultUri) &&
            string.Equals(defaultUri, ns, StringComparison.Ordinal))
        {
            return string.Empty;
        }

        foreach (var kvp in inScope)
        {
            if (!string.IsNullOrEmpty(kvp.Key) && string.Equals(kvp.Value, ns, StringComparison.Ordinal))
            {
                return kvp.Key;
            }
        }

        throw new InvalidOperationException($"Unable to resolve XML namespace prefix for URI '{ns}'.");
    }

    private static string ResolveAttributePrefix(
        XElement element,
        string namespaceUri,
        Dictionary<string, string> inScope)
    {
        // Attributes NEVER inherit the default namespace; a non-empty prefix is required.
        var prefix = element.GetPrefixOfNamespace(XNamespace.Get(namespaceUri));
        if (!string.IsNullOrEmpty(prefix))
        {
            return prefix;
        }

        foreach (var kvp in inScope)
        {
            if (!string.IsNullOrEmpty(kvp.Key) && string.Equals(kvp.Value, namespaceUri, StringComparison.Ordinal))
            {
                return kvp.Key;
            }
        }

        throw new InvalidOperationException(
            $"Unable to resolve non-default XML namespace prefix for attribute namespace URI '{namespaceUri}'.");
    }

    private static void AppendEscapedText(StringBuilder sb, string text)
    {
        foreach (var ch in text)
        {
            switch (ch)
            {
                case '&':
                    sb.Append("&amp;");
                    break;
                case '<':
                    sb.Append("&lt;");
                    break;
                case '>':
                    sb.Append("&gt;");
                    break;
                case '\r':
                    sb.Append("&#xD;");
                    break;
                default:
                    sb.Append(ch);
                    break;
            }
        }
    }

    private static void AppendEscapedAttributeValue(StringBuilder sb, string value)
    {
        foreach (var ch in value)
        {
            switch (ch)
            {
                case '&':
                    sb.Append("&amp;");
                    break;
                case '<':
                    sb.Append("&lt;");
                    break;
                case '"':
                    sb.Append("&quot;");
                    break;
                case '\t':
                    sb.Append("&#x9;");
                    break;
                case '\n':
                    sb.Append("&#xA;");
                    break;
                case '\r':
                    sb.Append("&#xD;");
                    break;
                default:
                    sb.Append(ch);
                    break;
            }
        }
    }
}

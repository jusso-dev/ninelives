using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the diagrams of draw.io (diagrams.net), whose pages are compressed: in files of its own, and inside a picture (SVG or
/// PNG) that can be edited again. A shape in them can have a link.
/// </summary>
internal static partial class DiagramText
{
    private const int MaxPages = 200;
    private const int MaxText = 4 * 1024 * 1024;

    /// <returns>What is in the pages, and whether that is all of it. Null when there is no such diagram.</returns>
    public static (string Text, bool IsComplete)? Read(string text)
    {
        var reader = new Reader();
        if (text.Contains("%3Cmx", StringComparison.OrdinalIgnoreCase))
        {
            // The note in a picture is written like a part of an address
            foreach (var line in text.Split('\n').Where(line => line.Contains("%3Cmx", StringComparison.OrdinalIgnoreCase)))
            {
                var file = Uri.UnescapeDataString(line.Replace('+', ' '));
                reader.Add(file);
                reader.ReadPages(file);
            }
        }

        if (text.Contains("<mxfile", StringComparison.OrdinalIgnoreCase) || text.Contains("<mxlibrary", StringComparison.OrdinalIgnoreCase))
        {
            reader.ReadPages(text);
        }
        else if (EscapedFile().IsMatch(text))
        {
            // In an SVG picture, the diagram is the value of an attribute, so its brackets are written as names or numbers
            reader.ReadPages(WebUtility.HtmlDecode(text));
        }

        return reader.Result;
    }

    private sealed class Reader
    {
        private readonly StringBuilder _text = new();
        private bool _isComplete = true;
        private int _pages;

        public (string Text, bool IsComplete)? Result => _text.Length == 0 && _isComplete ? null : (_text.ToString(), _isComplete);

        /// <summary>An address in XML has names for some of its signs, such as "&amp;".</summary>
        public void Add(string xml)
        {
            var left = MaxText - _text.Length;
            _isComplete &= xml.Length <= left;
            _text.Append(WebUtility.HtmlDecode(xml.Length <= left ? xml : xml[..Math.Max(0, left)])).Append('\n');
        }

        /// <summary>Goes through the file once. What is not closed goes on to its end.</summary>
        public void ReadPages(string file)
        {
            const string page = "<diagram";
            const string library = "<mxlibrary";
            for (var at = 0; at < file.Length;)
            {
                var found = file.AsSpan(at).IndexOf(page, StringComparison.Ordinal);
                var shapes = _pages == 0 && at == 0 ? file.IndexOf(library, StringComparison.OrdinalIgnoreCase) : -1;
                if (shapes >= 0)
                {
                    foreach (var shape in Shape().EnumerateMatches(file, shapes))
                    {
                        if (!TryCount())
                        {
                            return;
                        }

                        var value = file.AsSpan(shape.Index, shape.Length);
                        Unpack(value[(value[..^1].LastIndexOf('"') + 1)..^1].ToString());
                    }
                }

                if (found < 0)
                {
                    return;
                }

                var start = EndOfTag(file, at + found + page.Length);
                if (start < 0 || !TryCount())
                {
                    _isComplete = false;
                    return;
                }

                var end = file.IndexOf("</diagram", start, StringComparison.Ordinal) is var close and >= 0 ? close : file.Length;
                Unpack(file[start..end]);
                at = end + 1;
            }
        }

        private bool TryCount()
        {
            _isComplete &= ++_pages <= MaxPages && _text.Length < MaxText;
            return _pages <= MaxPages && _text.Length < MaxText;
        }

        /// <summary>The name of a page can have a bracket in it.</summary>
        private static int EndOfTag(string file, int at)
        {
            var quote = '\0';
            for (; at < file.Length; at++)
            {
                var sign = file[at];
                if (quote != '\0')
                {
                    quote = sign == quote ? '\0' : quote;
                }
                else if (sign is '"' or '\'')
                {
                    quote = sign;
                }
                else if (sign == '>')
                {
                    return file[at - 1] == '/' ? at : at + 1;
                }
            }

            return -1;
        }

        private void Unpack(string content)
        {
            const int minLength = 16;
            content = content.Contains("<!", StringComparison.Ordinal) ? Remark().Replace(content, string.Empty) : content;
            content = WebUtility.HtmlDecode(content).Trim();
            if (content.Contains('<', StringComparison.Ordinal))
            {
                // Was not compressed
                Add(content);
                return;
            }

            if (content.Contains(' ', StringComparison.Ordinal) || content.Length < minLength)
            {
                // Somebody writes about such a file
                return;
            }

            var data = new byte[content.Length];
            if (!Convert.TryFromBase64String(content, data, out var length))
            {
                _isComplete = false;
                return;
            }

            var (unpacked, isWhole) = PngText.Unpack(new DeflateStream(new MemoryStream(data, 0, length, writable: false), CompressionMode.Decompress), MaxText - _text.Length);
            var model = Uri.UnescapeDataString(Encoding.UTF8.GetString(unpacked));

            // One that was cut off ends without an error
            _isComplete &= isWhole && model.AsSpan().TrimEnd().EndsWith(">");
            Add(model);
        }
    }

    [GeneratedRegex(@"&(?:lt|#0{0,8}60|#x0{0,8}3c);mx(?:file|library)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EscapedFile();

    /// <summary>A comment, or the marks around a text that is taken as it is.</summary>
    [GeneratedRegex(@"<!--(?>[^-]+|-(?!->))*-->|<!\[CDATA\[|\]\]>", RegexOptions.CultureInvariant)]
    private static partial Regex Remark();

    /// <summary>A library of shapes is a list in JSON.</summary>
    [GeneratedRegex(@"""xml""\s{0,20}:\s{0,20}""[^""]*""", RegexOptions.CultureInvariant)]
    private static partial Regex Shape();
}

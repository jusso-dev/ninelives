using System.IO.Compression;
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
        if (text.Contains("%3Cmxfile", StringComparison.OrdinalIgnoreCase))
        {
            text = $"{text}\n{EncodedFile().Match(text) switch { { Success: true } file => Uri.UnescapeDataString(file.Value), _ => string.Empty }}";
        }

        if (!text.Contains("mxfile", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var result = new StringBuilder();
        var isComplete = true;
        var pages = 0;
        for (var page = Page().Match(text); page.Success; page = page.NextMatch())
        {
            if (++pages > MaxPages || result.Length >= MaxText)
            {
                isComplete = false;
                break;
            }

            var data = new byte[page.Groups["data"].Length];
            if (!Convert.TryFromBase64String(page.Groups["data"].Value, data, out var length))
            {
                isComplete = false;
                continue;
            }

            var (content, isWhole) = PngText.Unpack(new DeflateStream(new MemoryStream(data, 0, length, writable: false), CompressionMode.Decompress), MaxText - result.Length);
            var model = Uri.UnescapeDataString(Encoding.UTF8.GetString(content));

            // One that was cut off ends without an error
            isComplete &= isWhole && model.AsSpan().TrimEnd().EndsWith(">");
            result.Append(model).Append('\n');
        }

        return pages == 0 ? null : (result.ToString(), isComplete);
    }

    [GeneratedRegex(@"%3Cmxfile[^\s""'<>]*", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedFile();

    /// <summary>In an SVG picture, the diagram is the value of an attribute, so its brackets are written as names.</summary>
    [GeneratedRegex(@"(?:<|&lt;)diagram\b(?:[^<>&]|&(?!gt;)){0,1000}(?:>|&gt;)\s{0,100}(?<data>[A-Za-z0-9+/=\s]{16,})(?:<|&lt;)", RegexOptions.CultureInvariant)]
    private static partial Regex Page();
}

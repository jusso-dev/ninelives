using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// What mail programs put around an email when they save it, and files with several emails, as Thunderbird, Gmail and Unix
/// write them (RFC 4155).
/// </summary>
internal static partial class MailboxFile
{
    private const int MaxLines = 10;

    /// <summary>
    /// The place where the headers begin. In front of them can be a mark of the character set from an editor, the line of a
    /// mailbox file, which old mail servers also leave behind with a ">", and the length of the email, which Apple Mail writes.
    /// </summary>
    public static int StartOf(string raw, int start = 0)
    {
        for (var lines = 0; lines < MaxLines; lines++)
        {
            while (start < raw.Length && raw[start] is '\r' or '\n' or '\uFEFF')
            {
                start++;
            }

            if (string.CompareOrdinal(raw, start, "\u00EF\u00BB\u00BF", 0, 3) == 0)
            {
                start += 3;
                continue;
            }

            var end = raw.IndexOf('\n', start);
            if (end < 0 || !(IsSeparator(raw, start) || LengthIn(raw, start, end) is not null))
            {
                break;
            }

            start = end + 1;
        }

        return start;
    }

    /// <summary>Without the settings that Apple Mail writes behind an email. No program shows them.</summary>
    public static string WithoutSettings(string raw)
    {
        var end = raw.IndexOf('\n', StringComparison.Ordinal);
        return end > 0 && LengthIn(raw, 0, end) is { } length && end + 1 + length is var last && last < raw.Length && raw.AsSpan((int)last).TrimStart().StartsWith("<?xml", StringComparison.Ordinal)
            ? raw[..(int)last]
            : raw;
    }

    /// <summary>The emails in it, each as a file. Empty for a file with one or none, which is read as it is.</summary>
    public static IReadOnlyList<(int Start, int Length)> Split(ReadOnlySpan<byte> content)
    {
        const int probe = 64;
        var front = Encoding.Latin1.GetString(content[..Math.Min(content.Length, probe)]);
        var first = 0;
        while (first < front.Length && front[first] is '\r' or '\n' or '\u00EF' or '\u00BB' or '\u00BF')
        {
            first++;
        }

        if (string.CompareOrdinal(front, first, "From ", 0, 5) != 0)
        {
            return [];
        }

        var raw = Encoding.Latin1.GetString(content);
        var starts = NextEmail().Matches(raw, first).Select(m => m.Index).Prepend(first).ToList();
        return starts.Count < 2 ? [] : [.. starts.Select((start, i) => (start, (i + 1 < starts.Count ? starts[i + 1] : raw.Length) - start))];
    }

    private static bool IsSeparator(string raw, int start) =>
        string.CompareOrdinal(raw, start, "From ", 0, 5) == 0 || string.CompareOrdinal(raw, start, ">From ", 0, 6) == 0;

    private static long? LengthIn(string raw, int start, int end)
    {
        const int maxDigits = 9;
        var line = raw.AsSpan(start, end - start).Trim();
        return line.Length is > 0 and <= maxDigits && int.TryParse(line, NumberStyles.None, CultureInfo.InvariantCulture, out var length) ? length : null;
    }

    /// <summary>Behind an empty line and in front of a header. The same words in a text have no header behind them.</summary>
    [GeneratedRegex(@"(?<=\n\r?\n)From [^\r\n]{1,300}\r?\n(?=>?[!-9;-~]{1,80}:|>From )", RegexOptions.CultureInvariant)]
    private static partial Regex NextEmail();
}

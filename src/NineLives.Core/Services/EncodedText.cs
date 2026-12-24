using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Text">Everything that was hidden, one text per line.</param>
/// <param name="IsComplete">False when there was more than is decoded.</param>
internal sealed record HiddenText(string Text, bool IsComplete)
{
    /// <summary>True for text that would have been a web page or a redirect. Icons and settings are encoded as well.</summary>
    public bool HoldsPage => EncodedText.PageMarkup().IsMatch(Text);
}

/// <summary>
/// Finds text that a script hides from filters: in Base64, in percent, hexadecimal or Unicode escapes, or as character
/// codes. Nothing is executed, so text that a script computes in another way stays hidden.
/// </summary>
internal static partial class EncodedText
{
    private const int MaxLayers = 4;
    private const int MaxOutput = 4 * 1024 * 1024;
    private const int MinBase64Length = 16;
    private const int MinReadableRun = 8;
    private const int MaxLiteralLength = 1024 * 1024;

    /// <summary>Text can be encoded several times.</summary>
    public static HiddenText Decode(string text)
    {
        var all = new StringBuilder();
        var isComplete = true;
        for (var layer = 0; layer < MaxLayers && text.Length > 0 && all.Length < MaxOutput; layer++)
        {
            text = Concatenation().Replace(text, string.Empty);
            var decoded = new StringBuilder();
            DecodeBase64(text, decoded, ref isComplete);
            DecodeWrappedBase64(text, decoded, ref isComplete);
            DecodeEscapes(text, decoded);
            DecodeCharacterCodes(text, decoded);
            text = decoded.ToString();
            all.Append(text);
        }

        return new HiddenText(all.ToString(), isComplete && all.Length < MaxOutput);
    }

    private static bool IsBase64(char ch) => char.IsAsciiLetterOrDigit(ch) || ch is '+' or '/';

    private static void DecodeBase64(string text, StringBuilder decoded, ref bool isComplete)
    {
        for (var i = 0; i < text.Length && decoded.Length < MaxOutput; i++)
        {
            var start = i;
            while (i < text.Length && IsBase64(text[i]))
            {
                i++;
            }

            if (i - start >= MinBase64Length)
            {
                AddText(FromBase64(text.AsSpan(start, i - start), ref isComplete), decoded);
            }
        }
    }

    /// <summary>Browsers ignore line breaks and blanks in Base64. Here, only a whole literal in quotes is read that way.</summary>
    private static void DecodeWrappedBase64(string text, StringBuilder decoded, ref bool isComplete)
    {
        var compact = new StringBuilder();
        for (var i = 0; i < text.Length && decoded.Length < MaxOutput; i++)
        {
            if (text[i] is not ('"' or '\'' or '`' or ','))
            {
                continue;
            }

            compact.Clear();
            var hasBlanks = false;
            var end = i + 1;
            for (; end < text.Length && (IsBase64(text[end]) || text[end] is '=' or ' ' or '\t' or '\r' or '\n' or '\\'); end++)
            {
                hasBlanks |= !IsBase64(text[end]) && text[end] != '=';
                if (IsBase64(text[end]))
                {
                    compact.Append(text[end]);
                }
                else if (text[end] == '\\' && end + 1 < text.Length && text[end + 1] is 'n' or 'r' or 't')
                {
                    // An escaped line break, or a real one that continues the literal
                    end++;
                }
            }

            // A literal without blanks has been read already
            if (hasBlanks && compact.Length >= MinBase64Length && end < text.Length && text[end] is '"' or '\'' or '`')
            {
                AddText(FromBase64(compact.ToString(), ref isComplete), decoded);
            }

            i = Math.Max(i, end - 1);
        }
    }

    private static byte[] FromBase64(ReadOnlySpan<char> value, ref bool isComplete)
    {
        isComplete &= value.Length <= MaxOutput;
        var usable = value[..Math.Min(value.Length, MaxOutput)];
        usable = usable.Length % 4 == 1 ? usable[..^1] : usable;
        var padded = usable.ToString().PadRight((usable.Length + 3) / 4 * 4, '=');
        var bytes = new byte[padded.Length / 4 * 3];
        return Convert.TryFromBase64String(padded, bytes, out var written) ? bytes[..written] : [];
    }

    /// <summary>Leaves out pictures, fonts and long names that only look like Base64.</summary>
    private static void AddText(byte[] bytes, StringBuilder decoded)
    {
        if (bytes.Length == 0)
        {
            return;
        }

        // PowerShell takes encoded commands in UTF-16
        var zeros = 0;
        for (var i = 1; i < bytes.Length; i += 2)
        {
            zeros += bytes[i] == 0 ? 1 : 0;
        }

        var value = zeros > bytes.Length / 2 * 9 / 10 ? Encoding.Unicode.GetString(bytes, 0, bytes.Length / 2 * 2) : Encoding.UTF8.GetString(bytes);
        var strange = value.Count(ch => ch == '\uFFFD' || (char.IsControl(ch) && ch is not ('\r' or '\n' or '\t')));
        if (strange <= value.Length / 100)
        {
            decoded.Append(value).Append('\n');
        }
        else if (PageMarkup().IsMatch(value))
        {
            // Rubbish around a page does not stop a browser. A picture can contain such words, but not in a readable line.
            var run = 0;
            for (var i = 0; i <= value.Length; i++)
            {
                if (i < value.Length && !char.IsControl(value[i]) && value[i] != '\uFFFD')
                {
                    run++;
                    continue;
                }

                if (run >= MinReadableRun)
                {
                    decoded.Append(value, i - run, run).Append('\n');
                }

                run = 0;
            }
        }
    }

    private static void DecodeEscapes(string text, StringBuilder decoded)
    {
        var from = 0;
        foreach (var match in Escapes().EnumerateMatches(text))
        {
            if (match.Index < from || decoded.Length >= MaxOutput)
            {
                continue;
            }

            // The whole literal, because only a part of it may be escaped: "h\x74\x74\x70s://"
            var start = match.Index;
            while (start > from && match.Index - start < 200 && text[start - 1] is not ('"' or '\'' or '`' or '\n' or '('))
            {
                start--;
            }

            var end = match.Index + match.Length;
            while (end < text.Length && end - start < MaxLiteralLength && text[end] is not ('"' or '\'' or '`' or '\n'))
            {
                end++;
            }

            from = end;
            var literal = text[start..end];
            var letters = 0;
            var value = Escape().Replace(literal, m =>
            {
                var code = (char)int.Parse(m.Value.AsSpan(m.Value.Length - (m.Value[1] is 'u' ? 4 : 2)), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                letters += char.IsAsciiLetterOrDigit(code) ? 1 : 0;
                return code.ToString();
            });

            // Ordinary pages escape the brackets of markup in their data, and symbols in addresses. Nobody needs to escape letters.
            if (letters >= 4 || (literal.Contains('%') && value.Contains('<')))
            {
                decoded.Append(value).Append('\n');
            }
        }
    }

    private static void DecodeCharacterCodes(string text, StringBuilder decoded)
    {
        foreach (Match match in CharacterCodes().Matches(text))
        {
            if (decoded.Length >= MaxOutput)
            {
                return;
            }

            foreach (var code in match.Groups[1].Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (ushort.TryParse(code, NumberStyles.None, CultureInfo.InvariantCulture, out var value))
                {
                    decoded.Append((char)value);
                }
            }

            decoded.Append('\n');
        }
    }

    /// <summary>"a" + "b", which splits a text without hiding it from anyone but a filter.</summary>
    [GeneratedRegex(@"([""'`])\s*\+\s*\1", RegexOptions.CultureInvariant)]
    private static partial Regex Concatenation();

    [GeneratedRegex(@"<(?:form|input|iframe|script|meta|body|html)\b|\blocation\s*[.=]|\bdocument\s*\.", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    internal static partial Regex PageMarkup();

    [GeneratedRegex(@"(?:(?:%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4})[^""'`\\%\r\n]{0,40}){4}", RegexOptions.CultureInvariant)]
    private static partial Regex Escapes();

    [GeneratedRegex(@"%u[0-9A-Fa-f]{4}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}", RegexOptions.CultureInvariant)]
    private static partial Regex Escape();

    [GeneratedRegex(@"fromCharCode\s*\(([\d\s,]{8,400000})\)", RegexOptions.CultureInvariant)]
    private static partial Regex CharacterCodes();
}

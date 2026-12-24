using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Finds text that a script hides from filters: in Base64, in percent, hexadecimal or Unicode escapes, or as character
/// codes. Nothing is executed, so text that a script computes in another way stays hidden.
/// </summary>
internal static partial class EncodedText
{
    private const int MaxLayers = 4;
    private const int MaxOutput = 2 * 1024 * 1024;
    private const int MinBase64Length = 16;
    private const int Base64ProbeLength = 64;
    private const int MaxLiteralLength = 1024 * 1024;

    /// <summary>Everything that was hidden, one text per line. Text can be encoded several times.</summary>
    public static string Decode(string text)
    {
        var all = new StringBuilder();
        for (var layer = 0; layer < MaxLayers && text.Length > 0 && all.Length < MaxOutput; layer++)
        {
            var decoded = new StringBuilder();
            DecodeBase64(text, decoded);
            DecodeEscapes(text, decoded);
            DecodeCharacterCodes(text, decoded);
            text = decoded.ToString();
            all.Append(text);
        }

        return all.ToString();
    }

    /// <summary>True for text that would have been a web page or a redirect. Icons and settings are encoded as well.</summary>
    public static bool HoldsPage(string decoded) => PageMarkup().IsMatch(decoded);

    private static void DecodeBase64(string text, StringBuilder decoded)
    {
        for (var i = 0; i < text.Length && decoded.Length < MaxOutput; i++)
        {
            var start = i;
            while (i < text.Length && (char.IsAsciiLetterOrDigit(text[i]) || text[i] is '+' or '/'))
            {
                i++;
            }

            var length = i - start;
            if (length < MinBase64Length || AsText(FromBase64(text.AsSpan(start, Math.Min(length, Base64ProbeLength)))) is null)
            {
                continue;
            }

            if (AsText(FromBase64(text.AsSpan(start, Math.Min(length, MaxOutput)))) is { } value)
            {
                decoded.Append(value).Append('\n');
            }
        }
    }

    private static byte[] FromBase64(ReadOnlySpan<char> value)
    {
        var usable = value.Length % 4 == 1 ? value[..^1] : value;
        var padded = usable.ToString().PadRight((usable.Length + 3) / 4 * 4, '=');
        var bytes = new byte[padded.Length / 4 * 3];
        return Convert.TryFromBase64String(padded, bytes, out var written) ? bytes[..written] : [];
    }

    /// <summary>Returns null for anything but text, such as pictures and fonts, and long names that only look like Base64.</summary>
    private static string? AsText(byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return null;
        }

        // PowerShell takes encoded commands in UTF-16
        var zeros = 0;
        for (var i = 1; i < bytes.Length; i += 2)
        {
            zeros += bytes[i] == 0 ? 1 : 0;
        }

        var value = zeros > bytes.Length / 2 * 9 / 10 ? Encoding.Unicode.GetString(bytes, 0, bytes.Length / 2 * 2) : Encoding.UTF8.GetString(bytes);
        var strange = value.Count(ch => ch == '\uFFFD' || (char.IsControl(ch) && ch is not ('\r' or '\n' or '\t')));

        // The probe can end in the middle of a character
        return strange <= 1 + value.Length / 100 && value.Length > strange * 4 ? value : null;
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

    [GeneratedRegex(@"<(?:form|input|iframe|script|meta|body|html)\b|\blocation\s*[.=]|\bdocument\s*\.", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PageMarkup();

    [GeneratedRegex(@"(?:(?:%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4})[^""'`\\%\r\n]{0,40}){4}", RegexOptions.CultureInvariant)]
    private static partial Regex Escapes();

    [GeneratedRegex(@"%u[0-9A-Fa-f]{4}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}", RegexOptions.CultureInvariant)]
    private static partial Regex Escape();

    [GeneratedRegex(@"fromCharCode\s*\(([\d\s,]{8,400000})\)", RegexOptions.CultureInvariant)]
    private static partial Regex CharacterCodes();
}

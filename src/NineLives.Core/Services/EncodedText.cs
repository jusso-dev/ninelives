using System.Buffers;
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
    private const int MinBackwards = 24;

    private static readonly SearchValues<char> Base64Signs = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");

    /// <summary>Text can be encoded several times.</summary>
    public static HiddenText Decode(string text, Func<bool>? isOutOfTime = null)
    {
        var all = new StringBuilder();
        var isComplete = true;
        for (var layer = 0; text.Length > 0 && all.Length < MaxOutput; layer++)
        {
            if (isOutOfTime?.Invoke() is true)
            {
                isComplete = false;
                break;
            }

            var decoded = new StringBuilder();
            JoinPieces(text, decoded);
            text = Concatenation().Replace(text, string.Empty);
            DecodeBase64(text, decoded, ref isComplete, isOutOfTime);
            DecodeWrappedBase64(text, decoded, ref isComplete, isOutOfTime);
            DecodeEscapes(text, decoded);
            DecodeCharacterCodes(text, decoded);
            DecodeNumbers(text, decoded, ref isComplete, isOutOfTime);
            DecodeBackwards(text, decoded);
            text = decoded.ToString();
            if (layer == MaxLayers)
            {
                // Something is hidden even deeper
                isComplete &= text.Length == 0;
                break;
            }

            all.Append(text);
        }

        return new HiddenText(all.ToString(), isComplete && all.Length < MaxOutput);
    }

    /// <summary>
    /// Texts in pieces, as in "&lt;fo" + "rm" or in a list that is joined. Ordinary scripts put pages together, too, but from
    /// whole elements. The search begins at the signs between two pieces, because any text can have a quote in front.
    /// </summary>
    private static void JoinPieces(string text, StringBuilder decoded)
    {
        const int maxPiece = 4000;
        var joined = new StringBuilder();
        var (start, end) = (0, 0);
        void EndChain(char quote)
        {
            if (joined.Length == 0)
            {
                return;
            }

            var last = text.AsSpan(end, Math.Min(maxPiece, text.Length - end));
            last = last.IndexOf(quote) is var closing and >= 0 ? last[..closing] : last;
            joined.Append(last);
            var value = joined.ToString();
            if (decoded.Length < MaxOutput && PageMarkup().IsMatch(value) && !PageMarkup().IsMatch(text[start..(end + last.Length)]))
            {
                decoded.Append(value).Append('\n');
            }

            joined.Clear();
        }

        var previous = '\0';
        foreach (Match join in Concatenation().Matches(text))
        {
            var quote = join.Value[0];
            var piece = text.AsSpan(end, join.Index - end);
            if (quote == previous && joined.Length > 0 && piece.Length <= maxPiece && !piece.ContainsAny(quote, '\n'))
            {
                joined.Append(piece);
            }
            else
            {
                EndChain(previous);
                var front = text.AsSpan(Math.Max(end, join.Index - maxPiece), Math.Min(maxPiece, join.Index - end));
                front = front[(front.LastIndexOf(quote) + 1)..];
                start = join.Index - front.Length;

                // Never empty, so that a chain can be told from none
                joined.Append(' ').Append(front);
            }

            (previous, end) = (quote, join.Index + join.Length);
        }

        EndChain(previous);

        var from = 0;
        foreach (Match join in JoinedList().Matches(text))
        {
            var list = text.AsSpan(from, join.Index - from);
            list = list[(list.LastIndexOf('[') + 1)..];
            from = join.Index + join.Length;
            if (decoded.Length < MaxOutput && !list.IsEmpty)
            {
                // In quotes, so that the next layer reads it like any other text
                decoded.Append('"').Append(ListSeparator().Replace(list.ToString(), string.Empty).Trim(' ', '\r', '\n', '\t', '"', '\'', '`')).Append("\"\n");
            }
        }
    }

    /// <summary>
    /// A page as a list of numbers. Often one is added to each of them or combined with it, which the first sign of the page
    /// gives away.
    /// </summary>
    private static void DecodeNumbers(string text, StringBuilder decoded, ref bool isComplete, Func<bool>? isOutOfTime)
    {
        const string firstSigns = "<dvfwl(!\n ";
        const int probeLength = 400;
        foreach (Match list in NumberList().Matches(text))
        {
            if (isOutOfTime?.Invoke() is true)
            {
                isComplete = false;
                return;
            }
            var isHex = list.Value.Contains('x', StringComparison.OrdinalIgnoreCase);
            var numbers = new List<int>();
            foreach (var number in list.Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                var isHexNumber = isHex && number.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
                if (int.TryParse(isHexNumber ? number[2..] : number, isHexNumber ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out var value))
                {
                    numbers.Add(value);
                }
            }

            if (numbers.Count == 0 || decoded.Length >= MaxOutput)
            {
                continue;
            }

            string Read(int count, Func<int, int> change) => string.Concat(numbers.Take(count).Select(n => change(n) is >= 0 and < 0xD800 and var ch ? (char)ch : '\uFFFD'));
            foreach (var change in firstSigns.SelectMany(sign => new Func<int, int>[] { n => n - (numbers[0] - sign), n => n ^ (numbers[0] ^ sign) }).Prepend(n => n))
            {
                if (PageMarkup().IsMatch(Read(probeLength, change)))
                {
                    decoded.Append(Read(int.MaxValue, change)).Append('\n');
                    break;
                }
            }
        }

        // Linear O(N) scan for standalone hex runs (130..2,000,000 hex digits bounded by non-base64 chars).
        // Avoids regex backtracking on multi-megabyte uniform runs such as 4 MB of 'A' characters.
        const int minHexLength = 130;
        const int maxHexLength = 2_000_000;
        const int checkStride = 4096;
        var span = text.AsSpan();
        var idx = 0;
        var nextCheck = checkStride;
        while (idx < span.Length && decoded.Length < MaxOutput)
        {
            if (idx >= nextCheck)
            {
                nextCheck = idx + checkStride;
                if (isOutOfTime?.Invoke() is true)
                {
                    isComplete = false;
                    return;
                }
            }

            if (!IsBase64(span[idx]))
            {
                idx++;
                continue;
            }

            var runStart = idx;
            var allHex = true;
            while (idx < span.Length && IsBase64(span[idx]))
            {
                if (allHex && !char.IsAsciiHexDigit(span[idx]))
                {
                    allHex = false;
                }

                idx++;
            }

            var runLen = idx - runStart;
            if (allHex && runLen is >= minHexLength and <= maxHexLength)
            {
                if (isOutOfTime?.Invoke() is true)
                {
                    isComplete = false;
                    return;
                }

                var value = Encoding.UTF8.GetString(Convert.FromHexString(span.Slice(runStart, runLen / 2 * 2)));
                if (decoded.Length < MaxOutput && PageMarkup().IsMatch(value))
                {
                    decoded.Append(value).Append('\n');
                }
            }
        }
    }

    /// <summary>Texts that a script turns around.</summary>
    private static void DecodeBackwards(string text, StringBuilder decoded)
    {
        if (!Turns().IsMatch(text))
        {
            return;
        }

        // Between two quotes can also be what is outside of a text, which does no harm
        foreach (var quote in "'\"`")
        {
            for (var start = text.IndexOf(quote); start >= 0;)
            {
                var end = text.IndexOf(quote, start + 1);
                while (end > 0 && text[end - 1] == '\\')
                {
                    end = text.IndexOf(quote, end + 1);
                }

                if (end < 0)
                {
                    break;
                }

                var literal = text.AsSpan(start + 1, end - start - 1);
                if (literal.Length >= MinBackwards && decoded.Length < MaxOutput)
                {
                    var value = literal.ToArray();
                    Array.Reverse(value);
                    if (!value.AsSpan().ContainsAnyExcept(Base64Signs) || PageMarkup().IsMatch(value))
                    {
                        decoded.Append('"').Append(value).Append("\"\n");
                    }
                }

                start = end;
            }
        }
    }

    private static bool IsBase64(char ch) => char.IsAsciiLetterOrDigit(ch) || ch is '+' or '/';

    private static void DecodeBase64(string text, StringBuilder decoded, ref bool isComplete, Func<bool>? isOutOfTime)
    {
        const int checkStride = 4096;
        var nextCheck = checkStride;
        for (var i = 0; i < text.Length && decoded.Length < MaxOutput; i++)
        {
            if (i >= nextCheck)
            {
                nextCheck = i + checkStride;
                if (isOutOfTime?.Invoke() is true)
                {
                    isComplete = false;
                    return;
                }
            }

            var start = i;
            while (i < text.Length && IsBase64(text[i]))
            {
                i++;
            }

            if (i - start >= MinBase64Length)
            {
                if (isOutOfTime?.Invoke() is true)
                {
                    isComplete = false;
                    return;
                }

                AddText(FromBase64(text.AsSpan(start, i - start), ref isComplete), decoded);
            }
        }
    }

    /// <summary>Browsers ignore line breaks and blanks in Base64. Here, only a whole literal in quotes is read that way.</summary>
    private static void DecodeWrappedBase64(string text, StringBuilder decoded, ref bool isComplete, Func<bool>? isOutOfTime)
    {
        const int checkStride = 4096;
        var nextCheck = checkStride;
        var compact = new StringBuilder();
        for (var i = 0; i < text.Length && decoded.Length < MaxOutput; i++)
        {
            if (i >= nextCheck)
            {
                nextCheck = i + checkStride;
                if (isOutOfTime?.Invoke() is true)
                {
                    isComplete = false;
                    return;
                }
            }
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
        var strange = 0;
        foreach (var ch in value)
        {
            if (ch == '\uFFFD' || (char.IsControl(ch) && ch is not ('\r' or '\n' or '\t')))
            {
                strange++;
            }
        }

        if (strange <= value.Length / 100)
        {
            decoded.Append(value).Append('\n');
        }
        else if (strange < value.Length && PageMarkup().IsMatch(value))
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
                var number = m.Value.TrimStart('\\', '%', 'u', 'x', '{').TrimEnd('}');
                var code = m.Value[0] == '\\' && char.IsAsciiDigit(m.Value[1]) ? Convert.ToInt32(number, 8) : int.Parse(number, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                letters += code < 128 && char.IsAsciiLetterOrDigit((char)code) ? 1 : 0;
                return code < 0x10000 ? ((char)code).ToString() : Rune.IsValid(code) ? new Rune(code).ToString() : string.Empty;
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
                var isHex = code.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
                if (ushort.TryParse(isHex ? code[2..] : code, isHex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out var value))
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

    [GeneratedRegex(@"(?:(?:%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}|\\[0-3]?[0-7]{2})[^""'`\\%\r\n]{0,40}){4}", RegexOptions.CultureInvariant)]
    private static partial Regex Escapes();

    [GeneratedRegex(@"%u[0-9A-Fa-f]{4}|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\}|\\x[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}|\\[0-3]?[0-7]{2}", RegexOptions.CultureInvariant)]
    private static partial Regex Escape();

    [GeneratedRegex(@"from(?:CharCode|CodePoint)\s*\(([\dxXa-fA-F\s,]{8,400000})\)", RegexOptions.CultureInvariant)]
    private static partial Regex CharacterCodes();

    /// <summary>The end of a list that becomes one text.</summary>
    [GeneratedRegex(@"\]\s{0,20}\.\s{0,20}join\s{0,20}\(\s{0,20}(?:''|""""|``)\s{0,20}\)", RegexOptions.CultureInvariant)]
    private static partial Regex JoinedList();

    [GeneratedRegex(@"['""`]\s*,\s*['""`]", RegexOptions.CultureInvariant)]
    private static partial Regex ListSeparator();

    [GeneratedRegex(@"\b(?:0[xX][0-9A-Fa-f]{1,4}|[0-9]{1,5})(?:\s{0,20},\s{0,20}(?:0[xX][0-9A-Fa-f]{1,4}|[0-9]{1,5})){30,400000}", RegexOptions.CultureInvariant)]
    private static partial Regex NumberList();

    [GeneratedRegex(@"\.\s*reverse\s*\(|\[\s*[""']reverse[""']\s*\]|StrReverse", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Turns();
}

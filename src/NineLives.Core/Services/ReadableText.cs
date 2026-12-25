using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads a text as a person does. Senders write "Microsoft" with something invisible in the middle, with letters from the
/// alphabets for formulas or with a space behind each one, so that a filter does not find it.
/// </summary>
internal static partial class ReadableText
{
    private const string Letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    // Each symbol in front of what it stands for
    private static readonly FrozenDictionary<int, char> Symbols = Pairs(
        "\u2102C\u210Ag\u210BH\u210CH\u210DH\u210Eh\u2110I\u2111I\u2112L\u2113l\u2115N\u2119P\u211AQ\u211BR\u211CR\u211DR\u2124Z\u2128Z\u212CB\u212DC\u212Fe\u2130E\u2131F\u2133M\u2134o\u2139i\u2145D\u2146d\u2147e\u2148i\u2149j" +
        "\u1D2CA\u1D2EB\u1D30D\u1D31E\u1D33G\u1D34H\u1D35I\u1D36J\u1D37K\u1D38L\u1D39M\u1D3AN\u1D3CO\u1D3EP\u1D3FR\u1D40T\u1D41U\u2C7DV\u1D42W" +
        "\u1D43a\u1D47b\u1D9Cc\u1D48d\u1D49e\u1DA0f\u1D4Dg\u02B0h\u2071i\u02B2j\u1D4Fk\u02E1l\u1D50m\u207Fn\u1D52o\u1D56p\u02B3r\u02E2s\u1D57t\u1D58u\u1D5Bv\u02B7w\u02E3x\u02B8y\u1DBBz");

    private static readonly FrozenDictionary<int, char> SmallCapitals = Pairs(
        "\u1D00a\u0299b\u1D04c\u1D05d\u1D07e\uA730f\u0262g\u029Ch\u026Ai\u1D0Aj\u1D0Bk\u029Fl\u1D0Dm\u0274n\u1D0Fo\u1D18p\u01EBq\u0280r\uA731s\u1D1Bt\u1D1Cu\u1D20v\u1D21w\u028Fy\u1D22z");

    /// <summary>The ordinary letter or digit for a wide one, one in a circle and the like, which browsers accept in addresses.</summary>
    public static char? PlainLetter(int value) => value switch
    {
        >= 0xFF01 and <= 0xFF5E => (char)(value - 0xFEE0),
        >= 0x24B6 and <= 0x24E9 => Letters[value - 0x24B6],

        // Each of these alphabets has the capitals first
        >= 0x1D400 and <= 0x1D6A3 => Letters[(value - 0x1D400) % Letters.Length],
        >= 0x1D7CE and <= 0x1D7FF => (char)('0' + (value - 0x1D7CE) % 10),
        >= 0x1F130 and <= 0x1F149 => Letters[value - 0x1F130],
        _ => Symbols.TryGetValue(value, out var letter) ? letter : null
    };

    /// <summary>Mail programs break the lines of a plain text at some 70 letters, in the middle of a sentence.</summary>
    public static string Unwrapped(string text) => WrappedLine().Replace(text, " ");

    [GeneratedRegex(@"(?<=[^\r\n]{50}[\w,;:]) ?\r?\n(?=[\w(""'])", RegexOptions.CultureInvariant)]
    private static partial Regex WrappedLine();

    public static string Of(string text)
    {
        if (!Ascii.IsValid(text))
        {
            var plain = new StringBuilder(text.Length);
            foreach (var rune in text.EnumerateRunes())
            {
                _ = rune.Value switch
                {
                    // In front of a text that is written from right to left
                    0x202E => plain.Append('\u202E'),
                    0x202C => plain.Append('\u202C'),
                    0x115F or 0x1160 or 0x3164 or 0xFFA0 => plain,
                    >= 0x1F110 and <= 0x1F129 => plain.Append(Letters[rune.Value - 0x1F110]),
                    >= 0x249C and <= 0x24B5 => plain.Append(Letters[rune.Value - 0x249C + 26]),
                    >= 0x1F150 and <= 0x1F169 => plain.Append(Letters[rune.Value - 0x1F150]),
                    >= 0x1F170 and <= 0x1F189 => plain.Append(Letters[rune.Value - 0x1F170]),
                    _ => PlainLetter(rune.Value) is { } letter || SmallCapitals.TryGetValue(rune.Value, out letter) ? plain.Append(letter)
                        : Rune.GetUnicodeCategory(rune) switch
                        {
                            UnicodeCategory.Format or UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark => plain,
                            UnicodeCategory.SpaceSeparator => plain.Append(' '),
                            _ => plain.Append(rune.ToString())
                        }
                };
            }

            text = InOrder(plain.ToString());
        }

        return SpacedOut().Replace(text, m => string.Concat(m.Value.Where(char.IsLetterOrDigit)));
    }

    /// <summary>One character turns the direction of what follows, so that "tfosorciM" shows as "Microsoft".</summary>
    public static string InOrder(string text) => text.Contains('\u202E') ? Reversed().Replace(text, m => string.Concat(m.Groups[1].Value.Reverse())) : text;

    private static FrozenDictionary<int, char> Pairs(string pairs) =>
        Enumerable.Range(0, pairs.Length / 2).ToFrozenDictionary(i => (int)pairs[2 * i], i => pairs[2 * i + 1]);

    /// <summary>Not beyond the name, because the address behind it is written in the usual order.</summary>
    [GeneratedRegex(@"\u202E([^\u202C\u202E""<>]*)\u202C?", RegexOptions.CultureInvariant)]
    private static partial Regex Reversed();

    /// <summary>"M i c r o s o f t" and "P-a-y-P-a-l". Two spaces are between words.</summary>
    [GeneratedRegex(@"(?<![\p{L}\p{N}])\p{L}(?:[ ._\-\u00B7*][\p{L}\p{N}](?![\p{L}\p{N}])){4,}", RegexOptions.CultureInvariant)]
    private static partial Regex SpacedOut();
}

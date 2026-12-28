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

    /// <summary>What Windows has from 0x80 on, where other character sets have nothing that shows.</summary>
    public const string WindowsLetters = "\u20AC\uFFFD\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\uFFFD\u017D\uFFFD\uFFFD\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\uFFFD\u017E\u0178";

    // For each accent, the letters that it goes on, and what becomes of them. The runtime has no data for this here.
    private static readonly FrozenDictionary<char, string> Accented = new Dictionary<char, string>
    {
        ['\u0301'] = "A\u00C1C\u0106E\u00C9G\u01F4I\u00CDL\u0139N\u0143O\u00D3R\u0154S\u015AU\u00DAY\u00DDZ\u0179a\u00E1c\u0107e\u00E9g\u01F5i\u00EDl\u013An\u0144o\u00F3r\u0155s\u015Bu\u00FAy\u00FDz\u017A",
        ['\u0300'] = "A\u00C0E\u00C8I\u00CCN\u01F8O\u00D2U\u00D9a\u00E0e\u00E8i\u00ECn\u01F9o\u00F2u\u00F9",
        ['\u0302'] = "A\u00C2C\u0108E\u00CAG\u011CH\u0124I\u00CEJ\u0134O\u00D4S\u015CU\u00DBW\u0174Y\u0176a\u00E2c\u0109e\u00EAg\u011Dh\u0125i\u00EEj\u0135o\u00F4s\u015Du\u00FBw\u0175y\u0177",
        ['\u0308'] = "A\u00C4E\u00CBI\u00CFO\u00D6U\u00DCY\u0178a\u00E4e\u00EBi\u00EFo\u00F6u\u00FCy\u00FF",
        ['\u0303'] = "A\u00C3I\u0128N\u00D1O\u00D5U\u0168a\u00E3i\u0129n\u00F1o\u00F5u\u0169",
        ['\u0327'] = "C\u00C7E\u0228G\u0122K\u0136L\u013BN\u0145R\u0156S\u015ET\u0162c\u00E7e\u0229g\u0123k\u0137l\u013Cn\u0146r\u0157s\u015Ft\u0163",
        ['\u030C'] = "A\u01CDC\u010CD\u010EE\u011AG\u01E6H\u021EI\u01CFK\u01E8L\u013DN\u0147O\u01D1R\u0158S\u0160T\u0164U\u01D3Z\u017Da\u01CEc\u010Dd\u010Fe\u011Bg\u01E7h\u021Fi\u01D0j\u01F0k\u01E9l\u013En\u0148o\u01D2r\u0159s\u0161t\u0165u\u01D4z\u017E",
        ['\u030A'] = "A\u00C5U\u016Ea\u00E5u\u016F",
        ['\u0304'] = "A\u0100E\u0112I\u012AO\u014CU\u016AY\u0232a\u0101e\u0113i\u012Bo\u014Du\u016By\u0233",
        ['\u0328'] = "A\u0104E\u0118I\u012EO\u01EAU\u0172a\u0105e\u0119i\u012Fo\u01EBu\u0173",
        ['\u0306'] = "A\u0102E\u0114G\u011EI\u012CO\u014EU\u016Ca\u0103e\u0115g\u011Fi\u012Do\u014Fu\u016D",
        ['\u0307'] = "A\u0226C\u010AE\u0116G\u0120I\u0130O\u022EZ\u017Ba\u0227c\u010Be\u0117g\u0121o\u022Fz\u017C",
        ['\u0326'] = "S\u0218T\u021As\u0219t\u021B",
        ['\u030B'] = "O\u0150U\u0170o\u0151u\u0171"
    }.ToFrozenDictionary();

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

    /// <summary>The letter with this accent, or null when no language has it.</summary>
    public static char? WithAccent(char letter, char accent)
    {
        var pairs = Accented.GetValueOrDefault(accent, string.Empty);
        for (var i = 0; i < pairs.Length; i += 2)
        {
            if (pairs[i] == letter)
            {
                return pairs[i + 1];
            }
        }

        return null;
    }

    /// <summary>Puts together the letters and accents that some programs write one behind the other.</summary>
    public static string Composed(string text)
    {
        if (!text.AsSpan().ContainsAnyInRange('\u0300', '\u036F'))
        {
            return text;
        }

        var composed = new StringBuilder(text.Length);
        foreach (var letter in text)
        {
            if (composed.Length > 0 && WithAccent(composed[^1], letter) is { } accented)
            {
                composed[^1] = accented;
            }
            else
            {
                composed.Append(letter);
            }
        }

        return composed.ToString();
    }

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

                    // Text that says it is in an older character set is nearly always in the one of Windows
                    >= 0x80 and <= 0x9F => plain.Append(WindowsLetters[rune.Value - 0x80]),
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

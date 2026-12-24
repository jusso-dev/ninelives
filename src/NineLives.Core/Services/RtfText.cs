using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the rich text body of an Outlook message. Outlook often keeps the HTML of an email only here, wrapped in RTF
/// commands (MS-OXRTFEX) and compressed (MS-OXRTFCP).
/// </summary>
internal static class RtfText
{
    /// <summary>A text that is this long was cut off.</summary>
    public const int MaxOutput = 8 * 1024 * 1024;
    private const int DictionarySize = 4096;
    private const uint Compressed = 0x75465A4C;
    private const uint Uncompressed = 0x414C454D;

    private const string InitialDictionary =
        "{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier" +
        "{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";

    // Groups that describe the document instead of showing text
    private static readonly HashSet<string> Hidden = new(StringComparer.Ordinal) { "fonttbl", "colortbl", "stylesheet", "info", "pict", "generator" };

    public static string Decompress(ReadOnlySpan<byte> data)
    {
        const int headerSize = 16;
        if (data.Length < headerSize)
        {
            return string.Empty;
        }

        var kind = BinaryPrimitives.ReadUInt32LittleEndian(data[8..]);
        data = data[headerSize..];
        if (kind != Compressed)
        {
            return kind == Uncompressed ? Encoding.Latin1.GetString(data) : string.Empty;
        }

        var dictionary = new byte[DictionarySize];
        var end = Encoding.ASCII.GetBytes(InitialDictionary, dictionary);
        var output = new MemoryStream();
        void Write(byte value)
        {
            output.WriteByte(value);
            dictionary[end] = value;
            end = (end + 1) % DictionarySize;
        }

        for (var i = 0; i < data.Length && output.Length < MaxOutput;)
        {
            var control = data[i++];
            for (var bit = 0; bit < 8 && i < data.Length; bit++)
            {
                if ((control & (1 << bit)) == 0)
                {
                    Write(data[i++]);
                    continue;
                }

                if (i + 1 >= data.Length)
                {
                    return Encoding.Latin1.GetString(output.ToArray());
                }

                var reference = (data[i] << 8) | data[i + 1];
                i += 2;
                var offset = reference >> 4;
                if (offset == end)
                {
                    return Encoding.Latin1.GetString(output.ToArray());
                }

                for (var n = (reference & 0xF) + 2; n > 0; n--)
                {
                    Write(dictionary[offset]);
                    offset = (offset + 1) % DictionarySize;
                }
            }
        }

        return Encoding.Latin1.GetString(output.ToArray());
    }

    /// <summary>Returns the original HTML when the text was made from HTML, and otherwise the visible text.</summary>
    public static (string Text, bool IsHtml) Read(string rtf)
    {
        var text = new StringBuilder();
        var hiddenGroups = new Stack<bool>([false]);
        // Between \htmlrtf and \htmlrtf0 is what only a reader of RTF needs
        var onlyForRtf = false;
        var replacementsToSkip = 0;

        // Outlook only looks for the command that says so among the first ones, in the outermost group
        const int maxCommandsInFront = 10;
        var commands = 0;
        var isHtml = false;

        void Show(string value)
        {
            if (replacementsToSkip > 0)
            {
                replacementsToSkip--;
            }
            else if (!hiddenGroups.Peek() && !onlyForRtf)
            {
                text.Append(value);
            }
        }

        for (var i = 0; i < rtf.Length; i++)
        {
            var ch = rtf[i];
            if (ch == '{')
            {
                hiddenGroups.Push(hiddenGroups.Peek());
                commands++;
            }
            else if (ch == '}')
            {
                if (hiddenGroups.Count > 1)
                {
                    hiddenGroups.Pop();
                }
            }
            else if (ch != '\\' || i + 1 >= rtf.Length)
            {
                if (ch is not ('\r' or '\n' or '\\'))
                {
                    Show(ch.ToString());
                }
            }
            else if (!char.IsAsciiLetter(rtf[++i]))
            {
                if (rtf[i] == '\'' && i + 2 < rtf.Length && byte.TryParse(rtf.AsSpan(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code))
                {
                    Show(EmailParser.EncodingOf("windows-1252").GetString([code]));
                    i += 2;
                }
                else if (rtf[i] == '*')
                {
                    // An optional group is skipped unless it holds HTML
                    var holdsHtml = isHtml && string.CompareOrdinal(rtf, i + 1, "\\htmltag", 0, 8) == 0;
                    hiddenGroups.Pop();
                    hiddenGroups.Push(!holdsHtml);
                }
                else
                {
                    Show(rtf[i] == '~' ? " " : rtf[i] is '-' or '_' ? string.Empty : rtf[i].ToString());
                }
            }
            else
            {
                var start = i;
                while (i < rtf.Length && char.IsAsciiLetter(rtf[i]))
                {
                    i++;
                }

                var word = rtf[start..i];
                var numberStart = i;
                while (i < rtf.Length && (char.IsAsciiDigit(rtf[i]) || (rtf[i] == '-' && i == numberStart)))
                {
                    i++;
                }

                var hasNumber = int.TryParse(rtf.AsSpan(numberStart, i - numberStart), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number);
                // One space after a command belongs to the command
                i -= i < rtf.Length && rtf[i] == ' ' ? 0 : 1;
                commands++;

                switch (word)
                {
                    case "par" or "line":
                        Show("\n");
                        break;
                    case "tab":
                        Show("\t");
                        break;
                    case "htmlrtf":
                        onlyForRtf = !hasNumber || number != 0;
                        break;
                    case "fromhtml" when number == 1 && commands <= maxCommandsInFront && hiddenGroups.Count == 2:
                        isHtml = true;
                        break;
                    case "u" when hasNumber:
                        Show(((char)(ushort)number).ToString());
                        replacementsToSkip = 1;
                        break;
                    case var _ when Hidden.Contains(word):
                        hiddenGroups.Pop();
                        hiddenGroups.Push(true);
                        break;
                }
            }
        }

        return (text.ToString(), isHtml);
    }
}

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Undoes the simple ways in which scripts break up words, so that a search does not find them: signs that the command
/// line ignores, variables that hold a part of a word, texts that are joined and characters given as numbers. Nothing is
/// executed, so what a script computes in another way stays as it is.
/// </summary>
internal static partial class ScriptText
{
    private const int MaxOutput = 4 * 1024 * 1024;

    // The command line cuts lines off here as well
    private const int MaxLine = 8191;
    private const int MaxVariables = 2000;

    /// <summary>Returns nothing when there was nothing to undo.</summary>
    public static string Plain(string text, bool isBatch, bool isPowerShell)
    {
        var plain = isBatch ? ReadBatch(text) : JoinTexts(isPowerShell ? text.Replace("`", string.Empty, StringComparison.Ordinal) : text);
        return plain.Length == text.Length && plain == text ? string.Empty : plain;
    }

    /// <summary>Replaces the variables line by line, because their values change on the way.</summary>
    private static string ReadBatch(string text)
    {
        // Attackers pick letters out of variables that every computer has
        var variables = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["ComSpec"] = @"C:\Windows\system32\cmd.exe",
            ["SystemRoot"] = @"C:\Windows",
            ["windir"] = @"C:\Windows",
            ["SystemDrive"] = "C:",
            ["OS"] = "Windows_NT",
            ["PUBLIC"] = @"C:\Users\Public",
            ["ProgramData"] = @"C:\ProgramData",
            ["ALLUSERSPROFILE"] = @"C:\ProgramData",
            ["ProgramFiles"] = @"C:\Program Files",
            ["PATHEXT"] = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"
        };
        var output = new StringBuilder();
        foreach (var line in Continuation().Replace(text, string.Empty).Split('\n'))
        {
            var plain = Expand(line, variables).Replace("^", string.Empty, StringComparison.Ordinal);
            foreach (Match assignment in Assignment().Matches(plain))
            {
                if (variables.Count < MaxVariables)
                {
                    var value = assignment.Groups["value"].Value;
                    variables[assignment.Groups["name"].Value.Trim()] = assignment.Groups["quote"].Success ? value.TrimEnd('"', ' ') : value;
                }
            }

            output.Append(plain).Append('\n');
            if (output.Length > MaxOutput)
            {
                break;
            }
        }

        return output.ToString(0, output.Length - 1);
    }

    private static string Expand(string line, Dictionary<string, string> variables)
    {
        if (!line.Contains('%', StringComparison.Ordinal) && !line.Contains('!', StringComparison.Ordinal))
        {
            return line;
        }

        var expanded = new StringBuilder();
        var from = 0;
        foreach (Match use in Variable().Matches(line))
        {
            // Unknown ones stay, so that a reader sees that something is there
            if (use.Index < from || expanded.Length > MaxLine || !variables.TryGetValue(use.Groups["name"].Value, out var value))
            {
                continue;
            }

            if (use.Groups["start"].Success)
            {
                var start = Position(use.Groups["start"].Value, value.Length);
                var length = use.Groups["length"].Success && int.TryParse(use.Groups["length"].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var given)
                    ? given < 0 ? Math.Max(0, value.Length + given - start) : given
                    : value.Length;
                value = value.Substring(start, Math.Min(length, value.Length - start));
            }
            else if (use.Groups["old"].Success)
            {
                value = value.Replace(use.Groups["old"].Value, use.Groups["new"].Value, StringComparison.OrdinalIgnoreCase);
            }

            expanded.Append(line, from, use.Index - from).Append(value);
            from = use.Index + use.Length;
        }

        expanded.Append(line, from, line.Length - from);
        return expanded.Length > MaxLine && line.Length <= MaxLine ? expanded.ToString(0, MaxLine) : expanded.ToString();
    }

    private static int Position(string number, int length) =>
        int.TryParse(number, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var at) ? Math.Clamp(at < 0 ? length + at : at, 0, length) : 0;

    /// <summary>"a" + "b" and "a" &amp; "b", characters given as numbers, "{1}{0}" -f 'b','a' and texts written backwards.</summary>
    private static string JoinTexts(string text)
    {
        text = CharacterNumber().Replace(text, match =>
        {
            var number = match.Groups["hex"].Success ? int.Parse(match.Groups["hex"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) : int.Parse(match.Groups["number"].Value, CultureInfo.InvariantCulture);
            return number is >= ' ' and < 0xD800 and not '"' and not '\'' ? $"\"{(char)number}\"" : match.Value;
        });
        text = Backwards().Replace(text, match => $"\"{string.Concat(match.Groups[1].Value.Reverse())}\"");
        text = Join().Replace(text, string.Empty);
        return Format().Replace(text, match =>
        {
            var values = Quoted().Matches(match.Groups["values"].Value).Select(v => v.Groups[1].Success ? v.Groups[1].Value : v.Groups[2].Value).ToList();
            return $"\"{Placeholder().Replace(match.Groups["format"].Value, p => int.Parse(p.Groups[1].Value, CultureInfo.InvariantCulture) is var index && index < values.Count ? values[index] : p.Value)}\"";
        });
    }

    [GeneratedRegex(@"\^\r?\n", RegexOptions.CultureInvariant)]
    private static partial Regex Continuation();

    [GeneratedRegex(@"(?:^|[&|(@])\s*set\s+(?<quote>"")?(?<name>[^=""&|\r\n/]{1,100})=(?<value>[^\r\n&|]*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Assignment();

    [GeneratedRegex(@"(?<sign>[%!])(?<name>[^%!:=\r\n]{1,100})(?::~(?<start>-?\d{1,5})(?:,(?<length>-?\d{1,5}))?|:(?<old>[^%!=\r\n]{1,100})=(?<new>[^%!\r\n]{0,100}))?\k<sign>", RegexOptions.CultureInvariant)]
    private static partial Regex Variable();

    /// <summary>Chr(104) in VBScript, [char]104 and [char]0x68 in PowerShell.</summary>
    [GeneratedRegex(@"\bchrw?\$?\(\s*(?:&h(?<hex>[0-9a-f]{1,4})|(?<number>\d{1,5}))\s*\)|\(?\[char\]\s*(?:0x(?<hex>[0-9a-f]{1,4})|(?<number>\d{1,5}))\b\)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CharacterNumber();

    [GeneratedRegex(@"\bStrReverse\(\s*""([^""\r\n]{1,2000})""\s*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Backwards();

    [GeneratedRegex(@"[""'][ \t]*[+&][ \t]*(?:_[ \t]*\r?\n[ \t]*)?[""']", RegexOptions.CultureInvariant)]
    private static partial Regex Join();

    [GeneratedRegex(@"[""'](?<format>(?:[^""'{}\r\n]{0,100}\{\d{1,2}\}){1,100}[^""'{}\r\n]{0,100})[""']\s*-f\s*(?<values>(?:[""'][^""'\r\n]{0,200}[""'][\s,]*){1,100})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Format();

    [GeneratedRegex(@"""([^""]*)""|'([^']*)'", RegexOptions.CultureInvariant)]
    private static partial Regex Quoted();

    [GeneratedRegex(@"\{(\d{1,2})\}", RegexOptions.CultureInvariant)]
    private static partial Regex Placeholder();
}

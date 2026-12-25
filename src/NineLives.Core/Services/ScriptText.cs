using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Text">The script with all of its words put together, or nothing when there was nothing to undo.</param>
/// <param name="Tidy">The script with what is usual in ordinary ones undone: long lines and whole words in variables.</param>
/// <param name="IsComplete">False when the script goes beyond the limits.</param>
internal sealed record PlainScript(string Text, string Tidy, bool IsComplete)
{
    public static readonly PlainScript None = new(string.Empty, string.Empty, true);
}

/// <summary>
/// Undoes the simple ways in which scripts break up words, so that a search does not find them: signs that the command
/// line ignores, variables that hold a part of a word, texts that are joined and characters given as numbers. Nothing is
/// executed, so what a script computes in another way stays as it is.
/// </summary>
internal static partial class ScriptText
{
    private const int MaxOutput = 4 * 1024 * 1024;

    // The command line has the same limit for a line and for a variable
    private const int MaxValue = 8191;
    private const int MaxVariables = 2000;

    // How many characters may be copied out of variables, most of which can be thrown away again
    private const int MaxWork = 32 * 1024 * 1024;

    /// <summary>Variables whose value differs from computer to computer. They stay as they are.</summary>
    private static readonly HashSet<string> Environment = new(StringComparer.OrdinalIgnoreCase)
    {
        "USERNAME", "USERPROFILE", "USERDOMAIN", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "PATH", "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "SESSIONNAME",
        "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "DATE", "TIME", "RANDOM", "CD", "ERRORLEVEL", "CMDCMDLINE", "ProgramFiles(x86)", "CommonProgramFiles", "PROMPT"
    };

    public static PlainScript Read(string text, bool isBatch, bool isPowerShell)
    {
        var isComplete = true;
        var plain = isBatch ? ReadBatch(text, onlyWholeWords: false, ref isComplete) : JoinTexts(text, isPowerShell, ref isComplete);
        if (plain == text)
        {
            return PlainScript.None with { IsComplete = isComplete };
        }

        var ignored = true;
        return new PlainScript(plain, isBatch ? ReadBatch(text, onlyWholeWords: true, ref ignored) : string.Empty, isComplete);
    }

    /// <summary>Replaces the variables line by line, because their values change on the way.</summary>
    private static string ReadBatch(string text, bool onlyWholeWords, ref bool isComplete)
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
        var workLeft = MaxWork;
        var line = new StringBuilder();
        foreach (var source in Continuation().Replace(text, string.Empty).Split('\n'))
        {
            line.Clear();
            Expand(source, variables, onlyWholeWords, line, ref workLeft);
            var plain = line.ToString();
            plain = onlyWholeWords ? plain : QuoteInWord().Replace(plain, string.Empty);
            if (Call().IsMatch(plain))
            {
                // This command reads its line a second time
                line.Clear();
                Expand(plain, variables, onlyWholeWords, line, ref workLeft);
                plain = line.ToString();
            }

            foreach (Match assignment in Assignment().Matches(plain))
            {
                var name = assignment.Groups["name"].Value.Trim();
                if (variables.Count >= MaxVariables && !variables.ContainsKey(name))
                {
                    isComplete = false;
                    continue;
                }

                var value = assignment.Groups["value"].Value;
                value = assignment.Groups["quote"].Success && value.LastIndexOf('"') is var quote and >= 0 ? value[..quote] : value;

                // The end of a group in brackets does not belong to the last command in it
                value = value.EndsWith(')') && value.Count(ch => ch == ')') > value.Count(ch => ch == '(') ? value[..^1] : value;
                variables[name] = value.Length > MaxValue ? value[..MaxValue] : value;
            }

            output.Append(plain).Append('\n');
            if (plain.Contains('!', StringComparison.Ordinal) && Assignment().IsMatch(plain))
            {
                // With exclamation marks, a line can use what it has set itself
                line.Clear();
                Expand(plain, variables, onlyWholeWords, line, ref workLeft);
                output.Append(line).Append('\n');
            }

            if (output.Length > MaxOutput || workLeft <= 0)
            {
                isComplete = false;
                break;
            }
        }

        return output.ToString(0, output.Length - 1);
    }

    /// <summary>Reads a line as the command line does: it replaces variables first, also those that do not exist, with nothing.</summary>
    private static void Expand(string line, Dictionary<string, string> variables, bool onlyWholeWords, StringBuilder output, ref int workLeft)
    {
        for (var at = 0; at < line.Length && workLeft > 0;)
        {
            var next = line.AsSpan(at).IndexOfAny('%', '!', '^');
            output.Append(line, at, next < 0 ? line.Length - at : next);
            if (next < 0)
            {
                return;
            }

            if (output.Length > MaxOutput)
            {
                // The caller takes this for the end of what may be spent
                workLeft = 0;
                return;
            }

            at += next;
            var sign = line[at];
            var following = at + 1 < line.Length ? line[at + 1] : '\0';
            if (sign == '^')
            {
                // It makes the next sign an ordinary one. In front of a letter, it does nothing at all.
                output.Append(onlyWholeWords && char.IsAsciiLetterOrDigit(following) ? "^" : string.Empty);
                at++;
            }
            else if (sign == '%' && following is '%' or '*' or (>= '0' and <= '9'))
            {
                output.Append(following == '%' ? "%" : line.Substring(at, 2));
                at += 2;
            }
            else if (sign == '%' && Argument().Match(line, at) is { Success: true } argument)
            {
                output.Append(argument.Value);
                at += argument.Length;
            }
            else if (line.IndexOf(sign, at + 1, Math.Min(MaxValue, line.Length - at - 1)) is var end && end < 0)
            {
                output.Append(sign);
                at++;
            }
            else
            {
                var use = line[(at + 1)..end];
                var value = Evaluate(use, variables, isDelayed: sign == '!', ref workLeft);
                var isWhole = (at == 0 || !IsWordSign(line[at - 1])) && (end + 1 >= line.Length || !IsWordSign(line[end + 1])) && !use.Contains(':', StringComparison.Ordinal);
                if (value is null || (onlyWholeWords && !isWhole))
                {
                    // The second sign can also be the first one of the next variable
                    output.Append(line, at, end - at);
                    at = end;
                    if (value is null && sign == '%' || onlyWholeWords)
                    {
                        output.Append(sign);
                        at++;
                    }
                }
                else
                {
                    output.Append(value);
                    at = end + 1;
                }
            }
        }
    }

    private static bool IsWordSign(char ch) => char.IsLetterOrDigit(ch) || ch is '%' or '!' or '^';

    /// <summary>Returns null for a variable whose value is not known here.</summary>
    private static string? Evaluate(string use, Dictionary<string, string> variables, bool isDelayed, ref int workLeft)
    {
        var name = use.Split(':', 2)[0];
        if (!variables.TryGetValue(name, out var value))
        {
            // An exclamation mark is only special when the script asks for it
            return isDelayed || Environment.Contains(name) ? null : string.Empty;
        }

        workLeft -= value.Length + 1;
        if (name.Length == use.Length)
        {
            return value;
        }

        var change = use[(name.Length + 1)..];
        if (Part().Match(change) is { Success: true } part)
        {
            var start = Position(part.Groups["start"].Value, value.Length);
            var length = part.Groups["length"].Success && int.TryParse(part.Groups["length"].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var given)
                ? given < 0 ? Math.Max(0, value.Length + given - start) : given
                : value.Length;
            return value.Substring(start, Math.Min(length, value.Length - start));
        }

        if (change.IndexOf('=', StringComparison.Ordinal) is var equals and > 0)
        {
            // Every occurrence is looked for and replaced, which costs far more than a copy
            const int costOfReplacing = 8;
            workLeft -= value.Length * costOfReplacing;

            // An asterisk stands for everything up to the text
            var (old, other) = (change[..equals], change[(equals + 1)..]);
            var changed = old.Length > 1 && old[0] == '*'
                ? value.IndexOf(old[1..], StringComparison.OrdinalIgnoreCase) is var at and >= 0 ? other + value[(at + old.Length - 1)..] : value
                : value.Replace(old, other, StringComparison.OrdinalIgnoreCase);
            workLeft -= changed.Length;
            return changed.Length > MaxValue ? changed[..MaxValue] : changed;
        }

        return value;
    }

    private static int Position(string number, int length) =>
        int.TryParse(number, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var at) ? Math.Clamp(at < 0 ? length + at : at, 0, length) : 0;

    /// <summary>
    /// "a" + "b" and "a" &amp; "b", characters given as numbers, "{1}{0}" -f 'b','a', texts written backwards, and signs that
    /// are only there to be taken out again.
    /// </summary>
    private static string JoinTexts(string text, bool isPowerShell, ref bool isComplete)
    {
        text = isPowerShell ? EmptyQuotes().Replace(text.Replace("`", string.Empty, StringComparison.Ordinal), string.Empty) : text;
        text = CharacterNumber().Replace(text, match =>
        {
            var number = match.Groups["hex"].Success ? int.Parse(match.Groups["hex"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) : int.Parse(match.Groups["number"].Value, CultureInfo.InvariantCulture);
            return number is >= ' ' and < 0xD800 and not '"' and not '\'' ? $"\"{(char)number}\"" : match.Value;
        });
        text = Backwards().Replace(text, match => $"\"{string.Concat(match.Groups[1].Value.Reverse())}\"");
        text = Join().Replace(text, string.Empty);

        var added = 0;
        text = Format().Replace(text, match =>
        {
            var values = Quoted().Matches(match.Groups["values"].Value).Select(v => v.Groups[1].Success ? v.Groups[1].Value : v.Groups[2].Value).ToList();
            var filled = added > MaxOutput ? match.Value : $"\"{Placeholder().Replace(match.Groups["format"].Value, p => int.Parse(p.Groups[1].Value, CultureInfo.InvariantCulture) is var index && index < values.Count ? values[index] : p.Value)}\"";
            added += filled.Length;
            return filled;
        });
        text = Removal().Replace(text, match =>
        {
            var changed = added > MaxOutput ? match.Value : $"\"{match.Groups["text"].Value.Replace(match.Groups["old"].Value, match.Groups["new"].Value, StringComparison.OrdinalIgnoreCase)}\"";
            added += changed.Length;
            return changed;
        });
        isComplete &= added <= MaxOutput;
        return text;
    }

    [GeneratedRegex(@"\^\r?\n", RegexOptions.CultureInvariant)]
    private static partial Regex Continuation();

    [GeneratedRegex(@"(?:^|[\s&|(@""])set(?>\s+)(?:(?<quote>"")(?<name>[^=""&|\r\n/]{1,100})=(?<value>[^\r\n&|]*)|(?<name>[^=""&|\r\n/]{1,100})=(?<value>[^\r\n&|<>]*))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Assignment();

    /// <summary>The command can be behind another one, such as "if".</summary>
    [GeneratedRegex(@"(?:^|[\s&|(@])call\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Call();

    /// <summary>An argument of the script, such as %~dp0 for its folder.</summary>
    [GeneratedRegex(@"\G%~[A-Za-z]{0,10}[0-9]", RegexOptions.CultureInvariant)]
    private static partial Regex Argument();

    [GeneratedRegex(@"^~(?<start>-?[0-9]{1,5})?(?:,(?<length>-?[0-9]{1,5}))?$", RegexOptions.CultureInvariant)]
    private static partial Regex Part();

    /// <summary>The command line takes quotes for a mark around blanks, wherever they are.</summary>
    [GeneratedRegex(@"(?<=\w)""{1,4}(?=\w)", RegexOptions.CultureInvariant)]
    private static partial Regex QuoteInWord();

    [GeneratedRegex(@"(?<=\w)(?:''|"""")(?=\w)", RegexOptions.CultureInvariant)]
    private static partial Regex EmptyQuotes();

    /// <summary>Chr(104) in VBScript, [char]104 and [char]0x68 in PowerShell.</summary>
    [GeneratedRegex(@"\bchrw?\$?\([ \t]*(?:&h(?<hex>[0-9a-f]{1,4})|(?<number>[0-9]{1,5}))[ \t]*\)|\(?\[char\][ \t]*(?:0x(?<hex>[0-9a-f]{1,4})|(?<number>[0-9]{1,5}))\b\)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CharacterNumber();

    [GeneratedRegex(@"\bStrReverse\(\s*""([^""\r\n]{1,2000})""\s*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Backwards();

    [GeneratedRegex(@"[""'][ \t]*[+&][ \t]*(?:_[ \t]*\r?\n[ \t]*)?[""']", RegexOptions.CultureInvariant)]
    private static partial Regex Join();

    [GeneratedRegex(@"[""'](?<format>(?:[^""'{}\r\n]{0,100}\{[0-9]{1,2}\}){1,100}[^""'{}\r\n]{0,100})[""']\s*-f\s*(?<values>(?:[""'][^""'\r\n]{0,200}[""'][\s,]*){1,100})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Format();

    /// <summary>'mXsXhXta'.Replace('X', '') and 'mXsXhXta' -replace 'X', ''.</summary>
    [GeneratedRegex(@"[""'](?<text>[^""'\r\n]{1,4000})[""']\)?[ \t]*(?:\.replace\([ \t]*|-[ci]?replace[ \t]+)[""'](?<old>[^""'\r\n]{1,20})[""'][ \t]*(?:,[ \t]*[""'](?<new>[^""'\r\n]{0,20})[""'])?\)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Removal();

    [GeneratedRegex(@"""([^""]*)""|'([^']*)'", RegexOptions.CultureInvariant)]
    private static partial Regex Quoted();

    [GeneratedRegex(@"\{([0-9]{1,2})\}", RegexOptions.CultureInvariant)]
    private static partial Regex Placeholder();
}

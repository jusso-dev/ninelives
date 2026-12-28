using System.Buffers;
using System.Globalization;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Puts the texts in a formula together as a spreadsheet does. It opens "https://sign-" &amp; "in.example/a" as one address,
/// which nobody finds who looks for addresses in the file.
/// </summary>
internal ref struct SpreadsheetFormula
{
    /// <summary>Excel allows 64 functions in each other.</summary>
    private const int MaxDepth = 100;

    /// <summary>In front of a text that a function may return, or something else instead.</summary>
    private const char Perhaps = '\u0001';

    private readonly ReadOnlySpan<char> _formula;
    private readonly StringBuilder _result = new();
    private int _at;

    private SpreadsheetFormula(ReadOnlySpan<char> formula) => _formula = formula;

    /// <summary>True when the name of a site ends with something that is not in the formula, such as the value of a cell.</summary>
    private bool HidesSite { get; set; }

    /// <returns>The formula with each text on a line of its own, and whether it leads to a site that it does not name completely.</returns>
    public static (string Text, bool HidesSite) Read(string formula)
    {
        if (!formula.Contains('"', StringComparison.Ordinal))
        {
            return (formula, false);
        }

        var reader = new SpreadsheetFormula(formula);
        while (reader._at < formula.Length)
        {
            reader.Write(reader.ReadArgument(0));

            // The sign behind it, or a bracket that nothing has opened
            reader._result.Append(reader._at < formula.Length ? formula[reader._at++] : '\n');
        }

        return (reader._result.ToString(), reader.HidesSite);
    }

    /// <summary>Reads up to the end of an argument. In the result, null stands for a value that is not known.</summary>
    private List<string?> ReadArgument(int depth)
    {
        var pieces = new List<string?>();
        var name = _at;
        var isKnown = true;
        void End(List<string?> found)
        {
            // Such as a cell, a number, or the name of a function without brackets
            if (!isKnown)
            {
                found.Add(null);
            }

            isKnown = true;
        }

        while (_at < _formula.Length && _formula[_at] is not (',' or ';' or ')'))
        {
            var sign = _formula[_at];
            if (sign == '"')
            {
                End(pieces);
                pieces.Add(ReadText());
                name = _at;
            }
            else if (sign == '(' && depth < MaxDepth)
            {
                pieces.AddRange(ReadCall(_formula[name.._at].Trim(), depth));
                (name, isKnown) = (_at, true);
            }
            else
            {
                var start = _at;

                // The name of a sheet can contain everything else
                _at = sign == '\'' && _formula[(_at + 1)..].IndexOf('\'') is var length and >= 0 ? _at + length + 2 : _at + 1;
                _result.Append(_formula[start.._at]);
                if (sign is '&' or '=' or '+' or '<' or '>' or '*' or '/' or '^')
                {
                    End(pieces);
                    name = _at;
                    if (sign != '&' && pieces.Count > 0)
                    {
                        // Compares or calculates, so the texts on both sides do not belong together
                        Write(pieces);
                        pieces.Clear();
                    }
                }
                else
                {
                    isKnown &= char.IsWhiteSpace(sign);
                }
            }
        }

        End(pieces);
        return pieces;
    }

    /// <summary>Returns what the function returns, as far as that can be told, and writes down the other texts in it.</summary>
    private List<string?> ReadCall(ReadOnlySpan<char> name, int depth)
    {
        name = name[(name.LastIndexOfAny('.', ':') + 1)..];
        var function = name.ToString().ToUpperInvariant();
        var arguments = new List<List<string?>>();
        var start = _at + 1;
        do
        {
            _result.Append(_formula[_at++]);
            arguments.Add(ReadArgument(depth + 1));
        }
        while (_at < _formula.Length && _formula[_at] != ')');

        var inside = _formula[Math.Min(start, _formula.Length).._at];
        if (_at < _formula.Length)
        {
            _result.Append(_formula[_at++]);
        }

        switch (function)
        {
            case "" or "T" or "CONCAT" or "CONCATENATE" or "LOWER" or "UPPER" or "TRIM" or "CLEAN":
                return [.. arguments.SelectMany(a => a)];

            case "TEXTJOIN" when arguments.Count > 2:
                // What is between the texts, whether empty ones count, and the texts
                return [.. arguments.Skip(2).SelectMany((a, i) => i == 0 ? a : arguments[0].Concat(a))];

            case "CHAR" or "UNICHAR" when int.TryParse(inside, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && Rune.IsValid(number):
                return [new Rune(number).ToString()];

            case "SUBSTITUTE" when arguments is [[{ } text], [{ Length: > 0 } old], [{ } other]]:
                return [text.Replace(old, other, StringComparison.Ordinal)];

            case "SUBSTITUTE" or "REPLACE" or "MID" or "LEFT" or "RIGHT" or "REPT" or "TEXTBEFORE" or "TEXTAFTER" when arguments[0].Exists(a => a?.Contains("://", StringComparison.Ordinal) == true):
                // Makes another address of it
                HidesSite = true;
                arguments[0].Clear();
                break;
        }

        foreach (var argument in arguments)
        {
            Write(argument);
        }

        // One of them can be what the function returns, and then something can be put behind it
        return [arguments.SelectMany(a => a.OfType<string>()).FirstOrDefault(IsUnfinished) is { } site ? $"{Perhaps}{site}" : null];
    }

    /// <summary>True for an address whose site can go on, as in "https://sign-", or that has none yet.</summary>
    private static bool IsUnfinished(string text)
    {
        if (text.IndexOf("://", StringComparison.Ordinal) is var scheme and >= 0)
        {
            // Everything but a letter, a digit and a few signs ends the name of a site
            return text.AsSpan(scheme + 3).IndexOfAnyExcept(SignsOfSites) is var other && (other < 0 || (text[scheme + 3 + other] > 0x7F && char.IsLetterOrDigit(text[scheme + 3 + other])));
        }

        return text.EndsWith("http:", StringComparison.OrdinalIgnoreCase) || text.EndsWith("https:", StringComparison.OrdinalIgnoreCase) || text.EndsWith("http:/", StringComparison.OrdinalIgnoreCase) || text.EndsWith("https:/", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly SearchValues<char> SignsOfSites = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_:@%[]");

    /// <summary>Two quotation marks stand for one.</summary>
    private string ReadText()
    {
        var text = new StringBuilder();
        for (_at++; _at < _formula.Length; _at++)
        {
            if (_formula[_at] == '"' && (++_at >= _formula.Length || _formula[_at] != '"'))
            {
                break;
            }

            text.Append(_formula[_at]);
        }

        return text.ToString();
    }

    private void Write(List<string?> pieces) => HidesSite |= Write(pieces, _result);

    /// <summary>Writes down each text that is known completely, on a line of its own.</summary>
    /// <returns>Whether the name of a site goes on with something that is not known.</returns>
    public static bool Write(List<string?> pieces, StringBuilder result)
    {
        var hidesSite = false;
        for (var i = 0; i < pieces.Count; i++)
        {
            if (pieces[i] is [Perhaps, ..])
            {
                // Written down already. What is behind it can go on with the name of the site.
                hidesSite |= pieces.Count > i + 1;
                continue;
            }

            var text = new StringBuilder();
            for (; i < pieces.Count && pieces[i] is { } piece && piece is not [Perhaps, ..]; i++)
            {
                text.Append(piece);
            }

            // "https://sign-" is no address, and would only look like one
            var written = text.ToString();
            var isUnfinished = i < pieces.Count && IsUnfinished(written);
            hidesSite |= isUnfinished;
            result.Append(written.Length > 0 && !isUnfinished && !(IsUnfinished(written) && written[^1] is '-' or '.' or ':' or '/') ? $"\n{written}\n" : string.Empty);
        }

        return hidesSite;
    }
}

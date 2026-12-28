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
                if (sign is '&' or '=' or '+')
                {
                    End(pieces);
                    name = _at;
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

    /// <summary>Returns what the function returns, when that is a text from the formula, and writes down the other texts in it.</summary>
    private List<string?> ReadCall(ReadOnlySpan<char> name, int depth)
    {
        name = name[(name.LastIndexOfAny('.', ':') + 1)..];
        var joins = name.Equals("CONCAT", StringComparison.OrdinalIgnoreCase) || name.Equals("CONCATENATE", StringComparison.OrdinalIgnoreCase);
        var returnsText = joins || name.IsEmpty || name.Equals("T", StringComparison.OrdinalIgnoreCase);
        var value = new List<string?>();
        do
        {
            _result.Append(_formula[_at++]);
            var argument = ReadArgument(depth + 1);
            if (returnsText)
            {
                value.AddRange(argument);
            }
            else
            {
                Write(argument);
            }
        }
        while (_at < _formula.Length && _formula[_at] != ')');

        if (_at < _formula.Length)
        {
            _result.Append(_formula[_at++]);
        }

        return returnsText ? value : [null];
    }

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
            var text = new StringBuilder();
            for (; i < pieces.Count && pieces[i] is { } piece; i++)
            {
                text.Append(piece);
            }

            // "https://sign-" is no address, and would only look like one
            var written = text.ToString();
            var isUnfinished = i < pieces.Count && written.IndexOf("://", StringComparison.Ordinal) is var scheme and >= 0 && written.AsSpan(scheme + 3).IndexOfAny('/', '?', '#') < 0;
            hidesSite |= isUnfinished;
            result.Append(written.Length > 0 && !isUnfinished ? $"\n{written}\n" : string.Empty);
        }

        return hidesSite;
    }
}

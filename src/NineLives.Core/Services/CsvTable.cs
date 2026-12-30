using System.Globalization;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>Writes a table for a spreadsheet, as RFC 4180 describes it.</summary>
public static class CsvTable
{
    public static byte[] Write(IEnumerable<IReadOnlyList<string?>> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        var text = new StringBuilder();
        foreach (var row in rows)
        {
            text.AppendJoin(',', row.Select(Cell)).Append("\r\n");
        }

        // Without this mark, Excel takes the text for one in the character set of the computer
        return [.. Encoding.UTF8.Preamble, .. Encoding.UTF8.GetBytes(text.ToString())];
    }

    private static string Cell(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        // A spreadsheet runs a formula, and the sender of an email chooses the title of its case.
        // Skip leading whitespace AND Unicode Format characters (BOM, ZWNJ, BiDi marks) before checking formula triggers.
        var firstVisible = 0;
        while (firstVisible < value.Length && (char.IsWhiteSpace(value[firstVisible]) || char.GetUnicodeCategory(value[firstVisible]) == UnicodeCategory.Format))
        {
            firstVisible++;
        }

        var startsFormula = (firstVisible < value.Length && value[firstVisible] is '=' or '+' or '-' or '@') || value[0] is '\t' or '\r' or '\n';
        var text = startsFormula ? $"'{value}" : value;
        return text.AsSpan().IndexOfAny(",;\"\r\n\t") < 0 && text == text.Trim() ? text : $"\"{text.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
    }
}

using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// A message for a channel of Microsoft Teams, as the app Workflows takes it: an adaptive card. Whoever has sent an email has
/// also written its subject. So such text goes into text runs, which show it as it is, and no link in it can be clicked.
/// </summary>
public static class TeamsCard
{
    private const int MaxLength = 300;
    private static readonly IocExtractor Sites = new();

    /// <summary>How many people one message quotes.</summary>
    public const int MaxReporters = 10;

    /// <param name="others">How many more cases there are about the same email.</param>
    /// <param name="written">Those cases, and this one, in which a colleague has written something.</param>
    public static byte[] ForCase(InvestigationCase investigationCase, int others, IReadOnlyList<CaseSummary> written, string portalUrl, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        ArgumentNullException.ThrowIfNull(written);
        const int maxReasons = 3;
        const int maxGaps = 2;
        var c = investigationCase;
        var lines = new List<(string? Label, string Text)> { (null, c.Title) };
        lines.AddRange(written.Take(MaxReporters).Select(w => ((string?)$"{Harmless(w.ReportedBy ?? "A colleague")} wrote", w.ReporterMessage ?? string.Empty)));
        if (c.Reporter is { } reporter && written.Count == 0)
        {
            lines.Add(("Reported by", $"{reporter.Name}{(reporter.IsConfirmed ? string.Empty : StaticArtifactAnalyzer.NotConfirmed)}"));
        }

        if (others > 0)
        {
            lines.Add(("The same email", $"in {(others == 1 ? "one more case" : $"{others.ToString(CultureInfo.InvariantCulture)} more cases")}"));
        }

        var explanation = CaseExplainer.Explain(c, now);
        lines.AddRange(explanation.Reasons.Take(maxReasons).Select(r => ((string?)"Why", r.Text)));
        lines.AddRange(explanation.NotChecked.Take(c.Verdict == ThreatVerdict.Unknown ? maxGaps : 0).Select(gap => ((string?)"Not checked", gap)));
        return Write($"{(c.Verdict == ThreatVerdict.Unknown ? c.TriagedAtUtc is null ? "Not judged yet" : "The checks could not decide" : $"{c.Verdict}, risk {c.RiskScore.ToString(CultureInfo.InvariantCulture)} of 100")}. Nobody has this case yet.", lines, "Open Case", $"{portalUrl.TrimEnd('/')}/cases/{c.CaseId}");
    }

    public static byte[] ForMany(int cases, string portalUrl) => Write(
        cases == 1 ? "One more dangerous case has come in, and nobody has it yet." : $"{cases.ToString(CultureInfo.InvariantCulture)} more dangerous cases have come in, and nobody has them yet.",
        [], "Open Queue", $"{portalUrl.TrimEnd('/')}/#casesCard?assignee=none&sort=urgent");

    public static byte[] ForTest(string person, string portalUrl) => Write("This is a test. NineLives can write to this channel.", [("Sent by", person)], "Open NineLives", portalUrl);

    private static byte[] Write(string headline, IReadOnlyList<(string? Label, string Text)> lines, string button, string address)
    {
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("type", "message");
            json.WriteStartArray("attachments");
            json.WriteStartObject();
            json.WriteString("contentType", "application/vnd.microsoft.card.adaptive");
            json.WriteNull("contentUrl");
            json.WriteStartObject("content");
            json.WriteString("$schema", "http://adaptivecards.io/schemas/adaptive-card.json");
            json.WriteString("type", "AdaptiveCard");
            json.WriteString("version", "1.2");
            json.WriteStartArray("body");
            WriteLine(json, null, headline, isStrong: true);
            foreach (var (label, text) in lines)
            {
                WriteLine(json, label, text, isStrong: false);
            }

            json.WriteEndArray();
            json.WriteStartArray("actions");
            json.WriteStartObject();
            json.WriteString("type", "Action.OpenUrl");
            json.WriteString("title", button);
            json.WriteString("url", address);
            json.WriteEndObject();
            json.WriteEndArray();
            json.WriteEndObject();
            json.WriteEndObject();
            json.WriteEndArray();
            json.WriteEndObject();
        }

        return buffer.ToArray();
    }

    private static void WriteLine(Utf8JsonWriter json, string? label, string text, bool isStrong)
    {
        json.WriteStartObject();
        json.WriteString("type", "RichTextBlock");
        json.WriteStartArray("inlines");
        if (label is not null)
        {
            WriteRun(json, $"{label}: ", isStrong: false, isSubtle: true);
        }

        WriteRun(json, Harmless(text), isStrong, isSubtle: false);
        json.WriteEndArray();
        json.WriteEndObject();
    }

    private static void WriteRun(Utf8JsonWriter json, string text, bool isStrong, bool isSubtle)
    {
        json.WriteStartObject();
        json.WriteString("type", "TextRun");
        json.WriteString("text", text);
        if (isStrong)
        {
            json.WriteString("weight", "Bolder");
        }

        if (isSubtle)
        {
            json.WriteBoolean("isSubtle", true);
        }

        json.WriteEndObject();
    }

    /// <summary>
    /// On one line, with no link that works, also when it is only the name of a site. A text run knows no Markdown, but not
    /// every page of Microsoft agrees, so a link in it is broken as well.
    /// </summary>
    private static string Harmless(string text)
    {
        var line = string.Join(' ', CaseExplainer.DefangText(CaseExplainer.WithoutInvisible(text)).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Replace("](", "] (", StringComparison.Ordinal);
        line = line.Length <= MaxLength ? line : $"{line[..MaxLength]}…";
        foreach (var site in Sites.Extract(line).Where(i => i.Type == IocType.Domain).Select(i => i.Value).Distinct())
        {
            line = Regex.Replace(line, $@"(?<![\w@.-]){Regex.Escape(site)}(?![\w-])", CaseExplainer.Defang(site), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        return line;
    }
}

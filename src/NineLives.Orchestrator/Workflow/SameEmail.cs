using System.Text.RegularExpressions;
using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Orchestrator.Workflow;

/// <summary>
/// Finds the cases in which other people have reported what looks like the same email. This is only an offer to close them
/// together: each of them stays a case of its own with its own verdict, because the sender decides how much two emails look alike.
/// </summary>
public static partial class SameEmail
{
    private const string Title = "Reported email: ";
    private const int MaxTitleLength = 500;

    public static string TitleOf(EmailSummary email, string fileName)
    {
        ArgumentNullException.ThrowIfNull(email);
        return $"{Title}{(email.Subject.Length is 0 || email.Subject.Length + Title.Length > MaxTitleLength ? fileName : email.Subject)}";
    }

    public static bool IsAbout(InvestigationCase investigationCase) => OriginalOf(investigationCase) is not null;

    /// <summary>
    /// True when sender, checks, subject, text, sites, files, rules and verdict are the same. Not when somebody has written
    /// something with the other report, which can be that they have entered their password.
    /// </summary>
    public static bool LooksTheSame(InvestigationCase one, InvestigationCase other)
    {
        ArgumentNullException.ThrowIfNull(one);
        ArgumentNullException.ThrowIfNull(other);
        return OriginalOf(one) is { Email: { } email } first && OriginalOf(other) is { Email: { } second } last && ReportOf(other)?.Text is not { Length: > 0 } &&
               one.Verdict == other.Verdict && first.Verdict == last.Verdict &&
               (email.From, email.ReplyTo, email.Subject, email.Authentication) == (second.From, second.ReplyTo, second.Subject, second.Authentication) &&
               RulesOf(first).SetEquals(RulesOf(last)) && FilesOf(one).SetEquals(FilesOf(other)) && PlacesOf(one).SetEquals(PlacesOf(other)) &&
               HaveTheSameText(email.Text ?? string.Empty, second.Text ?? string.Empty);
    }

    /// <summary>Who has sent the report that has the email in it.</summary>
    public static string? ReporterOf(InvestigationCase investigationCase)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        return ReportOf(investigationCase)?.From;
    }

    private static EmailSummary? ReportOf(InvestigationCase investigationCase) =>
        OriginalOf(investigationCase) is { ContainedIn: { } report } ? investigationCase.ArtifactAnalyses.FirstOrDefault(a => a.FileName == report)?.Email : null;

    private static StaticArtifactAnalysisResult? OriginalOf(InvestigationCase investigationCase) =>
        investigationCase.ArtifactAnalyses.FirstOrDefault(a => a.Email is { Subject.Length: > 0 } email && TitleOf(email, string.Empty) == investigationCase.Title);

    private static HashSet<string> RulesOf(StaticArtifactAnalysisResult email) => [.. email.MatchedRules.Select(r => r.RuleId)];

    private static HashSet<string> FilesOf(InvestigationCase investigationCase) => [.. investigationCase.ArtifactAnalyses.Where(a => a.Email is null).Select(a => a.Sha256)];

    /// <summary>Many links are different for each recipient, but lead to the same site.</summary>
    private static HashSet<string> PlacesOf(InvestigationCase investigationCase) =>
        [.. investigationCase.ExtractedIocs.Where(i => i.Type == IocType.Url).Select(i => Uri.TryCreate(i.Value, UriKind.Absolute, out var uri) ? WellKnownDomains.PlaceOf(uri) is { Length: > 0 } place ? place : uri.GetLeftPart(UriPartial.Path) : i.Value)];

    /// <summary>A greeting has another name for each recipient. Another number can be that of another bank account.</summary>
    private static bool HaveTheSameText(string text, string other)
    {
        const int maxNames = 4;

        // From here on, a word can be a whole sentence
        const char withoutBlanks = '\u2E80';
        if (text == other)
        {
            return true;
        }

        var (words, others) = (WordsOf(text), WordsOf(other));
        List<string> different = [.. words.Except(others), .. others.Except(words)];
        return different.Count <= Math.Min(2 * maxNames, words.Intersect(others).Count()) && different.TrueForAll(word => word.All(ch => char.IsLetter(ch) && ch < withoutBlanks));
    }

    /// <summary>The links are not a part of it, because their sites are compared by themselves.</summary>
    private static HashSet<string> WordsOf(string text) => [.. Link().Replace(text, " ").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(w => w.Trim(',', '.', '!', ':', ';'))];

    [GeneratedRegex(@"\bhttps?://[^\s<>""]{1,2000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Link();
}

using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Orchestrator.Workflow;

/// <summary>
/// Tells whether an email that somebody reports is already in a case. In a campaign, dozens of people report the same one.
/// The sender decides what the second one looks like, so it must bring nothing at all that is not in the case yet.
/// </summary>
internal static class RepeatedReport
{
    public static bool IsIn(InvestigationCase known, StaticArtifactAnalysisResult original)
    {
        if (original.Email is not { } email)
        {
            return false;
        }

        var files = known.ArtifactAnalyses.Select(a => a.Sha256).Where(h => h.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return original.WithAttachments().Skip(1).All(a => files.Contains(a.Sha256)) &&
               PlacesOf(original.CarvedIocs).IsSubsetOf(PlacesOf(known.ExtractedIocs)) &&
               known.ArtifactAnalyses.Any(a => a.Email is { } other && IsSame(email, other) && a.Verdict == original.Verdict &&
                                               original.MatchedRules.All(r => a.MatchedRules.Any(k => k.RuleId == r.RuleId)) &&
                                               (original.QrCodes?.Count ?? 0) == (a.QrCodes?.Count ?? 0));
    }

    private static bool IsSame(EmailSummary email, EmailSummary other) =>
        (email.From, email.ReplyTo, email.Subject, email.Authentication) == (other.From, other.ReplyTo, other.Subject, other.Authentication) && HasNoOtherText(email.Text ?? string.Empty, other.Text ?? string.Empty);

    /// <summary>A greeting has another name for each recipient. Another number can be that of another bank account.</summary>
    private static bool HasNoOtherText(string text, string other)
    {
        const int maxNames = 4;
        const int shortestNumber = 4;
        var known = WordsOf(other);
        var added = WordsOf(text).Except(known).ToList();
        return added.Count <= maxNames && added.TrueForAll(word => word.Count(char.IsDigit) < shortestNumber) && known.Except(WordsOf(text)).Count() <= maxNames;
    }

    private static HashSet<string> WordsOf(string text) =>
        [.. text.Split([.. text.Where(ch => !char.IsLetterOrDigit(ch)).Distinct()], StringSplitOptions.RemoveEmptyEntries).Select(w => w.ToLowerInvariant())];

    /// <summary>Many links are different for each recipient, but lead to the same site.</summary>
    private static HashSet<string> PlacesOf(IEnumerable<ExtractedIoc> iocs) =>
        [.. iocs.Where(i => i.Type == IocType.Url).Select(i => Uri.TryCreate(i.Value, UriKind.Absolute, out var uri) ? WellKnownDomains.PlaceOf(uri) is { Length: > 0 } place ? place : uri.GetLeftPart(UriPartial.Path) : i.Value)];
}

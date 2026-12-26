using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// The emails of a case, each with the message in which somebody has reported it. That message is not one of them: it has
/// what a colleague wrote to the security team. A case can have several, all of which can be called "user-report.eml".
/// </summary>
internal static class ReportedEmails
{
    public static IReadOnlyList<(StaticArtifactAnalysisResult Email, StaticArtifactAnalysisResult? Report)> In(InvestigationCase investigationCase)
    {
        var emails = new List<(StaticArtifactAnalysisResult, StaticArtifactAnalysisResult?)>();
        StaticArtifactAnalysisResult? report = null;
        foreach (var artifact in investigationCase.ArtifactAnalyses.Where(a => a.Email is not null))
        {
            // What a file contains always follows it
            if (artifact.Email!.IsReport is true)
            {
                report = artifact;
            }
            else
            {
                emails.Add((artifact, report is not null && artifact.ContainedIn == report.FileName ? report : null));
            }
        }

        return emails;
    }

    /// <summary>What the case is about in the words of its evidence. Null when that is not clear, because the title can be an analyst's own.</summary>
    public static string? SubjectOf(InvestigationCase investigationCase)
    {
        const int maxLength = 120;
        var emails = In(investigationCase);
        var names = investigationCase.Reporter is { } reporter
            ? emails.Where(e => e.Report is not null && StaticArtifactAnalyzer.NameOfReporter(e.Report.Email!) == reporter.Name).Select(e => e.Email.Email!.Subject)
            : emails.Count > 0
                ? emails.Where(e => e.Report is not null || e.Email.ContainedIn is null).Select(e => e.Email.Email!.Subject)
                : investigationCase.ArtifactAnalyses.Where(a => a.ContainedIn is null && a.Email is null).Select(a => a.FileName);
        if (names.Distinct(StringComparer.Ordinal).ToList() is not [var only])
        {
            return null;
        }

        var name = CaseExplainer.DefangText(CaseExplainer.WithoutInvisible(only).Replace('\n', ' ').Trim());
        return name.Length == 0 ? null : name.Length > maxLength ? $"{name[..maxLength]}…" : name;
    }
}

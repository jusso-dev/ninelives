using System.Globalization;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>Says in plain words what speaks against a case and what nobody has checked, for the console, reports and playbooks.</summary>
public static partial class CaseExplainer
{
    // An incident is stored before its checks, which end after about a minute. A restart can leave one behind without them.
    private static readonly TimeSpan LongestCheck = TimeSpan.FromMinutes(5);

    private static readonly string[] Severities = ["Critical", "High", "Medium", "Low"];

    private static readonly Dictionary<string, string> EngineNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["abuseipdb"] = "AbuseIPDB",
        ["alienvault"] = "AlienVault OTX",
        ["bad_asn"] = "Bad ASN",
        ["criminalip"] = "Criminal IP",
        ["crowdstrike"] = "CrowdStrike",
        ["google_safe_browsing"] = "Google Safe Browsing",
        ["ipquery"] = "IPQuery",
        ["mde"] = "Microsoft Defender",
        ["misp"] = "MISP",
        ["opencti"] = "OpenCTI",
        ["phishtank"] = "PhishTank",
        ["rdap_whois"] = "WHOIS",
        ["reverse_dns"] = "Reverse DNS",
        ["rl_analyze"] = "ReversingLabs",
        ["shodan"] = "Shodan",
        ["threatfox"] = "ThreatFox",
        ["urlscan"] = "urlscan.io",
        ["virustotal"] = "VirusTotal"
    };

    public static CaseExplanation Explain(InvestigationCase investigationCase, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        return new CaseExplanation(ListReasons(investigationCase), ListGaps(investigationCase, now));
    }

    public static string EngineName(string engine) => EngineNames.GetValueOrDefault(engine) ?? engine.Replace('_', ' ');

    public static string TypeName(IocType type) => type switch
    {
        IocType.Cve => "CVE",
        IocType.IpAddress => "IP address",
        IocType.Md5 => "MD5",
        IocType.Sha1 => "SHA-1",
        IocType.Sha256 => "SHA-256",
        IocType.Url => "URL",
        _ => type.ToString()
    };

    /// <summary>Everything that counts against the case, strongest first.</summary>
    private static List<VerdictReason> ListReasons(InvestigationCase investigationCase)
    {
        var reasons = new List<VerdictReason>();
        foreach (var artifact in investigationCase.ArtifactAnalyses)
        {
            reasons.AddRange(artifact.MatchedRules.Select(rule => new VerdictReason(
                rule.Severity, rule.Description, $"{artifact.FileName}: {string.Join(", ", rule.MatchedIndicators)}", $"{rule.RuleId} {rule.RuleName}")));
            reasons.AddRange((artifact.Reasons ?? []).Select(reason => new VerdictReason(
                reason.Points >= 25 ? "High" : reason.Points >= 15 ? "Medium" : "Low", reason.Text, artifact.FileName)));
        }

        reasons.AddRange(investigationCase.PhishingInspections.Where(i => IsBad(i.Verdict)).Select(i => new VerdictReason(
            SeverityOf(i.Verdict), $"A link is {Lower(i.Verdict)}: {Defang(i.OriginalUrl)}", string.Join(" · ", i.Findings))));
        reasons.AddRange((investigationCase.CyberbroReport?.EngineResults ?? []).Where(r => IsBad(r.Verdict)).Select(r => new VerdictReason(
            SeverityOf(r.Verdict), $"{EngineName(r.EngineName)} calls {Defang(r.Indicator)} {Lower(r.Verdict)}", r.Summary)));
        return [.. reasons.OrderBy(r => Array.IndexOf(Severities, r.Severity) is var rank and >= 0 ? rank : Severities.Length)];

        static bool IsBad(ThreatVerdict verdict) => verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious;
        static string SeverityOf(ThreatVerdict verdict) => verdict == ThreatVerdict.Malicious ? "High" : "Medium";
        static string Lower(ThreatVerdict verdict) => verdict == ThreatVerdict.Malicious ? "malicious" : "suspicious";
    }

    /// <summary>What was left out or gave no answer, most useful first. Without this, silence reads as "checked and clean".</summary>
    private static List<string> ListGaps(InvestigationCase investigationCase, DateTimeOffset now)
    {
        var gaps = new List<string>();
        if (investigationCase is { TriagedAtUtc: null, Source: "MicrosoftSentinel" } && now - investigationCase.CreatedAtUtc < LongestCheck)
        {
            gaps.Add("The automated checks are still running.");
        }

        // Thirty photos can have the same problem
        gaps.AddRange(investigationCase.ArtifactAnalyses.SelectMany(a => a.Findings).Where(AnalysisGap.IsIn).GroupBy(f => f)
            .Select(g => g.Count() > 1 ? $"{g.Key} ({g.Count()} times)" : g.Key));

        if (investigationCase.ArtifactAnalyses.Count == 0 && investigationCase.ExtractedIocs.Any(i => i.Type is IocType.Sha256 or IocType.Sha1 or IocType.Md5))
        {
            gaps.Add("Only the hash of a file is known. The file itself was not seen.");
        }

        switch (investigationCase.CyberbroReport)
        {
            case null:
                gaps.Add("Threat intelligence was not queried.");
                break;
            case { Completed: false } report:
                gaps.Add($"Threat intelligence: {report.ErrorMessage ?? "the lookup did not finish."}");
                break;
            case var report:
                if (report.UnansweredEngines.Count > 0)
                {
                    gaps.Add($"Threat intelligence: no answer from {string.Join(", ", report.UnansweredEngines.Select(EngineName))}.");
                }

                if (report.SkippedIndicatorCount > 0)
                {
                    gaps.Add($"Threat intelligence: {Count(report.SkippedIndicatorCount, "indicator")} not looked up.");
                }

                break;
        }

        gaps.AddRange(investigationCase.ExtractedIocs.CountBy(i => i.Type).Where(t => t.Value >= IndicatorLimits.MaxPerType)
            .Select(t => $"Only the first {t.Value} indicators of the type {TypeName(t.Key)} are kept."));
        var inspections = investigationCase.PhishingInspections;
        var links = investigationCase.ExtractedIocs.Count(i => i.Type == IocType.Url);

        // Somebody can also have opened a link in a chamber that is not in the case
        var notInspected = investigationCase.ExtractedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value).ToHashSet(IndicatorComparer.Instance);
        notInspected.ExceptWith(inspections.Select(i => i.OriginalUrl));
        var opened = inspections.Count + investigationCase.Chambers.Where(c => c.OpenedBy is { Count: > 0 } && c.TargetUrl is not null).Select(c => c.TargetUrl!).Distinct(IndicatorComparer.Instance).Count(notInspected.Contains);
        if (links > opened)
        {
            gaps.Add(links == 1 ? "The link was not opened." : opened == 0 ? $"None of the {links} links was opened." : $"{links - opened} of {links} links were not opened.");
        }

        if (inspections.Count(i => i.HttpStatusCode == 0 && i.BlockedReason is null) is > 0 and var unreachable)
        {
            gaps.Add($"{Count(unreachable, "link")} did not answer, so the page itself was not seen.");
        }

        // Surface SSRF-blocked links (including direct non-standard ports and redirects from :80/:443 to odd ports or internal hosts)
        // explicitly in "Not checked" so an analyst never mistakes an uninspected link for a clean one. Suppress a duplicate only
        // when an AnalysisGap finding already carries the exact same BlockedReason (e.g. internal-network links).
        foreach (var blocked in inspections.Where(i =>
            !string.IsNullOrWhiteSpace(i.BlockedReason)
            && !i.Findings.Any(f => AnalysisGap.IsIn(f) && f.Contains(i.BlockedReason, StringComparison.Ordinal))))
        {
            gaps.Add($"{Defang(blocked.OriginalUrl)}: not opened — {blocked.BlockedReason}");
        }

        gaps.AddRange(inspections.SelectMany(i => i.Findings
            .Where(f => AnalysisGap.IsIn(f) || f.EndsWith("This was not followed.", StringComparison.Ordinal))
            .Select(f => $"{Defang(i.OriginalUrl)}: {f}")));
        if (investigationCase.Exposure?.ErrorMessage is { } error)
        {
            gaps.Add($"Defender: {error}");
        }

        if (investigationCase.EmailCopies?.ErrorMessage is { } mailboxError)
        {
            gaps.Add($"Other mailboxes: {mailboxError}");
        }

        return gaps;
    }

    private static string Count(int count, string what) => $"{count.ToString(CultureInfo.InvariantCulture)} {what}{(count == 1 ? string.Empty : "s")}";

    /// <summary>Nobody can click it, and no program makes a link of it.</summary>
    public static string Defang(string value) => (value.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? $"hxxp{value[4..]}" : value).Replace(".", "[.]", StringComparison.Ordinal);

    /// <summary>The same for every address in a longer text, which is otherwise left as it is. Many programs also know links without "https://".</summary>
    /// <summary>Without what turns the direction of a text around or cannot be seen. Lines stay.</summary>
    public static string WithoutInvisible(string text) =>
        string.Concat(text.Where(ch => ch == '\n' || !(char.IsControl(ch) || ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069') or '\u200B' or '\u200E' or '\u200F' or '\u061C')));

    public static bool HasDirectionOverride(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        foreach (var ch in text)
        {
            if (ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069'))
            {
                return true;
            }
        }

        return false;
    }

    public static string DefangText(string text) => Address().Replace(text, match => Defang(match.Value));

    [GeneratedRegex("""\b(?:https?|ftp)://[^\s<>"']+|(?<![\w@.-])(?:www\.[\w.-]+|(?:[\w-]{1,63}\.){1,10}[a-z]{2,24}(?=/|\?|:\d)|(?:\d{1,3}\.){3}\d{1,3}(?=/|\?|:\d))[^\s<>"']*""", RegexOptions.IgnoreCase)]
    private static partial Regex Address();
}

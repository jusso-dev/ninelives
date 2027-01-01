using System.Globalization;
using System.Text;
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
                    gaps.Add($"Threat intelligence: {Count(report.SkippedIndicatorCount, "indicator")} omitted or unanswered.");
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

        // Defense in depth for pre-v1.2.14 stored inspections where a 3xx or meta-refresh redirect chain ended early
        // (including Suspicious/Malicious heuristic verdicts or HTTP 200 meta-refresh hops) without an AnalysisGap string.
        foreach (var unfinished in inspections.Where(i =>
            i.HttpStatusCode != 0
            && i.BlockedReason is null
            && !i.Findings.Any(AnalysisGap.IsIn)
            && (i.HttpStatusCode is >= 300 and < 400
                || i.Findings.Any(f =>
                    f.StartsWith("Redirect chain exceeded maximum allowed hops", StringComparison.Ordinal)
                    || f.StartsWith("Redirect loop detected", StringComparison.Ordinal)
                    || f.StartsWith("Malformed redirect Location", StringComparison.Ordinal)
                    || f.StartsWith("Redirect hop ", StringComparison.Ordinal)
                    || f.StartsWith("Request timed out after", StringComparison.Ordinal)
                    || f.StartsWith("HTTP inspection error at hop", StringComparison.Ordinal)
                    || f.StartsWith("TLS handshake rejected invalid certificate", StringComparison.Ordinal)))))
        {
            gaps.Add($"{Defang(unfinished.OriginalUrl)}: the redirect chain did not finish, so the destination page {AnalysisGap.Marker}. Try Re-check Links or open the link in a detonation chamber.");
        }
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
    public static string Defang(string value) => (
        value.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? $"hxxp{value[4..]}"
        : value.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ? $"mailto[:]{value[7..]}"
        : value).Replace(".", "[.]", StringComparison.Ordinal);

    /// <summary>
    /// Removes control characters, BOM, zero-width space, and bidirectional overrides/embeddings/isolates while preserving
    /// harmless directional marks (<c>LRM</c>, <c>RLM</c>, <c>ALM</c>) when the text contains RTL script letters,
    /// and preserving orthographic joiners (<c>ZWNJ</c>/<c>ZWJ</c>) between non-ASCII characters so Persian, Urdu, Arabic,
    /// and Hebrew names and subjects stay readable without permitting leading-character obfuscation.
    /// </summary>
    public static string WithoutInvisible(string text)
    {
        var keepRtlMarks = ContainsRtlScript(text);
        var sb = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (ch == '\n')
            {
                sb.Append(ch);
                continue;
            }

            if (ch is '\u200C' or '\u200D')
            {
                if (i > 0 && i + 1 < text.Length && !char.IsAscii(text[i - 1]) && !char.IsAscii(text[i + 1]))
                {
                    sb.Append(ch);
                }

                continue;
            }

            if (char.IsControl(ch) ||
                ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069') or '\u200B' or '\uFEFF' ||
                (!keepRtlMarks && ch is '\u200E' or '\u200F' or '\u061C'))
            {
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    /// <summary>Strips all invisible control, zero-width, and bidirectional formatting characters from identifiers such as URLs and attachment names.</summary>
    public static string WithoutInvisibleForIdentifier(string text) =>
        string.Concat(text.Where(ch =>
            !(char.IsControl(ch) ||
              ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069') or '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or '\u061C' or '\uFEFF')));

    /// <summary>Strips control and bidirectional formatting characters from a URL while preserving path/query joiners (<c>U+200C</c>, <c>U+200D</c>, <c>U+FEFF</c>) as UTF-8 percent-escapes so the inspected URL matches what browsers open.</summary>
    public static string SanitizeUrl(string url)
    {
        if (string.IsNullOrEmpty(url))
        {
            return string.Empty;
        }

        // Determine where the path/query/fragment begins (after scheme://authority) so hostnames still strip joiners
        // while path/query/fragment percent-encode U+200C, U+200D, and U+FEFF identically to browsers.
        var schemeEnd = url.IndexOf("://", StringComparison.Ordinal);
        var hostStart = schemeEnd >= 0 ? schemeEnd + 3 : 0;
        var pathStart = url.IndexOfAny(['/', '?', '#'], hostStart);

        var sb = new StringBuilder(url.Length);
        for (var i = 0; i < url.Length; i++)
        {
            var ch = url[i];
            if (char.IsControl(ch) || ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069') or '\u200B' or '\u200E' or '\u200F' or '\u061C')
            {
                continue;
            }

            if (ch is '\u200C' or '\u200D' or '\uFEFF')
            {
                if (pathStart >= 0 && i >= pathStart)
                {
                    sb.Append(ch switch
                    {
                        '\u200C' => "%E2%80%8C",
                        '\u200D' => "%E2%80%8D",
                        _ => "%EF%BB%BF"
                    });
                }

                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    /// <summary>True when <paramref name="text"/> contains an explicit bidirectional override (<c>U+202D</c> LRO or <c>U+202E</c> RLO).</summary>
    public static bool HasExplicitDirectionOverride(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        foreach (var ch in text)
        {
            if (ch is '\u202D' or '\u202E')
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>True when <paramref name="text"/> contains any bidirectional override, embedding, or isolate control character (strict mode for filenames and URLs).</summary>
    public static bool HasDirectionOverride(string? text) =>
        HasSuspiciousDirectionControl(text, allowBalancedRtlFormatting: false);

    /// <summary>
    /// Detects hostile Unicode bidirectional controls while permitting legitimate balanced isolates/embeddings in RTL
    /// scripts (Arabic, Hebrew, Persian, Urdu, Syriac, Thaana, NKo) when <paramref name="allowBalancedRtlFormatting"/> is true.
    /// Explicit overrides (<c>U+202D</c> LRO, <c>U+202E</c> RLO) are always flagged, and every <c>RLI</c>/<c>RLE</c>
    /// span must contain at least one actual RTL letter so mixed-script attackers cannot hide Latin spoofing behind an RTL character elsewhere.
    /// </summary>
    public static bool HasSuspiciousDirectionControl(string? text, bool allowBalancedRtlFormatting)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        var hasEmbeddingOrIsolate = false;
        var hasAnyRtlLetter = false;
        var stack = allowBalancedRtlFormatting ? new List<(char Kind, bool IsRtlInitiator, bool SawRtlLetter)>(4) : null;

        foreach (var ch in text)
        {
            // Explicit direction overrides (LRO / RLO) forcibly reverse character order and are always suspicious.
            if (ch is '\u202D' or '\u202E')
            {
                return true;
            }

            if (IsRtlLetter(ch))
            {
                hasAnyRtlLetter = true;
                if (stack is { Count: > 0 })
                {
                    var top = stack[^1];
                    if (!top.SawRtlLetter)
                    {
                        stack[^1] = (top.Kind, top.IsRtlInitiator, true);
                    }
                }

                continue;
            }

            if (ch is '\u202A' or '\u202B' or '\u202C' or (>= '\u2066' and <= '\u2069'))
            {
                if (!allowBalancedRtlFormatting)
                {
                    return true;
                }

                hasEmbeddingOrIsolate = true;
                switch (ch)
                {
                    case '\u202A':
                        stack!.Add(('E', false, false));
                        break;
                    case '\u202B':
                        stack!.Add(('E', true, false));
                        break;
                    case '\u202C':
                        if (stack!.Count == 0 || stack[^1].Kind != 'E')
                        {
                            return true;
                        }

                        var closedEmb = stack[^1];
                        stack.RemoveAt(stack.Count - 1);
                        if (closedEmb.IsRtlInitiator && !closedEmb.SawRtlLetter)
                        {
                            return true;
                        }

                        if (closedEmb.SawRtlLetter && stack.Count > 0)
                        {
                            var parent = stack[^1];
                            stack[^1] = (parent.Kind, parent.IsRtlInitiator, true);
                        }

                        break;
                    case '\u2066' or '\u2068':
                        stack!.Add(('I', false, false));
                        break;
                    case '\u2067':
                        stack!.Add(('I', true, false));
                        break;
                    case '\u2069':
                        if (stack!.Count == 0 || stack[^1].Kind != 'I')
                        {
                            return true;
                        }

                        var closedIso = stack[^1];
                        stack.RemoveAt(stack.Count - 1);
                        if (closedIso.IsRtlInitiator && !closedIso.SawRtlLetter)
                        {
                            return true;
                        }

                        if (closedIso.SawRtlLetter && stack.Count > 0)
                        {
                            var parent = stack[^1];
                            stack[^1] = (parent.Kind, parent.IsRtlInitiator, true);
                        }

                        break;
                }
            }
        }

        if (!hasEmbeddingOrIsolate)
        {
            return false;
        }

        // Unbalanced embeddings/isolates bleed direction across adjacent text; isolates/embeddings without any RTL letter
        // have no legitimate reason to appear in purely LTR headers or bodies.
        return stack!.Count > 0 || !hasAnyRtlLetter;
    }

    /// <summary>True when <paramref name="text"/> contains actual letters from a right-to-left script (Hebrew, Arabic, Persian, Urdu, Syriac, Thaana, NKo), excluding invisible format controls such as ALM (<c>U+061C</c>) or BOM (<c>U+FEFF</c>).</summary>
    public static bool ContainsRtlScript(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        foreach (var ch in text)
        {
            if (IsRtlLetter(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsRtlLetter(char ch) =>
        char.IsLetter(ch) &&
        ch is (>= '\u0590' and <= '\u05FF') or
            (>= '\u0600' and <= '\u06FF') or
            (>= '\u0700' and <= '\u07BF') or
            (>= '\u07C0' and <= '\u07FF') or
            (>= '\u08A0' and <= '\u08FF') or
            (>= '\uFB1D' and <= '\uFDFF') or
            (>= '\uFE70' and <= '\uFEFC');

    /// <summary>The same for every address in a longer text, which is otherwise left as it is. Many programs also know links without "https://".</summary>

    public static string DefangText(string text) => Address().Replace(text, match => Defang(match.Value));

    [GeneratedRegex("""\b(?:(?:https?|ftp)://|mailto:)[^\s<>"']+|(?<![\w@.-])(?:www\.[\w.-]+|(?:[\w-]{1,63}\.){1,126}[a-z]{2,24}(?=/|\?|:\d)|(?:\d{1,3}\.){3}\d{1,3}(?=/|\?|:\d))[^\s<>"']*""", RegexOptions.IgnoreCase)]
    private static partial Regex Address();
}

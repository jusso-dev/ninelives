using System.Text;
using System.Text.Json;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Defender;

/// <summary>
/// Builds the advanced hunting query for a case. Indicator values come from attackers, so they are only ever placed
/// inside <c>dynamic([...])</c> literals as escaped JSON and never concatenated into KQL.
/// </summary>
internal static class DefenderHuntingQuery
{
    private const string OverTheLimit = "more than one search can take";
    private const string OwnSite = "belongs to your organisation";
    public const int MaxRows = 200;
    internal const int MaxTermsPerKind = 100;

    /// <summary>
    /// The indicators in the order in which they matter, and those to leave out because they are harmless and everybody has
    /// them, such as a page of the organisation that a signature links to and the logo next to it. All others stay, because
    /// what looks harmless can be a page that was not ready yet, or one that shows something else to a scanner.
    /// </summary>
    public static (IReadOnlyList<ExtractedIoc> Searched, IReadOnlyList<ExtractedIoc> Harmless) Choose(InvestigationCase investigationCase, IIndicatorPolicy indicatorPolicy)
    {
        var (pages, files, bad) = (investigationCase.PhishingInspections, investigationCase.ArtifactAnalyses, BadValues(investigationCase));
        var ordered = investigationCase.ExtractedIocs.OrderBy(ioc => IsAmong(ioc, bad) ? 0 : 1).ToList();
        if (bad.Count == 0)
        {
            return (ordered, []);
        }

        // A picture can be the code that the email asks to scan
        var pictures = files.Any(f => f.Email is not null && f.Findings.Any(AnalysisGap.IsIn)) ? [] : files.Where(f => f is { Verdict: ThreatVerdict.Benign, DetectedFileType: "Image" }).SelectMany(f => new[] { f.Sha256, f.Sha1, f.Md5 });
        var harmless = pages.Where(p => p.Verdict == ThreatVerdict.Benign && IsUsedByAll(HostOf(p.OriginalUrl), indicatorPolicy)).Select(p => p.OriginalUrl).Concat(pictures).ToHashSet(IndicatorComparer.Instance);
        harmless.ExceptWith(bad);
        return (ordered.Where(ioc => !harmless.Contains(ioc.Value)).ToList(), ordered.Where(ioc => harmless.Contains(ioc.Value)).ToList());
    }

    /// <summary>What was found to be malicious or suspicious, and the sites of all of its pages.</summary>
    internal static HashSet<string> BadValues(InvestigationCase investigationCase)
    {
        static bool IsBad(ThreatVerdict verdict) => verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious;
        var bad = new HashSet<string>(IndicatorComparer.Instance);
        bad.UnionWith((investigationCase.CyberbroReport?.EngineResults ?? []).Where(e => IsBad(e.Verdict)).Select(e => e.Indicator));
        bad.UnionWith(investigationCase.PhishingInspections.Where(p => IsBad(p.Verdict)).SelectMany(p => p.RedirectChain.Append(p.OriginalUrl).Append(p.FinalUrl ?? p.OriginalUrl)));
        bad.UnionWith(investigationCase.ArtifactAnalyses.Where(f => IsBad(f.Verdict)).SelectMany(f => new[] { f.Sha256, f.Sha1, f.Md5 }));
        bad.UnionWith(bad.Select(HostOf).ToList());
        return bad;
    }

    internal static bool IsAmong(ExtractedIoc ioc, HashSet<string> bad) => bad.Contains(ioc.Value) || (ioc.Type == IocType.Url && bad.Contains(HostOf(ioc.Value)));

    private static string HostOf(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.SafeHost() : url;

    /// <summary>Lists the indicators <see cref="Build"/> leaves out, with the reason.</summary>
    public static List<DefenderSkippedIndicator> Skipped(IReadOnlyList<ExtractedIoc> iocs, ISsrfGuard addressPolicy, IIndicatorPolicy indicatorPolicy)
    {
        var skipped = new List<DefenderSkippedIndicator>();
        var taken = new[] { IocType.Sha256, IocType.Sha1, IocType.Md5, IocType.IpAddress }.SelectMany(type => Values([.. iocs.Where(ioc => ioc.Type != IocType.IpAddress || IsPublicAddress(ioc.Value, addressPolicy))], type)).Concat(WebTerms(iocs, indicatorPolicy)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var ioc in iocs)
        {
            var reason = ioc.Type switch
            {
                IocType.Email or IocType.Cve => "not searchable",
                IocType.IpAddress when !IsPublicAddress(ioc.Value, addressPolicy) => "private address",
                IocType.Domain when indicatorPolicy.IsProtectedHost(ioc.Value) => OwnSite,
                IocType.Domain when WellKnownDomains.IsUsedByMany(ioc.Value) => "shared platform",
                IocType.Url when WebTerm(ioc.Value, indicatorPolicy) is null => Uri.TryCreate(ioc.Value, UriKind.Absolute, out var uri) && indicatorPolicy.IsProtectedHost(uri.SafeHost()) ? OwnSite : "shared platform",
                IocType.Url when !taken.Contains(WebTerm(ioc.Value, indicatorPolicy)!) => OverTheLimit,
                not IocType.Url when !taken.Contains(ioc.Value.Trim()) => OverTheLimit,
                _ => null
            };
            if (reason is not null)
            {
                skipped.Add(new DefenderSkippedIndicator(ioc.DefangedValue, reason));
            }
        }

        return skipped;
    }

    /// <summary>Returns null when the case has nothing that tenant telemetry can be searched for.</summary>
    public static string? Build(IReadOnlyList<ExtractedIoc> iocs, ISsrfGuard addressPolicy, IIndicatorPolicy indicatorPolicy)
    {
        var sha256 = Values(iocs, IocType.Sha256);
        var sha1 = Values(iocs, IocType.Sha1);
        var md5 = Values(iocs, IocType.Md5);
        var ips = Values([.. iocs.Where(ioc => ioc.Type == IocType.IpAddress && IsPublicAddress(ioc.Value, addressPolicy))], IocType.IpAddress);
        var webTerms = WebTerms(iocs, indicatorPolicy);

        var legs = new List<string>();
        if (sha256.Count + sha1.Count + md5.Count > 0)
        {
            legs.Add(
                """
                (DeviceFileEvents
                | where SHA256 in~ (sha256s) or SHA1 in~ (sha1s) or MD5 in~ (md5s)
                | project Timestamp, Source = "File on device", Device = DeviceName, User = InitiatingProcessAccountUpn,
                    Indicator = case(SHA256 in~ (sha256s), SHA256, SHA1 in~ (sha1s), SHA1, MD5))
                """);
        }

        if (sha256.Count > 0)
        {
            legs.Add(
                """
                (EmailAttachmentInfo
                | where SHA256 in~ (sha256s)
                | project Timestamp, Source = "Email attachment", Device = "", User = RecipientEmailAddress, Indicator = SHA256)
                """);
        }

        if (ips.Count + webTerms.Count > 0)
        {
            legs.Add(
                """
                (DeviceNetworkEvents
                | where RemoteIP in (ips) or RemoteUrl has_any (webTerms)
                | project Timestamp, Source = "Network connection", Device = DeviceName, User = InitiatingProcessAccountUpn,
                    Indicator = iff(RemoteIP in (ips), RemoteIP, RemoteUrl))
                """);
        }

        if (webTerms.Count > 0)
        {
            legs.Add(
                """
                (UrlClickEvents
                | where Url has_any (webTerms)
                | project Timestamp, Source = "Link clicked", Device = "", User = AccountUpn, Indicator = Url)
                """);
            legs.Add(
                """
                (EmailUrlInfo
                | where Url has_any (webTerms)
                | join kind=inner (EmailEvents | project NetworkMessageId, RecipientEmailAddress) on NetworkMessageId
                | project Timestamp, Source = "Link in email", Device = "", User = RecipientEmailAddress, Indicator = Url)
                """);
        }

        if (legs.Count == 0)
        {
            return null;
        }

        // isfuzzy skips tables the tenant is not licensed for instead of failing the whole hunt.
        return new StringBuilder()
            .Append("let sha256s = ").Append(DynamicLiteral(sha256)).Append(";\n")
            .Append("let sha1s = ").Append(DynamicLiteral(sha1)).Append(";\n")
            .Append("let md5s = ").Append(DynamicLiteral(md5)).Append(";\n")
            .Append("let ips = ").Append(DynamicLiteral(ips)).Append(";\n")
            .Append("let webTerms = ").Append(DynamicLiteral(webTerms)).Append(";\n")
            .Append("union isfuzzy=true\n")
            .AppendJoin(",\n", legs)
            .Append("\n| summarize Hits = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by Source, Device, User, Indicator")
            .Append("\n| extend HadContact = Source !in (").AppendJoin(", ", DefenderExposure.ReceiptSources.Select(s => $"\"{s}\"")).Append(')')
            .Append("\n| sort by HadContact desc, LastSeen desc\n| take ").Append(MaxRows + 1).Append("\n| project-away HadContact")
            .ToString();
    }

    internal static string DynamicLiteral(List<string> values) =>
        $"dynamic({JsonSerializer.Serialize(values, OrchestratorJsonContext.Default.ListString)})";

    private static List<string> Values(IReadOnlyList<ExtractedIoc> iocs, IocType type) =>
        iocs.Where(i => i.Type == type && !string.IsNullOrWhiteSpace(i.Value))
            .Select(i => i.Value.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(MaxTermsPerKind)
            .ToList();

    private static bool IsPublicAddress(string value, ISsrfGuard addressPolicy) =>
        System.Net.IPAddress.TryParse(value, out var address) && !addressPolicy.IsBlockedIpAddress(address);

    private static bool IsUsedByAll(string host, IIndicatorPolicy indicatorPolicy) => WellKnownDomains.IsUsedByMany(host) || indicatorPolicy.IsProtectedHost(host);

    internal static List<string> WebTerms(IReadOnlyList<ExtractedIoc> iocs, IIndicatorPolicy indicatorPolicy) =>
        [.. AllWebTerms(iocs, indicatorPolicy).Take(MaxTermsPerKind)];

    internal static IEnumerable<string> AllWebTerms(IReadOnlyList<ExtractedIoc> iocs, IIndicatorPolicy indicatorPolicy) =>
        iocs.Where(ioc => ioc.Type is IocType.Domain or IocType.Url).Select(ioc => ioc.Value.Trim())
            .Select(value => value.Contains("://", StringComparison.Ordinal) ? WebTerm(value, indicatorPolicy) : value.Length == 0 || IsUsedByAll(value, indicatorPolicy) ? null : value).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The host of a URL, which also finds other pages of the same campaign. On a shared platform such as SharePoint, and on
    /// the sites of the organisation, the host would match everyone, so the full URL is used there, and its root is not
    /// searched at all.
    /// </summary>
    private static string? WebTerm(string url, IIndicatorPolicy indicatorPolicy)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return null;
        }

        if (!IsUsedByAll(uri.SafeHost(), indicatorPolicy))
        {
            return uri.SafeHost();
        }

        return uri.AbsolutePath.Length > 1 ? uri.GetLeftPart(UriPartial.Path) : null;
    }
}

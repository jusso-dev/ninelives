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
    private const string OwnSite = "belongs to your organisation";
    public const int MaxRows = 200;
    private const int MaxTermsPerKind = 100;

    /// <summary>
    /// The indicators that were found to be harmless, as soon as there is something else to search for. Everybody has opened a
    /// link in the signature of a colleague and has the picture in it, and these would count as people who are affected.
    /// </summary>
    public static IReadOnlyList<ExtractedIoc> FindHarmless(InvestigationCase investigationCase)
    {
        static string HostOf(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.SafeHost() : url;
        static bool IsBad(ThreatVerdict verdict) => verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious;
        var (pages, files) = (investigationCase.PhishingInspections, investigationCase.ArtifactAnalyses);
        var reported = (investigationCase.CyberbroReport?.EngineResults ?? []).Where(e => IsBad(e.Verdict)).Select(e => e.Indicator).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (reported.Count == 0 && !pages.Any(p => IsBad(p.Verdict)) && !files.Any(f => IsBad(f.Verdict)))
        {
            return [];
        }

        static HashSet<string> HostsOf(IEnumerable<PhishingInspectionResult> pages) => pages.SelectMany(p => new[] { p.OriginalUrl, p.FinalUrl ?? p.OriginalUrl }).Select(HostOf).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var hosts = HostsOf(pages.Where(p => p.Verdict == ThreatVerdict.Benign));
        hosts.ExceptWith(HostsOf(pages.Where(p => p.Verdict != ThreatVerdict.Benign)));
        static HashSet<string> HashesOf(IEnumerable<StaticArtifactAnalysisResult> files) => files.SelectMany(f => new[] { f.Sha256, f.Sha1, f.Md5 }).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var hashes = HashesOf(files.Where(f => f.Verdict == ThreatVerdict.Benign));
        hashes.ExceptWith(HashesOf(files.Where(f => f.Verdict != ThreatVerdict.Benign)));
        return investigationCase.ExtractedIocs.Where(ioc => !reported.Contains(ioc.Value) && ioc.Type switch
        {
            IocType.Url or IocType.Domain => hosts.Contains(HostOf(ioc.Value)),
            IocType.Sha256 or IocType.Sha1 or IocType.Md5 => hashes.Contains(ioc.Value),
            _ => false
        }).ToList();
    }

    /// <summary>Lists the indicators <see cref="Build"/> leaves out, with the reason.</summary>
    public static List<DefenderSkippedIndicator> Skipped(IReadOnlyList<ExtractedIoc> iocs, ISsrfGuard addressPolicy, IIndicatorPolicy indicatorPolicy)
    {
        var skipped = new List<DefenderSkippedIndicator>();
        foreach (var ioc in iocs)
        {
            var reason = ioc.Type switch
            {
                IocType.Email or IocType.Cve => "not searchable",
                IocType.IpAddress when !IsPublicAddress(ioc.Value, addressPolicy) => "private address",
                IocType.Domain when indicatorPolicy.IsProtectedHost(ioc.Value) => OwnSite,
                IocType.Domain when WellKnownDomains.IsUsedByMany(ioc.Value) => "shared platform",
                IocType.Url when WebTerm(ioc.Value, indicatorPolicy) is null => Uri.TryCreate(ioc.Value, UriKind.Absolute, out var uri) && indicatorPolicy.IsProtectedHost(uri.SafeHost()) ? OwnSite : "shared platform",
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
        var ips = Values(iocs, IocType.IpAddress)
            .Where(ip => IsPublicAddress(ip, addressPolicy))
            .ToList();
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
            .Append("\n| extend HadContact = Source in (").AppendJoin(", ", DefenderExposure.ContactSources.Select(s => $"\"{s}\"")).Append(')')
            .Append("\n| sort by HadContact desc, LastSeen desc\n| take ").Append(MaxRows + 1).Append("\n| project-away HadContact")
            .ToString();
    }

    private static string DynamicLiteral(List<string> values) =>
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

    private static List<string> WebTerms(IReadOnlyList<ExtractedIoc> iocs, IIndicatorPolicy indicatorPolicy) =>
        Values(iocs, IocType.Domain).Where(domain => !IsUsedByAll(domain, indicatorPolicy))
            .Concat(Values(iocs, IocType.Url).Select(url => WebTerm(url, indicatorPolicy)).OfType<string>())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(MaxTermsPerKind)
            .ToList();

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

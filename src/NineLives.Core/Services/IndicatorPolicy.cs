using System.Net;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// The single rule for which indicators may be blocked, published as threat intelligence or exported. Indicators are
/// extracted from whole emails and incidents, so a malicious case also contains the victim's own addresses and domains.
/// </summary>
public sealed class IndicatorPolicy(
    ISsrfGuard addressPolicy,
    IOptions<DefenderOptions> defenderOptions,
    IOptions<SentinelOptions> sentinelOptions) : IIndicatorPolicy
{
    // An attacker controls how many links an email contains, but not how many alerts that may cause.
    public const int MaxPublishedPerCase = 50;

    // Acting on a public resolver would affect name resolution for whole sites.
    private static readonly string[] PublicResolvers =
        ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"];

    public string? GetRefusal(ExtractedIoc ioc)
    {
        const string ownDomain = "belongs to your organisation";
        const string sharedPlatform = "shared platform your organisation depends on";
        const string internalName = "private or reserved address";

        switch (ioc.Type)
        {
            case IocType.Sha256 or IocType.Sha1 or IocType.Md5:
                return null;

            case IocType.IpAddress:
                return !IPAddress.TryParse(ioc.Value, out var address) || addressPolicy.IsBlockedIpAddress(address) ? internalName
                    : PublicResolvers.Contains(address.ToString()) ? "public DNS resolver"
                    : null;

            case IocType.Domain:
                return IsProtectedHost(ioc.Value) ? ownDomain
                    : IsInternal(ioc.Value) ? internalName
                    : WellKnownDomains.IsUsedByMany(ioc.Value) ? sharedPlatform
                    : null;

            case IocType.Url when Uri.TryCreate(ioc.Value, UriKind.Absolute, out var uri):
                // A specific page on a shared platform is precise enough to act on; its root is not.
                return IsProtectedHost(uri.SafeHost()) ? ownDomain
                    : IsInternal(uri.SafeHost()) ? internalName
                    : WellKnownDomains.IsUsedByMany(uri.SafeHost()) && (uri.AbsolutePath.Trim('/', '*').Length == 0 || IsToldApartInTheBrowser(uri)) ? sharedPlatform
                    : null;

            case IocType.Email:
                return "may be a recipient rather than the sender";

            default:
                return "not an observable indicator";
        }
    }

    /// <summary>
    /// True when only what follows the "#" says which page is meant, as in "https://web.telegram.org/k/#@name". Nobody but the
    /// browser sees that part, so an action would hit the whole site. A hoster has the page in front of it.
    /// </summary>
    private static bool IsToldApartInTheBrowser(Uri uri) =>
        uri.Fragment.Length > 1 && !WellKnownDomains.SendsOn(uri.SafeHost()) && !WellKnownDomains.HoldsWorkOfOthers(uri.SafeHost());

    /// <summary>The same addresses and names lead somewhere else in every network, and the inspection never opens them.</summary>
    private bool IsInternal(string host) =>
        IPAddress.TryParse(host, out var address) ? addressPolicy.IsBlockedIpAddress(address) : IsInsideNetwork(host);

    /// <summary>True for private addresses and for names that nobody can register, such as "intranet" and "files.local".</summary>
    public static bool IsInsideNetwork(string host) => !NetworkShare.IsExternal($@"\\{host}\", []);

    public IReadOnlyList<ExtractedIoc> SelectPublishable(InvestigationCase investigationCase)
    {
        if (investigationCase.Resolution is { Classification: CaseClassification.TruePositive, MaliciousIndicators: { } named })
        {
            // Whoever has looked at the case knows more than the checks, in both directions. What is never published stays so.
            var values = named.ToHashSet(IndicatorComparer.Instance);
            return investigationCase.ExtractedIocs.Where(ioc => values.Contains(ioc.Value) && GetRefusal(ioc) is null).Take(MaxPublishedPerCase).ToList();
        }

        return investigationCase.AssertsMaliciousActivity ? SelectByEvidence(investigationCase) : [];
    }

    public IReadOnlyList<ExtractedIoc> SelectByEvidence(InvestigationCase investigationCase)
    {
        static bool IsBad(ThreatVerdict verdict) => verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious;
        static string? HostOf(string? url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.SafeHost() : null;

        var evidence = new HashSet<string>(IndicatorComparer.Instance);
        evidence.UnionWith(investigationCase.PhishingInspections.Where(i => IsBad(i.Verdict)).Select(i => i.OriginalUrl));

        // Nobody will see the same email file again, because each copy has its own headers
        evidence.UnionWith(investigationCase.ArtifactAnalyses.Where(a => IsBad(a.Verdict) && a.Email is null).SelectMany(a => new[] { a.Sha256, a.Sha1, a.Md5 }));
        evidence.UnionWith(investigationCase.CyberbroReport?.EngineResults
            .Where(e => e.Verdict == ThreatVerdict.Malicious).Select(e => e.Indicator) ?? []);

        // A whole site is a much broader claim than one of its pages, so it takes a malicious verdict and no redirect to
        // another site. Phishing pages send scanners on to the genuine brand, and genuine sites have open redirects.
        evidence.UnionWith(investigationCase.PhishingInspections
            .Where(i => i.Verdict == ThreatVerdict.Malicious)
            .Where(i => i.FinalUrl is null || string.Equals(HostOf(i.OriginalUrl), HostOf(i.FinalUrl), StringComparison.OrdinalIgnoreCase))
            .Select(i => HostOf(i.OriginalUrl))
            .OfType<string>());

        return investigationCase.ExtractedIocs
            .Where(ioc => evidence.Contains(ioc.Value) && GetRefusal(ioc) is null)
            .Take(MaxPublishedPerCase)
            .ToList();
    }

    public bool IsProtectedHost(string host)
    {
        var portalHost = Uri.TryCreate(sentinelOptions.Value.PublicPortalBaseUrl, UriKind.Absolute, out var portal) ? portal.SafeHost() : string.Empty;
        return WellKnownDomains.IsWithin(host, [portalHost]) || WellKnownDomains.IsOfOrganisation(host, defenderOptions.Value.ProtectedDomains);
    }
}

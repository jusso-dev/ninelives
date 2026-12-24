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
    // Acting on a public resolver would affect name resolution for whole sites.
    private static readonly string[] PublicResolvers =
        ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"];

    public string? GetRefusal(ExtractedIoc ioc)
    {
        const string ownDomain = "belongs to your organisation";
        const string sharedPlatform = "shared platform your organisation depends on";

        switch (ioc.Type)
        {
            case IocType.Sha256 or IocType.Sha1 or IocType.Md5:
                return null;

            case IocType.IpAddress:
                return !IPAddress.TryParse(ioc.Value, out var address) || addressPolicy.IsBlockedIpAddress(address) ? "private or reserved address"
                    : PublicResolvers.Contains(address.ToString()) ? "public DNS resolver"
                    : null;

            case IocType.Domain:
                return IsProtectedHost(ioc.Value) ? ownDomain
                    : WellKnownDomains.Contains(ioc.Value) ? sharedPlatform
                    : null;

            case IocType.Url when Uri.TryCreate(ioc.Value, UriKind.Absolute, out var uri):
                // A specific page on a shared platform is precise enough to act on; its root is not.
                return IsProtectedHost(uri.IdnHost) ? ownDomain
                    : WellKnownDomains.Contains(uri.IdnHost) && uri.AbsolutePath.Length <= 1 ? sharedPlatform
                    : null;

            case IocType.Email:
                return "may be a recipient rather than the sender";

            default:
                return "not an observable indicator";
        }
    }

    private bool IsProtectedHost(string host)
    {
        var portalHost = Uri.TryCreate(sentinelOptions.Value.PublicPortalBaseUrl, UriKind.Absolute, out var portal) ? portal.IdnHost : string.Empty;
        return WellKnownDomains.IsWithin(host, defenderOptions.Value.ProtectedDomains.Append(portalHost));
    }
}

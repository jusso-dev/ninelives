using System.Text;
using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed class PhishingInspector : IPhishingInspector
{
    internal const string PersonalActionNotice = "looks like a personal one-click action";

    /// <summary>True when a URL was deliberately skipped as a personal one-click action link rather than failing to answer.</summary>
    public static bool IsPersonalActionSkipped(PhishingInspectionResult result) =>
        result.Findings.Any(f => f.Contains(PersonalActionNotice, StringComparison.OrdinalIgnoreCase));

    private const int MaxRedirects = 8;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);

    // Cheap or free registrations that phishing campaigns favour
    private static readonly FrozenSet<string> SuspiciousTlds = FrozenSet.ToFrozenSet(
    [
        "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "work", "support", "cam", "loan",
        "sbs", "cfd", "cyou", "icu", "bond", "lol", "quest", "buzz", "rest", "monster", "skin", "hair", "makeup",
        "beauty", "autos", "boats", "homes", "pics", "mom"
    ], StringComparer.OrdinalIgnoreCase);

    private static readonly string[] CredentialHarvestingHints =
    [
        "login", "signin", "verify", "oauth", "mfa", "token", "password", "sso"
    ];

    // Fixed single-host SSO identity providers only (never multi-tenant wildcards such as *.okta.com or *.auth0.com,
    // where an attacker can register their own tenant subdomain).
    private static readonly FrozenSet<string> TrustedSignInHosts = FrozenSet.ToFrozenSet(
    [
        "login.microsoftonline.com", "login.live.com", "login.microsoft.com",
        "accounts.google.com", "appleid.apple.com", "idmsa.apple.com",
        "login.salesforce.com"
    ], StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// True when two different final hosts on repeat checks of the same link are expected for an honest site rather than
    /// cloaking: same owner, same known brand, same organisation's protected domains, same non-brand vendor name across
    /// .com and national ccTLDs (excluding multi-tenant hosters and suspicious TLDs), or a benign redirect from a
    /// non-hoster, non-suspicious original site to a fixed trusted SSO identity provider.
    /// </summary>
    public static bool AreExpectedRepeatDestinations(
        PhishingInspectionResult kept,
        PhishingInspectionResult other,
        IReadOnlyCollection<string>? ownDomains = null)
    {
        var keptHost = HostOf(kept.FinalUrl);
        var otherHost = HostOf(other.FinalUrl);
        if (keptHost is null || otherHost is null)
        {
            return true;
        }

        if (AreSameSiteOrOwner(keptHost, otherHost, ownDomains))
        {
            return true;
        }

        // Honest SSO sign-in redirect: both checks are benign, the original URL is on an ordinary site (never a
        // hoster/shortener/suspicious TLD/brand lookalike), one check landed on that original site, and the other
        // redirected to a fixed single-host identity provider (e.g. login.microsoftonline.com when a session expired)
        // without detouring through an unrelated host or carrying an external callback URL (e.g. redirect_uri=evil).
        if (kept.Verdict == ThreatVerdict.Benign &&
            other.Verdict == ThreatVerdict.Benign &&
            HostOf(kept.OriginalUrl) is { } originalHost &&
            IsEligibleSsoOrigin(originalHost, ownDomains))
        {
            if (IsTrustedSignInHost(keptHost) &&
                AreSameSiteOrOwner(otherHost, originalHost, ownDomains) &&
                IsSafeSignInRedirect(kept, originalHost, ownDomains))
            {
                return true;
            }

            if (IsTrustedSignInHost(otherHost) &&
                AreSameSiteOrOwner(keptHost, originalHost, ownDomains) &&
                IsSafeSignInRedirect(other, originalHost, ownDomains))
            {
                return true;
            }
        }

        return false;

        static string? HostOf(string? url) =>
            Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.IdnHost.TrimEnd('.') is { Length: > 0 } host ? host : null;
    }

    private static bool AreSameSiteOrOwner(string host, string other, IReadOnlyCollection<string>? ownDomains)
    {
        var root = GetRegistrableDomain(host);
        var otherRoot = GetRegistrableDomain(other);
        if (string.Equals(root, otherRoot, StringComparison.OrdinalIgnoreCase))
        {
            // Two hosts on the same registrable domain belong to the same owner unless they are different
            // customer tenants on a shared platform (e.g. contoso.sharepoint.com vs attacker.sharepoint.com).
            return WellKnownDomains.HaveSameOwner(host, other);
        }

        // Only treat two different registrable domains as the same brand when neither host is a customer-controlled
        // site or multi-tenant hoster (e.g. contoso.sharepoint.com vs attacker.blob.core.windows.net are both on
        // Microsoft domains but belong to different tenants).
        if (!IsCustomerOrSharedHost(host) &&
            !IsCustomerOrSharedHost(other) &&
            BrandImpersonation.HaveSameBrand(root, otherRoot))
        {
            return true;
        }

        var hostIsOwn = ownDomains is { Count: > 0 } && WellKnownDomains.IsOfOrganisation(host, ownDomains);
        var otherIsOwn = ownDomains is { Count: > 0 } && WellKnownDomains.IsOfOrganisation(other, ownDomains);
        if (hostIsOwn && otherIsOwn)
        {
            return true;
        }

        // Never fall through to the regional-TLD heuristic for known brands, brand lookalikes/typos, unowned brand
        // ccTLDs (e.g. docusign.eu <-> docusign.cn, micros0ft.com <-> micros0ft.de), or the organisation's own name
        // under unowned ccTLDs (e.g. contoso.co.uk <-> contoso.de when only contoso.com is protected).
        if (hostIsOwn ||
            otherIsOwn ||
            BrandImpersonation.IsOfKnownBrand(root) ||
            BrandImpersonation.IsOfKnownBrand(otherRoot) ||
            MatchesBrandOrOrganisationImpersonation(host, root, ownDomains) ||
            MatchesBrandOrOrganisationImpersonation(other, otherRoot, ownDomains))
        {
            return false;
        }

        // Same non-brand vendor across .com and national ccTLDs (e.g. vendor.com <-> vendor.co.uk or vendor.de),
        // excluding hosters, shorteners, carriers, suspicious TLDs, and short generic labels.
        if (!IsCustomerOrSharedHost(host) &&
            !IsCustomerOrSharedHost(other) &&
            SplitRegistrableDomain(root) is { Label.Length: >= 4 } first &&
            SplitRegistrableDomain(otherRoot) is { Label.Length: >= 4 } second &&
            string.Equals(first.Label, second.Label, StringComparison.OrdinalIgnoreCase) &&
            IsRegionalOrComTld(first.Tld) &&
            IsRegionalOrComTld(second.Tld))
        {
            return true;
        }

        return false;
    }

    private static bool MatchesBrandOrOrganisationImpersonation(string host, string registrableDomain, IReadOnlyCollection<string>? ownDomains)
    {
        var brands = ownDomains is { Count: > 0 } ? BrandImpersonation.WithNamesOf(ownDomains) : null;
        var unicodeHost = host.Contains("xn--", StringComparison.OrdinalIgnoreCase) ? ToUnicodeHost(new IdnMapping(), host) : host;
        var unicodeRoot = registrableDomain.Contains("xn--", StringComparison.OrdinalIgnoreCase) ? ToUnicodeHost(new IdnMapping(), registrableDomain) : registrableDomain;
        return BrandImpersonation.Find(unicodeHost, unicodeRoot, string.Empty, brands).Match != BrandMatch.None;
    }

    private static readonly FrozenSet<string> SignInRedirectParameters = FrozenSet.ToFrozenSet(
    [
        "redirect_uri", "redirect_url", "redirect", "redir", "returnurl", "return_url", "return",
        "returl", "starturl", "post_logout_redirect_uri",
        "continue", "wreply", "relaystate", "next", "url", "target", "goto", "r", "ru", "u", "callback"
    ], StringComparer.OrdinalIgnoreCase);

    private static bool IsSafeSignInRedirect(PhishingInspectionResult signInCheck, string originalHost, IReadOnlyCollection<string>? ownDomains)
    {
        // Every hop in the redirect chain must stay on the original site/owner or a fixed trusted sign-in host,
        // AND no intermediate hop (such as an OAuth authorize hop before an opaque login context redirect) may
        // carry an external callback parameter.
        foreach (var hop in signInCheck.RedirectChain)
        {
            if (Uri.TryCreate(hop, UriKind.Absolute, out var hopUri))
            {
                var hopHost = hopUri.IdnHost.TrimEnd('.');
                if (hopHost.Length > 0 &&
                    !IsTrustedSignInHost(hopHost) &&
                    !AreSameSiteOrOwner(hopHost, originalHost, ownDomains))
                {
                    return false;
                }

                if (!AreCallbackParametersSafe(hopUri, originalHost, ownDomains, depth: 0))
                {
                    return false;
                }
            }
        }

        if (!Uri.TryCreate(signInCheck.FinalUrl, UriKind.Absolute, out var finalUri))
        {
            return false;
        }

        return AreCallbackParametersSafe(finalUri, originalHost, ownDomains, depth: 0);
    }

    private static bool AreCallbackParametersSafe(Uri uri, string originalHost, IReadOnlyCollection<string>? ownDomains, int depth)
    {
        if (depth > 2)
        {
            return false;
        }

        foreach (var querySource in new[] { uri.Query, uri.Fragment })
        {
            if (string.IsNullOrEmpty(querySource))
            {
                continue;
            }

            var trimmed = querySource.TrimStart('?', '#');
            var qIndex = trimmed.IndexOf('?');
            var eqIndex = trimmed.IndexOf('=');
            // Only strip a hash-route prefix (e.g. #/route?redirect_uri=...) when '?' appears before any '=';
            // otherwise '?' belongs inside a callback parameter value (e.g. #redirect_uri=https://evil.org/p?a=1).
            if (querySource[0] == '#' && qIndex >= 0 && (eqIndex < 0 || qIndex < eqIndex))
            {
                trimmed = trimmed[(qIndex + 1)..];
            }

            foreach (var part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = part.IndexOf('=');
                if (eq <= 0)
                {
                    continue;
                }

                var key = Uri.UnescapeDataString(part[..eq]).Trim();
                if (!SignInRedirectParameters.Contains(key))
                {
                    continue;
                }

                var rawValue = part[(eq + 1)..].Replace('+', ' ');
                var decoded = rawValue;
                for (var i = 0; i < 4; i++)
                {
                    try
                    {
                        var next = Uri.UnescapeDataString(decoded);
                        if (string.Equals(next, decoded, StringComparison.Ordinal))
                        {
                            break;
                        }

                        decoded = next;
                    }
                    catch (UriFormatException)
                    {
                        break;
                    }
                }

                decoded = decoded.Trim();
                if (decoded.StartsWith("/\\", StringComparison.Ordinal) || decoded.StartsWith(@"\\", StringComparison.Ordinal))
                {
                    return false;
                }

                if (decoded.StartsWith("//", StringComparison.Ordinal))
                {
                    decoded = "https:" + decoded;
                }

                Uri? callbackUri = null;
                if (decoded.StartsWith('/') && !decoded.StartsWith("//", StringComparison.Ordinal))
                {
                    // Root-relative callbacks (e.g. RelayState=/cases) stay on the containing HTTP(S) host.
                    // Resolve them against `uri` before Uri.TryCreate(..., UriKind.Absolute), which parses
                    // leading-'/' strings as implicit file:// URIs on Linux.
                    if (!Uri.TryCreate(uri, decoded, out callbackUri))
                    {
                        return false;
                    }
                }
                else
                {
                    Uri.TryCreate(decoded, UriKind.Absolute, out callbackUri);
                }

                if (callbackUri is not null)
                {
                    if (callbackUri.Scheme is not ("http" or "https"))
                    {
                        return false;
                    }

                    var callbackHost = callbackUri.IdnHost.TrimEnd('.');
                    if (callbackHost.Length == 0 ||
                        (!IsTrustedSignInHost(callbackHost) && !AreSameSiteOrOwner(callbackHost, originalHost, ownDomains)))
                    {
                        return false;
                    }

                    if (!AreCallbackParametersSafe(callbackUri, originalHost, ownDomains, depth + 1))
                    {
                        return false;
                    }
                }
            }
        }

        return true;
    }

    private static bool IsCustomerOrSharedHost(string host) =>
        WellKnownDomains.SendsOn(host) ||
        WellKnownDomains.HoldsWorkOfOthers(host) ||
        WellKnownDomains.IsSiteOfCustomer(host);

    private static bool IsEligibleSsoOrigin(string host, IReadOnlyCollection<string>? ownDomains)
    {
        if (WellKnownDomains.SendsOn(host) ||
            WellKnownDomains.HoldsWorkOfOthers(host) ||
            WellKnownDomains.IsSiteOfCustomer(host))
        {
            return false;
        }

        var root = GetRegistrableDomain(host);
        if (PublicSuffixes.IsOfHoster(root))
        {
            return false;
        }

        if (MatchesBrandOrOrganisationImpersonation(host, root, ownDomains))
        {
            return false;
        }

        return SplitRegistrableDomain(root) is { } parts && !IsSuspiciousTld(parts.Tld);
    }

    private static bool IsTrustedSignInHost(string host) =>
        TrustedSignInHosts.Contains(host.Trim().TrimEnd('.'));

    private static (string Label, string Tld)? SplitRegistrableDomain(string registrableDomain)
    {
        var dot = registrableDomain.IndexOf('.');
        return dot > 0 && dot < registrableDomain.Length - 1
            ? (registrableDomain[..dot], registrableDomain[(dot + 1)..])
            : null;
    }

    private static bool IsSuspiciousTld(string tld)
    {
        if (SuspiciousTlds.Contains(tld))
        {
            return true;
        }

        var lastDot = tld.LastIndexOf('.');
        return lastDot >= 0 && SuspiciousTlds.Contains(tld[(lastDot + 1)..]);
    }

    private static bool IsRegionalOrComTld(string tld) =>
        !IsSuspiciousTld(tld) && (string.Equals(tld, "com", StringComparison.OrdinalIgnoreCase) || BrandImpersonation.IsNationalEnding(tld));

    private readonly ISsrfGuard _ssrfGuard;
    private readonly AnswerReader _answers;
    private readonly IReadOnlyList<Brand> _brands;
    private readonly IReadOnlyCollection<string> _ownDomains;
    private readonly Func<TlsCaptureState, List<string>, HttpMessageHandler>? _customHandlerFactory;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolveHost = Dns.GetHostAddressesAsync;

    /// <summary>The proxy of the system (HTTPS_PROXY and the like), through which some servers have to go.</summary>
    internal IWebProxy Proxy { get; init; } = HttpClient.DefaultProxy;

    /// <param name="analyzer">For files that a link downloads. Without one, they are reported as not analysed.</param>
    /// <param name="ownDomains">The domains of the organisation, whose name attackers imitate first of all.</param>
    public PhishingInspector(ISsrfGuard ssrfGuard, IStaticArtifactAnalyzer? analyzer = null, IReadOnlyCollection<string>? ownDomains = null)
    {
        _ownDomains = ownDomains ?? [];
        _brands = BrandImpersonation.WithNamesOf(_ownDomains);
        _ssrfGuard = ssrfGuard ?? throw new ArgumentNullException(nameof(ssrfGuard));
        _answers = new AnswerReader(analyzer, ownDomains);
    }

    internal PhishingInspector(ISsrfGuard ssrfGuard, Func<string, CancellationToken, Task<IPAddress[]>> resolveHost)
        : this(ssrfGuard)
    {
        _resolveHost = resolveHost;
        Proxy = new WebProxy();
    }

    internal PhishingInspector(
        ISsrfGuard ssrfGuard,
        Func<TlsCaptureState, List<string>, HttpMessageHandler> customHandlerFactory,
        IStaticArtifactAnalyzer? analyzer = null)
        : this(ssrfGuard, analyzer)
    {
        _customHandlerFactory = customHandlerFactory ?? throw new ArgumentNullException(nameof(customHandlerFactory));
    }

    public async Task<PhishingInspectionResult> InspectAsync(string url, CancellationToken ct = default)
    {
        var inspectedAt = DateTimeOffset.UtcNow;
        var redirectChain = new List<string>();
        var resolvedIps = new List<string>();
        var resolvedIpSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var findings = new List<string>();
        var tlsState = new TlsCaptureState();

        void RecordIps(IEnumerable<string> addresses)
        {
            foreach (var addr in addresses)
            {
                if (resolvedIpSet.Add(addr))
                {
                    resolvedIps.Add(addr);
                }
            }
        }

        var initialValidation = await _ssrfGuard.ValidateUrlAsync(url, ct).ConfigureAwait(false);
        RecordIps(initialValidation.ResolvedAddresses);

        if (initialValidation.HostNotFound)
        {
            findings.Add($"The site could not be opened. {initialValidation.Reason}");
            var unresolved = EvaluateHeuristics(url, finalUrl: null, redirectChain, tlsState, inspectedAt, findings, isBlocked: false);
            return new PhishingInspectionResult(
                url, FinalUrl: null, redirectChain, resolvedIps, TlsSubject: null, TlsIssuer: null, TlsValidFromUtc: null,
                TlsValidToUtc: null, unresolved.IsPunycode, HttpStatusCode: 0, findings, unresolved.RiskScore,
                WithoutResponse(unresolved.Verdict), inspectedAt);
        }

        if (!initialValidation.IsAllowed)
        {
            var reason = initialValidation.Reason ?? "Blocked by SSRF Guard.";
            if (LeadsIntoNetwork(url))
            {
                // Emails and shortcuts inside an organisation lead to its own servers every day, and nobody outside can answer there
                findings.Add($"The link leads to an address inside a network, so it was not opened and what is there {AnalysisGap.Marker}. {reason}");
                return new PhishingInspectionResult(
                    url, FinalUrl: null, redirectChain, resolvedIps, TlsSubject: null, TlsIssuer: null, TlsValidFromUtc: null, TlsValidToUtc: null,
                    IsPunycode: false, HttpStatusCode: 0, findings, RiskScore: 0, ThreatVerdict.Unknown, inspectedAt, BlockedReason: reason);
            }

            findings.Add($"SSRF Guard blocked target URL: {reason}");

            var blockedHeuristics = EvaluateHeuristics(
                url,
                finalUrl: null,
                redirectChain,
                tlsState,
                inspectedAt,
                findings,
                isBlocked: true);

            return new PhishingInspectionResult(
                OriginalUrl: url,
                FinalUrl: null,
                RedirectChain: redirectChain,
                ResolvedIpAddresses: resolvedIps,
                TlsSubject: null,
                TlsIssuer: null,
                TlsValidFromUtc: null,
                TlsValidToUtc: null,
                IsPunycode: blockedHeuristics.IsPunycode,
                HttpStatusCode: 0,
                Findings: findings,
                RiskScore: blockedHeuristics.RiskScore,
                Verdict: blockedHeuristics.Verdict,
                InspectedAtUtc: inspectedAt,
                BlockedReason: reason);
        }

        // Recognized personal one-click state-changing link patterns (unsubscribe, workflow approval, password reset,
        // meeting RSVP) carrying a query parameter or opaque path token are skipped during automatic fetching so
        // NineLives avoids acting on those recognized patterns or burning their tokens. URL heuristics still run and
        // Benign is lifted to Unknown; unrecognized custom URL patterns may still be fetched like any other link.
        if (Uri.TryCreate(url.Trim(), UriKind.Absolute, out var parsedInitial) && IsPersonalActionLink(parsedInitial))
        {
            findings.Add($"The link {PersonalActionNotice} (unsubscribe, approval, password reset, or meeting reply), so it was not opened automatically and what is there {AnalysisGap.Marker}.");
            var actionHeuristics = EvaluateHeuristics(
                url,
                finalUrl: null,
                redirectChain,
                tlsState,
                inspectedAt,
                findings,
                isBlocked: false);

            return new PhishingInspectionResult(
                OriginalUrl: url,
                FinalUrl: null,
                RedirectChain: redirectChain,
                ResolvedIpAddresses: resolvedIps,
                TlsSubject: null,
                TlsIssuer: null,
                TlsValidFromUtc: null,
                TlsValidToUtc: null,
                IsPunycode: actionHeuristics.IsPunycode,
                HttpStatusCode: 0,
                Findings: findings,
                RiskScore: actionHeuristics.RiskScore,
                Verdict: WithoutResponse(actionHeuristics.Verdict),
                InspectedAtUtc: inspectedAt);
        }

        // Track the proxy endpoint for the active hop only (never across redirects) so a later hop that bypasses
        // the proxy cannot match an earlier hop's proxy host:port and skip connection-time SSRF validation.
        (string Host, int Port)? activeHopProxy = null;
        bool IsProxy(DnsEndPoint endPoint) =>
            activeHopProxy is { } proxy &&
            string.Equals(proxy.Host, endPoint.Host, StringComparison.OrdinalIgnoreCase) &&
            proxy.Port == endPoint.Port;

        string? blockedReason = null;
        string currentUrl = url.Trim();
        string? finalUrl = currentUrl;
        int httpStatusCode = 0;

        using var handler = _customHandlerFactory is not null
            ? _customHandlerFactory(tlsState, resolvedIps)
            : CreateHardenedHandler(tlsState, RecordIps, IsProxy);

        using var httpClient = new HttpClient(handler, disposeHandler: false)
        {
            Timeout = RequestTimeout
        };
        PageEvidence? page = null;
        var hasSeenTheEnd = false;
        string? unfinishedReason = null;

        var visit = new BrowserVisit(inspectedAt);
        var visited = new HashSet<string>(StringComparer.Ordinal);
        Uri? previousPage = null;

        for (var hop = 0; hop <= MaxRedirects; hop++)
        {
            if (hop > 0)
            {
                var hopValidation = await _ssrfGuard.ValidateUrlAsync(currentUrl, ct).ConfigureAwait(false);
                RecordIps(hopValidation.ResolvedAddresses);

                if (hopValidation.HostNotFound)
                {
                    findings.Add($"Redirect hop {hop} could not be opened. {hopValidation.Reason}");
                    unfinishedReason = $"Redirect hop {hop} could not be resolved, so the destination page {AnalysisGap.Marker}. Try Re-check Links later or open the link in a detonation chamber.";
                    break;
                }

                if (!hopValidation.IsAllowed)
                {
                    blockedReason = hopValidation.Reason ?? $"Redirect hop {hop} blocked by SSRF Guard.";
                    findings.Add($"Redirect hop {hop} blocked by SSRF Guard: {blockedReason}");
                    break;
                }
            }

            redirectChain.Add(currentUrl);
            visited.Add(visit.PlaceOf(currentUrl));
            finalUrl = currentUrl;

            var address = new Uri(currentUrl);
            activeHopProxy = !Proxy.IsBypassed(address) && Proxy.GetProxy(address) is { } proxy
                ? (proxy.IdnHost.ToLowerInvariant(), proxy.Port)
                : null;

            using var request = visit.Request(address, previousPage);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(RequestTimeout);

            HttpResponseMessage response;
            try
            {
                response = await httpClient
                    .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                    .ConfigureAwait(false);
            }
            catch (SsrfBlockedException ssrfEx)
            {
                blockedReason = ssrfEx.Message;
                findings.Add($"Connection-time SSRF protection blocked hop {hop}: {ssrfEx.Message}");
                break;
            }
            catch (HttpRequestException ex) when (ex.InnerException is SsrfBlockedException ssrfInner)
            {
                blockedReason = ssrfInner.Message;
                findings.Add($"Connection-time SSRF protection blocked hop {hop}: {ssrfInner.Message}");
                break;
            }
            catch (HttpRequestException ex) when (ex.InnerException is AuthenticationException || tlsState.HasInvalidCertificate)
            {
                findings.Add($"TLS handshake rejected invalid certificate: {tlsState.PolicyErrors} ({ex.Message})");
                unfinishedReason = $"A TLS certificate error stopped the redirect chain at hop {hop}, so the destination page {AnalysisGap.Marker}. Open the link in a detonation chamber if needed.";
                break;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                findings.Add($"Request timed out after {RequestTimeout.TotalSeconds:0}s at hop {hop}.");
                unfinishedReason = $"The redirect chain timed out at hop {hop}, so the destination page {AnalysisGap.Marker}. Try Re-check Links or open the link in a detonation chamber.";
                break;
            }
            catch (HttpRequestException ex)
            {
                findings.Add($"HTTP inspection error at hop {hop}: {ex.Message}");
                unfinishedReason = $"A connection error stopped the redirect chain at hop {hop}, so the destination page {AnalysisGap.Marker}. Try Re-check Links or open the link in a detonation chamber.";
                break;
            }

            using (response)
            {
                httpStatusCode = (int)response.StatusCode;
                visit.Keep(address, response);
                var isRedirect = IsRedirectStatus(response.StatusCode) && response.Headers.Location is not null;
                var current = isRedirect ? null : await _answers.ReadAsync(response, new Uri(currentUrl), timeoutCts.Token, ct).ConfigureAwait(false);
                page = PageEvidence.Stronger(page, current);

                if (isRedirect || current?.RefreshTarget is not null)
                {
                    if (hop >= MaxRedirects)
                    {
                        findings.Add($"Redirect chain exceeded maximum allowed hops ({MaxRedirects}).");
                        unfinishedReason = $"Stopped after {MaxRedirects} redirects, so the destination page {AnalysisGap.Marker}. Open the link in a detonation chamber to see where it lands.";
                        break;
                    }

                    if (!Uri.TryCreate(currentUrl, UriKind.Absolute, out var baseUri) ||
                        !(isRedirect
                            ? Uri.TryCreate(baseUri, response.Headers.Location, out var nextUri)
                            : Uri.TryCreate(baseUri, current!.RefreshTarget, out nextUri)))
                    {
                        findings.Add("Malformed redirect Location header encountered.");
                        unfinishedReason = $"A malformed redirect stopped the check, so the destination page {AnalysisGap.Marker}. Open the link in a detonation chamber if needed.";
                        break;
                    }

                    var nextUrl = nextUri.AbsoluteUri;
                    if (IsPersonalActionLink(nextUri))
                    {
                        finalUrl = nextUrl;
                        redirectChain.Add(nextUrl);
                        findings.Add($"Redirect hop {hop + 1} {PersonalActionNotice} (unsubscribe, approval, password reset, or meeting reply), so it was not opened automatically and the destination page {AnalysisGap.Marker}.");
                        break;
                    }

                    if (visited.Contains(visit.PlaceOf(nextUrl)) || (!isRedirect && nextUrl == currentUrl && visit.IsReload(nextUrl)))
                    {
                        if (!isRedirect && string.Equals(nextUrl, currentUrl, StringComparison.Ordinal))
                        {
                            // A page that reloads itself, as status pages and waiting rooms do
                            hasSeenTheEnd = true;
                            findings.AddRange(current!.NoteIfLast is { } reloadNote ? [reloadNote] : []);
                            break;
                        }

                        findings.Add($"Redirect loop detected targeting '{nextUrl}'.");
                        unfinishedReason = $"A redirect loop stopped the check, so the destination page {AnalysisGap.Marker}. Open the link in a detonation chamber if the email looks unexpected.";
                        break;
                    }

                    previousPage = isRedirect ? previousPage : address;
                    currentUrl = nextUrl;
                    continue;
                }

                hasSeenTheEnd = true;
                findings.AddRange(current?.NoteIfLast is { } note ? [note] : []);
                break;
            }
        }

        // When a redirect chain stops before reaching a final page (max hops, loop, malformed Location, or a
        // hop >= 1 timeout/DNS/TLS/HTTP error after an initial 3xx), record an explicit AnalysisGap naming why
        // it stopped and the next step for the analyst so reports never claim everything was checked.
        if (!hasSeenTheEnd && httpStatusCode != 0 && blockedReason is null && !findings.Any(AnalysisGap.IsIn))
        {
            findings.Add(unfinishedReason ?? $"The redirect chain did not finish, so the destination page {AnalysisGap.Marker}. Try Re-check Links or open the link in a detonation chamber.");
        }

        // Deduplicate any IPs added via custom handler
        if (_customHandlerFactory is not null)
        {
            var deduped = new List<string>(resolvedIps.Count);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ip in resolvedIps)
            {
                if (seen.Add(ip))
                {
                    deduped.Add(ip);
                }
            }

            resolvedIps = deduped;
        }

        var heuristics = EvaluateHeuristics(
            url,
            finalUrl,
            redirectChain,
            tlsState,
            inspectedAt,
            findings,
            isBlocked: blockedReason is not null,
            page);

        return new PhishingInspectionResult(
            OriginalUrl: url,
            FinalUrl: finalUrl,
            RedirectChain: redirectChain,
            ResolvedIpAddresses: resolvedIps,
            TlsSubject: tlsState.Subject,
            TlsIssuer: tlsState.Issuer,
            TlsValidFromUtc: tlsState.ValidFromUtc,
            TlsValidToUtc: tlsState.ValidToUtc,
            IsPunycode: heuristics.IsPunycode,
            HttpStatusCode: httpStatusCode,
            Findings: findings,
            RiskScore: heuristics.RiskScore,
            Verdict: !hasSeenTheEnd || findings.Any(AnalysisGap.IsIn) ? WithoutResponse(heuristics.Verdict) : heuristics.Verdict,
            InspectedAtUtc: inspectedAt,
            BlockedReason: blockedReason,
            Download: page?.Download);
    }

    /// <summary>
    /// True when a URL points to a personal one-click state-changing endpoint (unsubscribe/opt-out, workflow approval,
    /// password reset/magic link, email verification, or meeting RSVP) carrying either query parameters or an embedded
    /// path token so an automatic GET could act in the recipient's name or consume a single-use token.
    /// </summary>
    internal static bool IsPersonalActionLink(Uri uri)
    {
        var hasQuery = !string.IsNullOrEmpty(uri.Query) && uri.Query != "?";
        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < segments.Length; i++)
        {
            var seg = segments[i].ToLowerInvariant();
            if (!PersonalActionPathSegments.Contains(seg))
            {
                continue;
            }

            if (hasQuery)
            {
                return true;
            }

            // Catch path-token endpoints such as /reset-password/<token> or /unsubscribe/<token> (long opaque token segment).
            if (i + 1 < segments.Length && LooksLikePathToken(segments[i + 1]))
            {
                return true;
            }
        }

        if (!hasQuery)
        {
            return false;
        }

        foreach (var part in uri.Query.TrimStart('?').Split(['&', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            var key = part[..eq].Trim().TrimStart('?').ToLowerInvariant();
            var value = part[(eq + 1)..].Trim().ToLowerInvariant();
            if (key is "action" or "cmd" or "op" && value is "unsubscribe" or "optout" or "opt-out" or "approve" or "reject" or "decline" or "accept" or "cancel" or "revoke" or "reset" or "confirm")
            {
                return true;
            }

            if (key is "response" or "rsvp" && value is "accept" or "decline" or "tentative" or "yes" or "no")
            {
                return true;
            }
        }

        return false;
    }

    private static bool LooksLikePathToken(string segment)
    {
        if (segment.Length < 12)
        {
            return false;
        }

        // Exclude ordinary static web/document page names (e.g. /unsubscribe/index.html or /approval/policy.pdf),
        // while recognizing opaque alphabetic tokens (/reset-password/abcdefghijklmnop), JWT/dotted tokens
        // (/magic-link/header.payload.signature), hex/UUID tokens, and high-entropy slugs.
        var lastDot = segment.LastIndexOf('.');
        if (lastDot > 0 && StaticPageExtensions.Contains(segment[lastDot..]))
        {
            return false;
        }

        return !segment.Contains('-', StringComparison.Ordinal)
            || segment.Length >= 16
            || segment.Any(char.IsAsciiDigit);
    }

    private static readonly FrozenSet<string> StaticPageExtensions = FrozenSet.ToFrozenSet(
    [
        ".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".css", ".js",
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf", ".txt", ".xml", ".json"
    ], StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> PersonalActionPathSegments = FrozenSet.ToFrozenSet(
    [
        "unsubscribe", "opt-out", "optout", "approve", "approval", "reject", "decline",
        "reset-password", "password-reset", "resetpassword", "forgot-password", "magic-link",
        "confirm-email", "verify-email", "email-confirm", "rsvp"
    ], StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// True for private addresses, for names that nobody can register, and for servers of the organisation. Not for the service
    /// of a cloud that gives out passwords, which only an attack names.
    /// </summary>
    private bool LeadsIntoNetwork(string url) =>
        Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" && uri.UserInfo.Length == 0 && uri.SafeHost().TrimEnd('.') is { Length: > 0 } host &&
        !IsServiceOfCloud(host) &&
        (WellKnownDomains.IsWithin(host, _ownDomains) || IndicatorPolicy.IsInsideNetwork(host));

    /// <summary>These answer every cloud machine, and with some of them the answer is a password.</summary>
    private static bool IsServiceOfCloud(string host)
    {
        if (IPAddress.TryParse(host, out var address))
        {
            address = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
            return address.IsIPv6LinkLocal || address.ToString() is var text && (text.StartsWith("169.254.", StringComparison.Ordinal) || text is "100.100.100.200" or "168.63.129.16" or "192.0.0.192" or "fd00:ec2::254" or "fd20:ce::254");
        }

        return host.Split('.')[0].ToLowerInvariant() is "metadata" or "instance-data" or "wireserver";
    }

    /// <summary>The address alone can be suspicious, but a site that was not seen, or not all of it, was not seen to be harmless.</summary>
    private static ThreatVerdict WithoutResponse(ThreatVerdict verdict) =>
        verdict == ThreatVerdict.Benign ? ThreatVerdict.Unknown : verdict;

    internal SocketsHttpHandler CreateHardenedHandler(
        TlsCaptureState tlsState,
        Action<IEnumerable<string>> recordIps,
        Func<DnsEndPoint, bool> isProxyAt)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            // Do not leak ASP.NET Core W3C traceparent/tracestate/baggage headers to untrusted sites being inspected;
            // real browsers never send them on top-level navigations, so sending them acts as a scanner fingerprint.
            ActivityHeadersPropagator = null,

            // A cookie can have any letters, and it has to come back as it was
            RequestHeaderEncodingSelector = (_, _) => Encoding.Latin1,
            ResponseHeaderEncodingSelector = (_, _) => Encoding.Latin1,
            Proxy = Proxy,
            ConnectTimeout = RequestTimeout,
            PooledConnectionLifetime = TimeSpan.FromSeconds(30),
            ConnectCallback = async (context, ct) =>
            {
                var host = context.DnsEndPoint.Host;
                var isProxy = isProxyAt(context.DnsEndPoint);
                if (!isProxy && !_ssrfGuard.IsAllowedWebPort(context.DnsEndPoint.Port))
                {
                    throw new SsrfBlockedException(
                        $"Connection-time SSRF protection blocked disallowed port {context.DnsEndPoint.Port.ToString(CultureInfo.InvariantCulture)} for '{host}'.");
                }

                IPAddress[] addresses;

                if (IPAddress.TryParse(host, out var literalIp))
                {
                    addresses = [literalIp];
                }
                else
                {
                    addresses = await _resolveHost(host, ct).ConfigureAwait(false);
                }

                if (addresses.Length == 0)
                {
                    throw new SsrfBlockedException($"DNS re-validation returned no IP addresses for '{host}'.");
                }

                var ipStrings = new string[addresses.Length];
                for (var i = 0; i < addresses.Length; i++)
                {
                    ipStrings[i] = addresses[i].ToString();
                    if (!isProxy && _ssrfGuard.IsBlockedIpAddress(addresses[i]))
                    {
                        recordIps(ipStrings[..(i + 1)]);
                        throw new SsrfBlockedException(
                            $"DNS rebinding protection blocked connection to '{host}' resolving to '{addresses[i]}'.");
                    }
                }

                if (!isProxy)
                {
                    recordIps(ipStrings);
                }

                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true
                };

                try
                {
                    await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };

        handler.SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, certificate, _, sslPolicyErrors) =>
            {
                if (certificate is X509Certificate2 cert2)
                {
                    tlsState.Capture(cert2, sslPolicyErrors);
                }
                else if (certificate is not null)
                {
                    tlsState.CaptureBasic(certificate.Subject, certificate.Issuer, sslPolicyErrors);
                }
                else
                {
                    tlsState.MarkInvalid(sslPolicyErrors == SslPolicyErrors.None
                        ? SslPolicyErrors.RemoteCertificateNotAvailable
                        : sslPolicyErrors);
                }

                // Never blindly trust invalid certificates
                return sslPolicyErrors == SslPolicyErrors.None;
            }
        };

        return handler;
    }

    private static bool IsRedirectStatus(HttpStatusCode statusCode)
    {
        return statusCode is HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;
    }

    private (bool IsPunycode, int RiskScore, ThreatVerdict Verdict) EvaluateHeuristics(
        string originalUrl,
        string? finalUrl,
        IReadOnlyList<string> redirectChain,
        TlsCaptureState tlsState,
        DateTimeOffset nowUtc,
        List<string> findings,
        bool isBlocked,
        PageEvidence? page = null)
    {
        var score = 0;
        var isPunycode = false;

        var urlsToInspect = new List<Uri>();
        if (Uri.TryCreate(originalUrl.Trim(), UriKind.Absolute, out var originalUri))
        {
            urlsToInspect.Add(originalUri);
        }

        if (!string.IsNullOrWhiteSpace(finalUrl) &&
            Uri.TryCreate(finalUrl, UriKind.Absolute, out var finalUri) &&
            !urlsToInspect.Any(u => u.AbsoluteUri.Equals(finalUri.AbsoluteUri, StringComparison.OrdinalIgnoreCase)))
        {
            urlsToInspect.Add(finalUri);
        }

        foreach (var hop in redirectChain)
        {
            if (Uri.TryCreate(hop, UriKind.Absolute, out var hopUri) &&
                !urlsToInspect.Any(u => u.AbsoluteUri.Equals(hopUri.AbsoluteUri, StringComparison.OrdinalIgnoreCase)))
            {
                urlsToInspect.Add(hopUri);
            }
        }

        var idn = new IdnMapping();
        var flaggedPunycode = false;
        var flaggedSuspiciousTld = false;
        var pointsForName = 0;
        var flaggedExcessiveStructure = false;
        var flaggedIpLiteral = false;
        var flaggedNonHttpsOrBadTls = false;
        var flaggedCredHarvest = false;

        foreach (var uri in urlsToInspect)
        {
            var rawHost = uri.DnsSafeHost.TrimEnd('.');
            var asciiHost = rawHost;
            try
            {
                asciiHost = idn.GetAscii(rawHost);
            }
            catch (ArgumentException)
            {
                // Keep raw host if IDN mapping fails
            }

            // 1. Punycode / IDN detection (+25)
            if (!flaggedPunycode &&
                (asciiHost.Contains("xn--", StringComparison.OrdinalIgnoreCase) ||
                 rawHost.Contains("xn--", StringComparison.OrdinalIgnoreCase) ||
                 !string.Equals(rawHost, asciiHost, StringComparison.OrdinalIgnoreCase)))
            {
                flaggedPunycode = true;
                isPunycode = true;
                score += 25;
                findings.Add($"Punycode / IDN homograph indicator detected in host '{rawHost}' ({asciiHost}).");
            }

            var isIpLiteral = uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 ||
                              IPAddress.TryParse(rawHost, out _);

            // 2. Direct IP literal URL (+25)
            if (!flaggedIpLiteral && isIpLiteral)
            {
                flaggedIpLiteral = true;
                score += 25;
                findings.Add($"Direct IP literal used in URL host '{rawHost}'.");
            }

            if (!isIpLiteral)
            {
                // 3. Suspicious TLDs (+15)
                var tld = asciiHost[(asciiHost.LastIndexOf('.') + 1)..];
                if (!flaggedSuspiciousTld && SuspiciousTlds.Contains(tld))
                {
                    flaggedSuspiciousTld = true;
                    score += 15;
                    findings.Add($"Suspicious high-abuse TLD '.{tld}' detected on host '{asciiHost}'.");
                }

                // 4. A name in the host or the path that belongs to someone else
                var match = BrandImpersonation.Find(ToUnicodeHost(idn, asciiHost), GetRegistrableDomain(asciiHost), uri.AbsolutePath, _brands);
                if (match.Points > pointsForName)
                {
                    score += match.Points - pointsForName;
                    pointsForName = match.Points;
                    var name = $"{(match.IsOwn ? "your domain" : "the brand")} '{match.Brand}'";
                    findings.Add(match.Match switch
                    {
                        BrandMatch.Lookalike => $"Host '{asciiHost}' imitates {name} with look-alike characters.",
                        BrandMatch.Typo => $"Host '{asciiHost}' differs from {name} in one letter.",
                        BrandMatch.Host => $"Host '{asciiHost}' uses the name of {name}, but does not belong to it.",
                        _ => $"The address mentions {name} on '{asciiHost}', which does not belong to it."
                    });
                }

                // 5. Excessive subdomains (>3 dots) or excessive hyphens (>3 hyphens) (+10)
                if (!flaggedExcessiveStructure)
                {
                    var dotCount = asciiHost.Count(c => c == '.');
                    var hyphenCount = asciiHost.Count(c => c == '-');
                    if (dotCount > 3 || hyphenCount > 3)
                    {
                        flaggedExcessiveStructure = true;
                        score += 10;
                        findings.Add($"Suspicious hostname complexity on '{asciiHost}' ({dotCount} dots, {hyphenCount} hyphens).");
                    }
                }
            }

            // 6. Non-HTTPS scheme (+15)
            if (!flaggedNonHttpsOrBadTls && uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
            {
                flaggedNonHttpsOrBadTls = true;
                score += 15;
                findings.Add($"Unencrypted HTTP scheme used for '{uri.AbsoluteUri}'.");
            }

            // 7. Credential harvesting path/query hints (+15)
            if (!flaggedCredHarvest && !WellKnownDomains.HasOnlyOwnContent(uri.SafeHost()))
            {
                var pathAndQuery = uri.PathAndQuery;
                var matchedHint = CredentialHarvestingHints.FirstOrDefault(
                    hint => pathAndQuery.Contains(hint, StringComparison.OrdinalIgnoreCase));

                if (matchedHint is not null)
                {
                    flaggedCredHarvest = true;
                    score += 15;
                    findings.Add($"Credential harvesting keyword '{matchedHint}' found in URL path/query.");
                }
            }
        }

        // The page is the provider's own, so only the address tells what happens to whoever goes on
        if (redirectChain.Prepend(originalUrl).Select(address => (address, Access: Lures.FindAccessRequest(address))).FirstOrDefault(a => a.Access is not null) is { Access: { } access } request)
        {
            score += request.address == originalUrl ? 35 : 15;
            findings.Add($"The link asks to give an application access to the account: {access}. The access stays when the password is changed.");
        }
        else if (Lures.FindDeviceCode(originalUrl, "enter the code") is { } device)
        {
            score += 30;
            findings.Add($"'{device}' signs in another device with a code. Whoever sent the code gets into the account.");
        }

        // TLS certificate validation & recency checks (+15 if not already scored for non-HTTPS)
        if (tlsState.HasInvalidCertificate)
        {
            if (!flaggedNonHttpsOrBadTls)
            {
                flaggedNonHttpsOrBadTls = true;
                score += 15;
            }

            findings.Add($"Invalid or untrusted TLS certificate detected ({tlsState.PolicyErrors}).");
        }
        else if (tlsState.ValidFromUtc.HasValue && (nowUtc - tlsState.ValidFromUtc.Value).TotalDays < 14)
        {
            if (!flaggedNonHttpsOrBadTls)
            {
                flaggedNonHttpsOrBadTls = true;
                score += 15;
            }

            var ageDays = Math.Max(0, (int)(nowUtc - tlsState.ValidFromUtc.Value).TotalDays);
            findings.Add($"Newly issued TLS certificate detected (issued {ageDays} day(s) ago).");
        }

        // 8. Redirect chain >= 3 hops or cross-domain redirect (+15)
        var redirectHops = Math.Max(0, redirectChain.Count - 1);
        var isCrossDomainRedirect = false;
        if (originalUri is not null &&
            !string.IsNullOrWhiteSpace(finalUrl) &&
            Uri.TryCreate(finalUrl, UriKind.Absolute, out var finalDestUri))
        {
            var originRoot = GetRegistrableDomain(originalUri.DnsSafeHost.TrimEnd('.'));
            var finalRoot = GetRegistrableDomain(finalDestUri.DnsSafeHost.TrimEnd('.'));

            // A brand also rents space to others, on addresses that belong to it
            isCrossDomainRedirect = !string.Equals(originRoot, finalRoot, StringComparison.OrdinalIgnoreCase) &&
                !(BrandImpersonation.HaveSameBrand(originRoot, finalRoot) && WellKnownDomains.HasOnlyOwnContent(finalDestUri.SafeHost()));
        }

        if (redirectHops >= 3 || isCrossDomainRedirect)
        {
            score += 15;
            if (redirectHops >= 3)
            {
                findings.Add($"Excessive redirect chain detected ({redirectHops} redirect hops).");
            }

            if (isCrossDomainRedirect)
            {
                findings.Add("Cross-domain redirect detected between initial and final URL.");
            }
        }

        // 9. What the page itself does (up to +145)
        if (page is not null)
        {
            score += page.Score;
            findings.AddRange(page.Findings);
        }

        // SSRF-blocked destinations indicate potential internal pivoting or metadata abuse
        if (isBlocked)
        {
            score += 40;
        }

        score = Math.Clamp(score, 0, 100);
        var verdict = score switch
        {
            >= 60 => ThreatVerdict.Malicious,
            >= 25 => ThreatVerdict.Suspicious,
            _ => ThreatVerdict.Benign
        };

        return (isPunycode, score, verdict);
    }

    private static string ToUnicodeHost(IdnMapping idn, string asciiHost)
    {
        try
        {
            return idn.GetUnicode(asciiHost);
        }
        catch (ArgumentException)
        {
            return asciiHost;
        }
    }

    public static string GetRegistrableDomain(string host)
    {
        if (string.IsNullOrWhiteSpace(host) || IPAddress.TryParse(host, out _))
        {
            return host.ToLowerInvariant();
        }

        var parts = host.ToLowerInvariant().Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length <= 2)
        {
            return host.ToLowerInvariant();
        }

        var lastTwo = $"{parts[^2]}.{parts[^1]}";
        if (PublicSuffixes.Contains(lastTwo))
        {
            return $"{parts[^3]}.{lastTwo}";
        }

        return lastTwo;
    }

    internal sealed class TlsCaptureState
    {
        private readonly Lock _sync = new();

        public string? Subject { get; private set; }
        public string? Issuer { get; private set; }
        public DateTimeOffset? ValidFromUtc { get; private set; }
        public DateTimeOffset? ValidToUtc { get; private set; }
        public bool HasInvalidCertificate { get; private set; }
        public SslPolicyErrors PolicyErrors { get; private set; }

        public void Capture(X509Certificate2 cert, SslPolicyErrors errors)
        {
            lock (_sync)
            {
                Subject = cert.Subject;
                Issuer = cert.Issuer;
                ValidFromUtc = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
                ValidToUtc = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                if (errors != SslPolicyErrors.None)
                {
                    HasInvalidCertificate = true;
                    PolicyErrors = errors;
                }
            }
        }

        public void CaptureBasic(string subject, string issuer, SslPolicyErrors errors)
        {
            lock (_sync)
            {
                Subject = subject;
                Issuer = issuer;
                if (errors != SslPolicyErrors.None)
                {
                    HasInvalidCertificate = true;
                    PolicyErrors = errors;
                }
            }
        }

        public void MarkInvalid(SslPolicyErrors errors)
        {
            lock (_sync)
            {
                HasInvalidCertificate = true;
                PolicyErrors = errors;
            }
        }
    }

    private sealed class SsrfBlockedException(string message) : Exception(message);
}

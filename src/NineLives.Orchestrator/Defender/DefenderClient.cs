using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Azure;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Defender;

/// <summary>
/// Closes the loop with Microsoft Defender XDR: finds who in the tenant already met a case's indicators through
/// Microsoft Graph advanced hunting, and blocks chosen indicators through the Defender for Endpoint API.
/// </summary>
public sealed class DefenderClient : IDefenderClient
{
    public const int MaxIndicatorsPerBlock = 25;
    private const int MaxReasonLength = 500;

    private const string GraphResource = "https://graph.microsoft.com/";
    private const string HuntingEndpoint = "https://graph.microsoft.com/v1.0/security/runHuntingQuery";

    // The API lives on api.security.microsoft.com, but it still requires tokens issued for the legacy audience.
    private const string DefenderResource = "https://api.securitycenter.microsoft.com/";
    private const string IndicatorEndpoint = "https://api.security.microsoft.com/api/indicators";

    // Blocking a public resolver would cut off name resolution for whole sites.
    private static readonly string[] PublicResolvers =
        ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"];

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly DefenderOptions _options;
    private readonly SentinelOptions _sentinelOptions;
    private readonly AzureTokenProvider _tokens;
    private readonly ISsrfGuard _addressPolicy;
    private readonly ILogger<DefenderClient> _logger;

    public DefenderClient(
        IHttpClientFactory httpClientFactory,
        IOptions<DefenderOptions> options,
        IOptions<SentinelOptions> sentinelOptions,
        AzureTokenProvider tokens,
        ISsrfGuard addressPolicy,
        ILogger<DefenderClient> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _sentinelOptions = sentinelOptions.Value;
        _tokens = tokens;
        _addressPolicy = addressPolicy;
        _logger = logger;
    }

    public bool IsEnabled => _options.Enabled;

    public async Task<DefenderExposure> HuntAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default)
    {
        EnsureEnabled();
        var lookbackDays = Math.Clamp(_options.HuntLookbackDays, 1, 30);
        DefenderExposure Result(IReadOnlyList<DefenderSighting> sightings, bool truncated = false, string? error = null) => new(
            HuntedAtUtc: DateTimeOffset.UtcNow,
            HuntedBy: actor,
            LookbackDays: lookbackDays,
            DeviceCount: CountDistinct(sightings.Select(s => s.Device)),
            UserCount: CountDistinct(sightings.Select(s => s.User)),
            Truncated: truncated,
            Sightings: sightings,
            ErrorMessage: error,
            NotSearched: DefenderHuntingQuery.Skipped(investigationCase.ExtractedIocs, _addressPolicy));

        var query = DefenderHuntingQuery.Build(investigationCase.ExtractedIocs, _addressPolicy);
        if (query is null)
        {
            return Result([], error: "This case has no file hash, public IP address or non-shared domain to search for.");
        }

        try
        {
            using var response = await SendAsync(
                GraphResource,
                HuntingEndpoint,
                JsonContent.Create(
                    new GraphHuntingQueryRequest { Query = query, Timespan = $"P{lookbackDays}D" },
                    OrchestratorJsonContext.Default.GraphHuntingQueryRequest),
                ct).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return Result([], error: await DescribeFailureAsync(response, "ThreatHunting.Read.All", ct).ConfigureAwait(false));
            }

            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            var sightings = ParseSightings(document.RootElement);
            var truncated = sightings.Count > DefenderHuntingQuery.MaxRows;
            return Result(truncated ? sightings.GetRange(0, DefenderHuntingQuery.MaxRows) : sightings, truncated);
        }
        catch (Exception ex) when (IsUpstreamFailure(ex, ct))
        {
            _logger.LogWarning(ex, "Defender XDR hunt failed for case {CaseId}.", investigationCase.CaseId);
            return Result([], error: DescribeException(ex));
        }
    }

    public DefenderBlockOptionsResponse GetBlockOptions(InvestigationCase investigationCase) => new(
        IndicatorExpiryDays,
        MaxIndicatorsPerBlock,
        investigationCase.ExtractedIocs
            .Select(ioc =>
            {
                var (indicatorType, refusal) = Classify(ioc);
                return new DefenderBlockOption(
                    ioc.Value,
                    ioc.DefangedValue,
                    ioc.Type,
                    indicatorType is null ? null : ActionFor(indicatorType),
                    refusal);
            })
            .ToList());

    public async Task<IReadOnlyList<DefenderIndicatorBlock>> BlockAsync(
        InvestigationCase investigationCase,
        IReadOnlyList<string> indicators,
        string reason,
        string actor,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        if (string.IsNullOrWhiteSpace(reason) || reason.Trim().Length > MaxReasonLength)
        {
            throw new ArgumentException($"A reason of up to {MaxReasonLength} characters is required to block indicators.");
        }

        // Validate everything first, so a refused value never leaves a request half applied.
        var targets = ResolveTargets(investigationCase, indicators);
        var requestedAt = DateTimeOffset.UtcNow;
        var expiresAt = requestedAt.AddDays(IndicatorExpiryDays);

        var results = new List<DefenderIndicatorBlock>(targets.Count);
        foreach (var (ioc, indicatorType) in targets)
        {
            var action = ActionFor(indicatorType);
            var (indicatorId, error) = await SubmitIndicatorAsync(
                new DefenderIndicatorRequest
                {
                    IndicatorValue = ioc.Value,
                    IndicatorType = indicatorType,
                    Action = action,
                    Title = $"NineLives {investigationCase.CaseId}",
                    Description = $"{reason.Trim()} (requested by {actor}, verdict {investigationCase.Verdict}, risk {investigationCase.RiskScore}/100)",
                    Severity = investigationCase.Verdict == ThreatVerdict.Malicious ? "High" : "Medium",
                    ExpirationTime = expiresAt,
                    GenerateAlert = true
                }).ConfigureAwait(false);

            results.Add(new DefenderIndicatorBlock(
                ioc.Value, ioc.Type, error is null, indicatorId, action, expiresAt, actor, requestedAt, error));
        }

        return results;
    }

    private List<(ExtractedIoc Ioc, string IndicatorType)> ResolveTargets(
        InvestigationCase investigationCase,
        IReadOnlyList<string>? indicators)
    {
        var requested = (indicators ?? [])
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (requested.Count is 0 or > MaxIndicatorsPerBlock)
        {
            throw new ArgumentException($"Select between 1 and {MaxIndicatorsPerBlock} indicators to block.");
        }

        return requested.Select(value =>
        {
            var ioc = investigationCase.ExtractedIocs.FirstOrDefault(
                          i => string.Equals(i.Value, value, StringComparison.OrdinalIgnoreCase))
                      ?? throw new ArgumentException($"'{value}' is not an indicator of case {investigationCase.CaseId}.");
            var (indicatorType, refusal) = Classify(ioc);
            return (ioc, indicatorType ?? throw new ArgumentException($"'{ioc.Value}' was not blocked: {refusal}."));
        }).ToList();
    }

    private int IndicatorExpiryDays => Math.Clamp(_options.IndicatorExpiryDays, 1, 365);

    /// <summary>For files, Defender also quarantines copies it finds. Network indicators are only blocked.</summary>
    private static string ActionFor(string indicatorType) =>
        indicatorType.StartsWith("File", StringComparison.Ordinal) ? "BlockAndRemediate" : "Block";

    /// <summary>Returns the Defender indicator type, or the reason the indicator must not be blocked.</summary>
    private (string? IndicatorType, string? Refusal) Classify(ExtractedIoc ioc)
    {
        const string ownDomain = "belongs to your organisation";
        const string sharedPlatform = "shared platform your organisation depends on";

        switch (ioc.Type)
        {
            case IocType.Sha256: return ("FileSha256", null);
            case IocType.Sha1: return ("FileSha1", null);
            case IocType.Md5: return ("FileMd5", null);

            case IocType.IpAddress:
                if (!IPAddress.TryParse(ioc.Value, out var address) || _addressPolicy.IsBlockedIpAddress(address))
                {
                    return (null, "private or reserved address");
                }

                return PublicResolvers.Contains(address.ToString())
                    ? (null, "public DNS resolver")
                    : ("IpAddress", null);

            case IocType.Domain:
                return IsProtectedHost(ioc.Value) ? (null, ownDomain)
                    : WellKnownDomains.Contains(ioc.Value) ? (null, sharedPlatform)
                    : ("DomainName", null);

            case IocType.Url when Uri.TryCreate(ioc.Value, UriKind.Absolute, out var uri):
                // A specific page on a shared platform is precise enough to block; its root is not.
                return IsProtectedHost(uri.IdnHost) ? (null, ownDomain)
                    : WellKnownDomains.Contains(uri.IdnHost) && uri.AbsolutePath.Length <= 1 ? (null, sharedPlatform)
                    : ("Url", null);

            default:
                return (null, "not supported by Defender");
        }
    }

    private bool IsProtectedHost(string host)
    {
        var portalHost = Uri.TryCreate(_sentinelOptions.PublicPortalBaseUrl, UriKind.Absolute, out var portal) ? portal.IdnHost : string.Empty;
        return WellKnownDomains.IsWithin(host, _options.ProtectedDomains.Append(portalHost));
    }

    private async Task<(string? IndicatorId, string? Error)> SubmitIndicatorAsync(DefenderIndicatorRequest indicator)
    {
        try
        {
            // Not cancellable: every submitted block must be recorded, and the HTTP client timeout bounds the call.
            using var response = await SendAsync(
                DefenderResource,
                IndicatorEndpoint,
                JsonContent.Create(indicator, OrchestratorJsonContext.Default.DefenderIndicatorRequest),
                CancellationToken.None).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return (null, await DescribeFailureAsync(response, "Ti.ReadWrite.All", CancellationToken.None).ConfigureAwait(false));
            }

            await using var stream = await response.Content.ReadAsStreamAsync(CancellationToken.None).ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream).ConfigureAwait(false);
            return (GetText(document.RootElement, "id"), null);
        }
        catch (Exception ex) when (IsUpstreamFailure(ex, CancellationToken.None))
        {
            _logger.LogWarning(ex, "Defender indicator submission failed ({IndicatorType}).", indicator.IndicatorType);
            return (null, DescribeException(ex));
        }
    }

    private async Task<HttpResponseMessage> SendAsync(string resource, string endpoint, HttpContent content, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            await _tokens.GetTokenAsync(resource, ct).ConfigureAwait(false));
        return await _httpClientFactory.CreateClient("defender").SendAsync(request, ct).ConfigureAwait(false);
    }

    private async Task<string> DescribeFailureAsync(HttpResponseMessage response, string permission, CancellationToken ct)
    {
        var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        _logger.LogWarning(
            "Defender API returned HTTP {StatusCode}: {Body}",
            (int)response.StatusCode,
            body.Length > 500 ? body[..500] : body);

        return response.StatusCode switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden =>
                $"Defender refused the request (HTTP {(int)response.StatusCode}). Grant the application {permission} with admin consent.",
            HttpStatusCode.TooManyRequests => "Defender is throttling requests. Try again in a few minutes.",
            _ => $"Defender returned HTTP {(int)response.StatusCode}."
        };
    }

    private static bool IsUpstreamFailure(Exception ex, CancellationToken ct) =>
        ex is HttpRequestException or JsonException or InvalidOperationException ||
        (ex is OperationCanceledException && !ct.IsCancellationRequested);

    private static string DescribeException(Exception ex) => ex switch
    {
        OperationCanceledException => "Defender did not respond in time.",
        InvalidOperationException => "NineLives could not get an access token. Check the Sentinel identity settings.",
        JsonException => "Defender returned an unexpected response.",
        _ => "Defender could not be reached."
    };

    private void EnsureEnabled()
    {
        if (!_options.Enabled)
        {
            throw new InvalidOperationException("Microsoft Defender integration is disabled (Defender:Enabled).");
        }
    }

    private static List<DefenderSighting> ParseSightings(JsonElement root)
    {
        var sightings = new List<DefenderSighting>();
        if (!root.TryGetProperty("results", out var results) || results.ValueKind != JsonValueKind.Array)
        {
            return sightings;
        }

        foreach (var row in results.EnumerateArray())
        {
            sightings.Add(new DefenderSighting(
                Source: GetText(row, "Source") ?? "Unknown",
                Device: GetText(row, "Device"),
                User: GetText(row, "User"),
                Indicator: GetText(row, "Indicator") ?? string.Empty,
                Hits: long.TryParse(GetText(row, "Hits"), CultureInfo.InvariantCulture, out var hits) ? hits : 1,
                FirstSeenUtc: GetTimestamp(row, "FirstSeen"),
                LastSeenUtc: GetTimestamp(row, "LastSeen")));
        }

        return sightings;
    }

    /// <summary>Graph documents both "Timestamp" and "timestamp" casing for result columns.</summary>
    private static string? GetText(JsonElement row, string name)
    {
        foreach (var property in row.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                var text = property.Value.ValueKind == JsonValueKind.Null ? null : property.Value.ToString();
                return string.IsNullOrWhiteSpace(text) ? null : text;
            }
        }

        return null;
    }

    private static DateTimeOffset? GetTimestamp(JsonElement row, string name) =>
        DateTimeOffset.TryParse(GetText(row, name), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var value)
            ? value
            : null;

    private static int CountDistinct(IEnumerable<string?> values) =>
        values.Where(v => v is not null).Distinct(StringComparer.OrdinalIgnoreCase).Count();
}

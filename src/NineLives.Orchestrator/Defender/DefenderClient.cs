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
    private const string RemediationEndpoint = "https://graph.microsoft.com/v1.0/security/collaboration/analyzedEmails/remediate";
    private const string Portal = "security.microsoft.com";

    // The API lives on api.security.microsoft.com, but it still requires tokens issued for the legacy audience.
    private const string DefenderResource = "https://api.securitycenter.microsoft.com/";
    private const string IndicatorEndpoint = "https://api.security.microsoft.com/api/indicators";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly DefenderOptions _options;
    private readonly AzureTokenProvider _tokens;
    private readonly ISsrfGuard _addressPolicy;
    private readonly IIndicatorPolicy _indicatorPolicy;
    private readonly ILogger<DefenderClient> _logger;

    public DefenderClient(
        IHttpClientFactory httpClientFactory,
        IOptions<DefenderOptions> options,
        AzureTokenProvider tokens,
        ISsrfGuard addressPolicy,
        IIndicatorPolicy indicatorPolicy,
        ILogger<DefenderClient> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _tokens = tokens;
        _addressPolicy = addressPolicy;
        _indicatorPolicy = indicatorPolicy;
        _logger = logger;
    }

    public bool IsEnabled => _options.Enabled;

    public bool CanRemoveEmails => _options is { Enabled: true, AllowEmailRemoval: true };

    public async Task<DefenderExposure> HuntAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default)
    {
        EnsureEnabled();
        var lookbackDays = Math.Clamp(_options.HuntLookbackDays, 1, 30);
        var (searched, harmless) = DefenderHuntingQuery.Choose(investigationCase, _indicatorPolicy);
        DefenderExposure Result(IReadOnlyList<DefenderSighting> sightings, bool truncated = false, string? error = null) => new(
            HuntedAtUtc: DateTimeOffset.UtcNow,
            HuntedBy: actor,
            LookbackDays: lookbackDays,
            DeviceCount: CountDistinct(sightings.Select(s => s.Device)),
            UserCount: CountDistinct(sightings.Select(s => s.User)),
            Truncated: truncated,
            Sightings: sightings,
            ErrorMessage: error,
            NotSearched: [.. DefenderHuntingQuery.Skipped(searched, _addressPolicy, _indicatorPolicy), .. harmless.Select(ioc => new DefenderSkippedIndicator(ioc.DefangedValue, "found harmless"))]);

        var query = DefenderHuntingQuery.Build(searched, _addressPolicy, _indicatorPolicy);
        if (query is null)
        {
            return Result([], error: "This case has no file hash, public IP address or non-shared domain to search for.");
        }

        var (sightings, error) = await RunHuntingQueryAsync(investigationCase.CaseId, query, lookbackDays, ReadSighting, ct).ConfigureAwait(false);
        return sightings.Count > DefenderHuntingQuery.MaxRows ? Result(sightings.GetRange(0, DefenderHuntingQuery.MaxRows), truncated: true, error: error) : Result(sightings, error: error);
    }

    public async Task<EmailCopies> FindEmailCopiesAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default)
    {
        EnsureEnabled();
        var lookbackDays = Math.Clamp(_options.HuntLookbackDays, 1, 30);
        var (targets, skipped) = EmailCopiesQuery.Choose(investigationCase);
        var query = EmailCopiesQuery.Build(investigationCase, targets, _indicatorPolicy, out var termsOmitted);
        EmailCopies Result(IReadOnlyList<EmailCopy> copies, bool truncated = false, string? error = null) =>
            new(DateTimeOffset.UtcNow, actor, lookbackDays, truncated, copies, error, skipped.Count > 0 ? skipped : null) { TermsOmitted = termsOmitted };

        if (query is null)
        {
            return Result([], error: "This case has no email with a message ID or a sender, and no malicious file or link that an email could have brought.");
        }

        var (copies, error) = await RunHuntingQueryAsync(investigationCase.CaseId, query, lookbackDays, row => ReadEmailCopy(row, targets), ct).ConfigureAwait(false);
        var truncated = copies.Count > EmailCopiesQuery.MaxRows;
        var kept = copies.Take(EmailCopiesQuery.MaxRows).OfType<EmailCopy>().ToList();
        var unreadable = Math.Min(copies.Count, EmailCopiesQuery.MaxRows) - kept.Count;
        if (unreadable > 0 && kept.Count == 0)
        {
            error = "Defender returned no identifiable mailbox rows. The search outcome is unknown.";
        }

        return Result(kept, truncated, error) with { UnreadableRows = unreadable };
    }

    public async Task<EmailMoveResult> MoveEmailsAsync(InvestigationCase investigationCase, IReadOnlyList<EmailCopy> copies, bool back, string reason, string actor)
    {
        if (!CanRemoveEmails)
        {
            throw new InvalidOperationException("Removing emails is turned off (Defender:AllowEmailRemoval).");
        }

        var request = new GraphRemediateRequest
        {
            DisplayName = $"NineLives {investigationCase.CaseId}{(back ? " (put back)" : string.Empty)}",
            Description = $"{reason} (requested by {actor})",
            Severity = investigationCase.Verdict == ThreatVerdict.Malicious && !back ? "high" : "medium",

            // Whoever got the email and an administrator can still restore it. What is deleted for good is also lost as evidence.
            Action = back ? "moveToInbox" : "softDelete",
            AnalyzedEmails = [.. copies.Select(c => new GraphAnalyzedEmail { NetworkMessageId = c.NetworkMessageId, RecipientEmailAddress = c.Recipient })]
        };
        try
        {
            // Without a token, nothing was asked for. Everything that fails after this may have been.
            await _tokens.GetTokenAsync(GraphResource, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsUpstreamFailure(ex, CancellationToken.None))
        {
            _logger.LogWarning(ex, "There is no token to {Action} emails of case {CaseId}.", request.Action, investigationCase.CaseId);
            return new EmailMoveResult(null, DescribeException(ex));
        }

        try
        {
            // Not cancellable, like a block: what has happened must be recorded
            using var response = await SendAsync(HttpMethod.Post, GraphResource, RemediationEndpoint, JsonContent.Create(request, OrchestratorJsonContext.Default.GraphRemediateRequest), CancellationToken.None).ConfigureAwait(false);

            // The address has quotation marks and brackets in it, which make it none for the usual reader of this header
            var location = response.Headers.NonValidated.TryGetValues("Location", out var values) && Uri.TryCreate(values.ToString(), UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.Host == Portal ? uri.AbsoluteUri : null;

            // Some tenants answer with a redirect to the portal instead of "accepted"
            var isAccepted = response.IsSuccessStatusCode || (response.StatusCode is HttpStatusCode.Found or HttpStatusCode.SeeOther && location is not null);
            return isAccepted
                ? new EmailMoveResult(location, null)
                : new EmailMoveResult(null, await DescribeFailureAsync(response, "SecurityAnalyzedMessage.ReadWrite.All", CancellationToken.None).ConfigureAwait(false), IsUnclear: response.StatusCode >= HttpStatusCode.InternalServerError);
        }
        catch (Exception ex) when (IsUpstreamFailure(ex, CancellationToken.None))
        {
            _logger.LogWarning(ex, "Defender did not take the request to {Action} emails of case {CaseId}.", request.Action, investigationCase.CaseId);
            return new EmailMoveResult(null, DescribeException(ex), IsUnclear: ex is not HttpRequestException { HttpRequestError: HttpRequestError.NameResolutionError or HttpRequestError.ConnectionError or HttpRequestError.SecureConnectionError or HttpRequestError.ProxyTunnelError });
        }
    }

    /// <summary>Upstream failures are returned as a text for the analyst.</summary>
    private async Task<(List<T> Rows, string? Error)> RunHuntingQueryAsync<T>(string caseId, string query, int lookbackDays, Func<JsonElement, T> read, CancellationToken ct)
    {
        try
        {
            using var response = await SendAsync(
                HttpMethod.Post,
                GraphResource,
                HuntingEndpoint,
                JsonContent.Create(
                    new GraphHuntingQueryRequest { Query = query, Timespan = $"P{lookbackDays}D" },
                    OrchestratorJsonContext.Default.GraphHuntingQueryRequest),
                ct).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return ([], await DescribeFailureAsync(response, "ThreatHunting.Read.All", ct).ConfigureAwait(false));
            }

            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !document.RootElement.TryGetProperty("results", out var results) || results.ValueKind != JsonValueKind.Array)
            {
                return ([], "Defender did not return a results list. The search outcome is unknown.");
            }

            var rows = new List<T>();
            foreach (var row in results.EnumerateArray())
            {
                if (row.ValueKind != JsonValueKind.Object)
                {
                    return ([], "Defender returned an incomplete result. The search outcome is unknown.");
                }

                rows.Add(read(row));
            }

            return (rows, null);
        }
        catch (Exception ex) when (IsUpstreamFailure(ex, ct))
        {
            _logger.LogWarning(ex, "Defender XDR search failed for case {CaseId}.", caseId);
            return ([], DescribeException(ex));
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
                    IndicatorValue = ioc.Type == IocType.Url ? SentLink.Of(ioc.Value) : ioc.Value,
                    IndicatorType = indicatorType,
                    Action = action,
                    Title = $"NineLives {investigationCase.CaseId}",
                    Description = $"{reason.Trim()} (requested by {actor}, verdict {investigationCase.Verdict}, risk {RiskScores.Display(investigationCase.RiskScore, investigationCase.Verdict)})",
                    Severity = investigationCase.Verdict == ThreatVerdict.Malicious ? "High" : "Medium",
                    ExpirationTime = expiresAt,
                    GenerateAlert = true
                }).ConfigureAwait(false);

            results.Add(new DefenderIndicatorBlock(
                ioc.Value, ioc.Type, error is null, indicatorId, action, expiresAt, actor, requestedAt, error));
        }

        return results;
    }

    public async Task<string?> UnblockAsync(string indicatorId)
    {
        EnsureEnabled();
        try
        {
            // Not cancellable, like a block: what has happened must be recorded
            using var response = await SendAsync(HttpMethod.Delete, DefenderResource, $"{IndicatorEndpoint}/{Uri.EscapeDataString(indicatorId)}", content: null, CancellationToken.None).ConfigureAwait(false);

            // Somebody can have removed it in the portal
            return response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotFound ? null
                : await DescribeFailureAsync(response, "Ti.ReadWrite.All", CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsUpstreamFailure(ex, CancellationToken.None))
        {
            _logger.LogWarning(ex, "Defender indicator {IndicatorId} could not be removed.", indicatorId);
            return DescribeException(ex);
        }
    }

    private List<(ExtractedIoc Ioc, string IndicatorType)> ResolveTargets(
        InvestigationCase investigationCase,
        IReadOnlyList<string>? indicators)
    {
        var requested = (indicators ?? [])
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value.Trim())
            .Distinct(IndicatorComparer.Instance)
            .ToList();
        if (requested.Count is 0 or > MaxIndicatorsPerBlock)
        {
            throw new ArgumentException($"Select between 1 and {MaxIndicatorsPerBlock} indicators to block.");
        }

        return requested.Select(value =>
        {
            var ioc = investigationCase.ExtractedIocs.FirstOrDefault(
                          i => IndicatorComparer.Instance.Equals(i.Value, value))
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
    private (string? IndicatorType, string? Refusal) Classify(ExtractedIoc ioc) =>
        _indicatorPolicy.GetRefusal(ioc) is { } refusal
            ? (null, refusal)
            : ioc.Type switch
            {
                IocType.Sha256 => ("FileSha256", null),
                IocType.Sha1 => ("FileSha1", null),
                IocType.Md5 => ("FileMd5", null),
                IocType.IpAddress => ("IpAddress", null),
                IocType.Domain => ("DomainName", null),
                IocType.Url => ("Url", null),
                _ => (null, "not supported by Defender")
            };

    private async Task<(string? IndicatorId, string? Error)> SubmitIndicatorAsync(DefenderIndicatorRequest indicator)
    {
        try
        {
            // Not cancellable: every submitted block must be recorded, and the HTTP client timeout bounds the call.
            using var response = await SendAsync(
                HttpMethod.Post,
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

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string resource, string endpoint, HttpContent? content, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, endpoint) { Content = content };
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

    private static DefenderSighting ReadSighting(JsonElement row) => new(
        Source: GetText(row, "Source") ?? "Unknown",
        Device: GetText(row, "Device"),
        User: GetText(row, "User"),
        Indicator: GetText(row, "Indicator") ?? string.Empty,
        Hits: long.TryParse(GetText(row, "Hits"), CultureInfo.InvariantCulture, out var hits) ? hits : 1,
        FirstSeenUtc: GetTimestamp(row, "FirstSeen"),
        LastSeenUtc: GetTimestamp(row, "LastSeen"));

    private static EmailCopy? ReadEmailCopy(JsonElement row, IReadOnlyList<EmailCopiesQuery.Target> targets)
    {
        // Without both of them, nobody can say which email in which mailbox this is
        if (GetText(row, "NetworkMessageId") is not { } id || GetText(row, "RecipientEmailAddress") is not { } recipient)
        {
            return null;
        }

        var (sender, subject, location) = (GetText(row, "SenderFromAddress") ?? string.Empty, GetText(row, "Subject") ?? string.Empty, GetText(row, "Location"));
        string[] matchedBy = (GetText(row, "Matches") ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new EmailCopy(id, recipient, sender, subject, GetTimestamp(row, "Timestamp"), location, matchedBy,
            EmailCopiesQuery.IsCertain(targets, matchedBy, new(GetText(row, "InternetMessageId"), sender, subject, GetText(row, "EmailDirection"), GetText(row, "AuthenticationDetails"))),
            EmailCopiesQuery.IsInMailbox(location));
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

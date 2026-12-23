using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Sentinel;

public sealed class SentinelSoarClient : ISentinelSoarClient, IDisposable
{
    private const string ArmScope = "https://management.azure.com/.default";
    private const string ArmResource = "https://management.azure.com/";
    private const string MonitorScope = "https://monitor.azure.com/.default";
    private const string MonitorResource = "https://monitor.azure.com/";
    private const string SentinelApiVersion = "2024-03-01";
    private const string LogsIngestionApiVersion = "2023-01-01";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly SentinelOptions _options;
    private readonly ILogger<SentinelSoarClient> _logger;
    private readonly SemaphoreSlim _tokenLock = new(1, 1);
    private readonly Dictionary<string, CachedAccessToken> _tokenCache = new(StringComparer.Ordinal);

    public SentinelSoarClient(
        IHttpClientFactory httpClientFactory,
        IOptions<SentinelOptions> options,
        ILogger<SentinelSoarClient> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<SentinelWriteBackResult> WriteCaseSummaryToSentinelAsync(
        InvestigationCase investigationCase,
        CancellationToken ct = default)
    {
        if (!_options.Enabled)
        {
            return new SentinelWriteBackResult(
                Succeeded: false,
                CommentPosted: false,
                ThreatIndicatorsPushed: 0,
                Message: "Microsoft Sentinel SOAR write-back is disabled.");
        }

        var incidentId = investigationCase.SentinelIncidentId;
        var subscriptionId = FirstNonEmpty(investigationCase.SentinelSubscriptionId, _options.SubscriptionId);
        var resourceGroup = FirstNonEmpty(investigationCase.SentinelResourceGroup, _options.ResourceGroupName);
        var workspaceName = FirstNonEmpty(investigationCase.SentinelWorkspaceName, _options.WorkspaceName);

        if (string.IsNullOrWhiteSpace(incidentId) ||
            string.IsNullOrWhiteSpace(subscriptionId) ||
            string.IsNullOrWhiteSpace(resourceGroup) ||
            string.IsNullOrWhiteSpace(workspaceName))
        {
            return new SentinelWriteBackResult(
                Succeeded: false,
                CommentPosted: false,
                ThreatIndicatorsPushed: 0,
                Message: "Incomplete Sentinel target metadata (incidentId, subscriptionId, resourceGroup, or workspaceName missing).");
        }

        try
        {
            var accessToken = await GetAccessTokenAsync(ArmScope, ArmResource, ct).ConfigureAwait(false);
            var client = _httpClientFactory.CreateClient("sentinel");

            var baseWorkspaceUrl =
                $"https://management.azure.com/subscriptions/{Uri.EscapeDataString(subscriptionId)}" +
                $"/resourceGroups/{Uri.EscapeDataString(resourceGroup)}" +
                $"/providers/Microsoft.OperationalInsights/workspaces/{Uri.EscapeDataString(workspaceName)}" +
                $"/providers/Microsoft.SecurityInsights";

            // 1. Post Markdown incident comment
            var commentId = $"ninelives-{Guid.NewGuid():N}";
            var commentUrl =
                $"{baseWorkspaceUrl}/incidents/{Uri.EscapeDataString(incidentId)}/comments/{commentId}?api-version={SentinelApiVersion}";

            var markdown = BuildIncidentCommentMarkdown(investigationCase, _options.PublicPortalBaseUrl);
            var commentPayload = new SentinelCommentRequest
            {
                Properties = new SentinelCommentProperties
                {
                    Message = markdown
                }
            };

            using var commentRequest = new HttpRequestMessage(HttpMethod.Put, commentUrl)
            {
                Content = JsonContent.Create(commentPayload, OrchestratorJsonContext.Default.SentinelCommentRequest)
            };
            commentRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

            using var commentResponse = await client.SendAsync(commentRequest, ct).ConfigureAwait(false);
            var commentPosted = commentResponse.IsSuccessStatusCode;

            if (!commentPosted)
            {
                var errBody = await commentResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                _logger.LogWarning(
                    "Sentinel incident comment write-back failed for incident {IncidentId} (HTTP {StatusCode}): {Body}",
                    incidentId,
                    (int)commentResponse.StatusCode,
                    errBody);
            }

            // 2. Push STIX 2.1 Threat Intelligence Indicators for Malicious or high-confidence Suspicious cases
            var indicatorsPushed = 0;
            var shouldPushTi = investigationCase.Verdict == ThreatVerdict.Malicious ||
                               (investigationCase.Verdict == ThreatVerdict.Suspicious && investigationCase.RiskScore >= 60);

            if (shouldPushTi && investigationCase.ExtractedIocs.Count > 0)
            {
                var tiEndpoint = $"{baseWorkspaceUrl}/threatIntelligence/main/createIndicator?api-version={SentinelApiVersion}";
                var now = DateTimeOffset.UtcNow;
                var validUntil = now.AddDays(30);
                var confidence = Math.Clamp(investigationCase.RiskScore, 0, 100);
                var threatTypes = BuildThreatTypes(investigationCase);

                foreach (var ioc in investigationCase.ExtractedIocs)
                {
                    var stixPattern = BuildStixPattern(ioc);
                    if (stixPattern is null)
                    {
                        continue;
                    }

                    var tiPayload = new SentinelThreatIndicatorRequest
                    {
                        Kind = "indicator",
                        Properties = new SentinelThreatIndicatorProperties
                        {
                            DisplayName = $"NineLives {ioc.Type}: {ioc.DefangedValue}",
                            Description =
                                $"Automated SOAR indicator from NineLives case {investigationCase.CaseId} " +
                                $"(Verdict: {investigationCase.Verdict}, RiskScore: {investigationCase.RiskScore}/100).",
                            Pattern = stixPattern,
                            PatternType = "stix",
                            PatternVersion = "2.1",
                            Source = "NineLives-SOAR",
                            Confidence = confidence,
                            ThreatTypes = threatTypes,
                            Labels =
                            [
                                "ninelives-soar",
                                $"case:{investigationCase.CaseId}",
                                $"verdict:{investigationCase.Verdict.ToString().ToLowerInvariant()}"
                            ],
                            ValidFrom = now.ToString("O", CultureInfo.InvariantCulture),
                            ValidUntil = validUntil.ToString("O", CultureInfo.InvariantCulture),
                            Revoked = false
                        }
                    };

                    using var tiRequest = new HttpRequestMessage(HttpMethod.Post, tiEndpoint)
                    {
                        Content = JsonContent.Create(tiPayload, OrchestratorJsonContext.Default.SentinelThreatIndicatorRequest)
                    };
                    tiRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

                    using var tiResponse = await client.SendAsync(tiRequest, ct).ConfigureAwait(false);
                    if (tiResponse.IsSuccessStatusCode)
                    {
                        indicatorsPushed++;
                    }
                    else
                    {
                        var errBody = await tiResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                        _logger.LogWarning(
                            "Failed to push STIX indicator ({IocType}) to Sentinel (HTTP {StatusCode}): {Body}",
                            ioc.Type,
                            (int)tiResponse.StatusCode,
                            errBody);
                    }
                }
            }

            var message = commentPosted
                ? $"Posted Sentinel incident comment and pushed {indicatorsPushed} STIX 2.1 indicator(s)."
                : $"Failed to post Sentinel incident comment; pushed {indicatorsPushed} STIX 2.1 indicator(s).";

            return new SentinelWriteBackResult(
                Succeeded: commentPosted,
                CommentPosted: commentPosted,
                ThreatIndicatorsPushed: indicatorsPushed,
                Message: message);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Sentinel write-back threw an exception for case {CaseId} / incident {IncidentId}.",
                investigationCase.CaseId,
                incidentId);

            return new SentinelWriteBackResult(
                Succeeded: false,
                CommentPosted: false,
                ThreatIndicatorsPushed: 0,
                Message: $"Sentinel write-back failed: {ex.Message}");
        }
    }

    public async Task<bool> ShipAuditEntriesToDcrAsync(
        IReadOnlyList<AuditEntry> entries,
        CancellationToken ct = default)
    {
        if (!_options.Enabled || entries.Count == 0)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(_options.DceEndpoint) ||
            string.IsNullOrWhiteSpace(_options.DcrImmutableId) ||
            string.IsNullOrWhiteSpace(_options.AuditStreamName))
        {
            _logger.LogWarning("Sentinel DCR shipping skipped: DceEndpoint, DcrImmutableId, or AuditStreamName is not configured.");
            return false;
        }

        try
        {
            var accessToken = await GetAccessTokenAsync(MonitorScope, MonitorResource, ct).ConfigureAwait(false);
            var client = _httpClientFactory.CreateClient("sentinel");

            var records = new List<SentinelDcrAuditRecord>(entries.Count);
            foreach (var entry in entries)
            {
                records.Add(new SentinelDcrAuditRecord
                {
                    TimeGenerated = entry.TimestampUtc,
                    SequenceId = entry.SequenceId,
                    EntryId = entry.EntryId,
                    Actor = entry.Actor,
                    ActorRole = entry.ActorRole,
                    AuthMethod = entry.AuthMethod,
                    SourceIp = entry.SourceIp,
                    Action = entry.Action,
                    ResourceType = entry.ResourceType,
                    ResourceId = entry.ResourceId,
                    Outcome = entry.Outcome,
                    DetailsJson = entry.DetailsJson,
                    PreviousHash = entry.PreviousHash,
                    EntryHash = entry.EntryHash
                });
            }

            var endpoint =
                $"{_options.DceEndpoint.TrimEnd('/')}/dataCollectionRules/{Uri.EscapeDataString(_options.DcrImmutableId)}" +
                $"/streams/{Uri.EscapeDataString(_options.AuditStreamName)}?api-version={LogsIngestionApiVersion}";

            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = JsonContent.Create(records, OrchestratorJsonContext.Default.ListSentinelDcrAuditRecord)
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

            using var response = await client.SendAsync(request, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var errBody = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                _logger.LogWarning(
                    "Azure Monitor DCR audit ship returned HTTP {StatusCode}: {Body}",
                    (int)response.StatusCode,
                    errBody);
                return false;
            }

            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to ship {Count} audit entry(ies) to Sentinel DCR.", entries.Count);
            return false;
        }
    }

    public static string? BuildStixPattern(ExtractedIoc ioc)
    {
        if (string.IsNullOrWhiteSpace(ioc.Value))
        {
            return null;
        }

        var escaped = EscapeStixValue(ioc.Value);

        return ioc.Type switch
        {
            IocType.Url => $"[url:value = '{escaped}']",
            IocType.Domain => $"[domain-name:value = '{escaped}']",
            IocType.IpAddress => ioc.Value.Contains(':', StringComparison.Ordinal)
                ? $"[ipv6-addr:value = '{escaped}']"
                : $"[ipv4-addr:value = '{escaped}']",
            IocType.Sha256 => $"[file:hashes.'SHA-256' = '{escaped}']",
            IocType.Sha1 => $"[file:hashes.'SHA-1' = '{escaped}']",
            IocType.Md5 => $"[file:hashes.MD5 = '{escaped}']",
            IocType.Email => $"[email-addr:value = '{escaped}']",
            _ => null
        };
    }

    public static string BuildIncidentCommentMarkdown(InvestigationCase investigationCase, string? publicPortalBaseUrl)
    {
        var verdictBadge = investigationCase.Verdict switch
        {
            ThreatVerdict.Malicious => "🔴 **MALICIOUS**",
            ThreatVerdict.Suspicious => "🟠 **SUSPICIOUS**",
            ThreatVerdict.Benign => "🟢 **BENIGN**",
            _ => "⚪ **UNKNOWN**"
        };

        var sb = new StringBuilder();
        sb.AppendLine($"### 🐈‍⬛ NineLives Cyber SOAR Triage Summary — `{investigationCase.CaseId}`");
        sb.AppendLine();
        sb.AppendLine($"| Verdict | Risk Score | Severity | Extracted IoCs |");
        sb.AppendLine($"| :--- | :--- | :--- | :--- |");
        sb.AppendLine($"| {verdictBadge} | **{investigationCase.RiskScore}/100** | `{SanitizeMarkdownCell(investigationCase.Severity)}` | {investigationCase.ExtractedIocs.Count} |");
        sb.AppendLine();

        // Defanged IoCs
        if (investigationCase.ExtractedIocs.Count > 0)
        {
            sb.AppendLine("#### Extracted Indicators (Defanged)");
            foreach (var ioc in investigationCase.ExtractedIocs.Take(20))
            {
                sb.AppendLine($"- **{ioc.Type}**: `{ioc.DefangedValue}`");
            }

            if (investigationCase.ExtractedIocs.Count > 20)
            {
                sb.AppendLine($"- _...and {investigationCase.ExtractedIocs.Count - 20} more indicator(s)_");
            }

            sb.AppendLine();
        }

        // Phishing Inspection summary
        if (investigationCase.PhishingInspections.Count > 0)
        {
            sb.AppendLine("#### Phishing & URL Inspection");
            foreach (var inspection in investigationCase.PhishingInspections)
            {
                var safeOriginalUrl = SanitizeMarkdownCell(inspection.OriginalUrl);
                var rawFindingSummary = inspection.Findings.Count > 0
                    ? string.Join("; ", inspection.Findings.Take(3))
                    : (inspection.BlockedReason ?? "No high-risk signals");
                var findingSummary = SanitizeMarkdownCell(rawFindingSummary);
                var urlPrefix = string.IsNullOrEmpty(safeOriginalUrl) ? string.Empty : $"`{safeOriginalUrl}` — ";
                sb.AppendLine(
                    $"- {urlPrefix}**{inspection.Verdict}** (Score {inspection.RiskScore}/100, HTTP {inspection.HttpStatusCode}, " +
                    $"Redirects: {inspection.RedirectChain.Count}, Punycode: {inspection.IsPunycode}) — {findingSummary}");
            }

            sb.AppendLine();
        }

        // Static Artifact Analysis summary
        if (investigationCase.ArtifactAnalyses.Count > 0)
        {
            sb.AppendLine("#### Static Malware Artifact Analysis");
            foreach (var artifact in investigationCase.ArtifactAnalyses)
            {
                var safeFileName = SanitizeMarkdownCell(artifact.FileName);
                var safeFileType = SanitizeMarkdownCell(artifact.DetectedFileType);
                var yaraList = artifact.MatchedRules.Count > 0
                    ? string.Join(", ", artifact.MatchedRules.Select(r => $"`{SanitizeMarkdownCell(r.RuleName)}` ({SanitizeMarkdownCell(r.Severity)})"))
                    : "None";
                sb.AppendLine(
                    $"- **{safeFileName}** (`{safeFileType}`, {artifact.SizeBytes} bytes, Entropy: {artifact.ShannonEntropy:F2}) — " +
                    $"SHA-256: `{artifact.Sha256}` | Verdict: **{artifact.Verdict}** ({artifact.RiskScore}/100) | YARA: {yaraList}");
            }

            sb.AppendLine();
        }

        // Cyberbro CTI detections
        if (investigationCase.CyberbroReport is { } cyberbro)
        {
            sb.AppendLine("#### Cyberbro CTI Enrichment");
            if (cyberbro.Completed)
            {
                sb.AppendLine(
                    $"- Malicious Engines: **{cyberbro.MaliciousEngineCount}** | Suspicious Engines: **{cyberbro.SuspiciousEngineCount}** " +
                    $"| Total Engine Signals: {cyberbro.EngineResults.Count}");

                var flagged = cyberbro.EngineResults
                    .Where(e => e.Verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious)
                    .Take(8)
                    .ToList();

                foreach (var hit in flagged)
                {
                    sb.AppendLine($"  - `{SanitizeMarkdownCell(hit.EngineName)}` ({hit.Verdict}): {SanitizeMarkdownCell(hit.Summary)}");
                }
            }
            else
            {
                sb.AppendLine($"- _Cyberbro enrichment incomplete_: {SanitizeMarkdownCell(cyberbro.ErrorMessage ?? "Unavailable")}");
            }

            sb.AppendLine();
        }

        var portalBase = string.IsNullOrWhiteSpace(publicPortalBaseUrl)
            ? "https://ninelives.local"
            : publicPortalBaseUrl.TrimEnd('/');

        // Active detonation chambers. Link to the portal, not the session: a Kasm session URL carries a bearer
        // token, and incident comments are readable by everyone with access to the Sentinel workspace.
        var activeChambers = investigationCase.Chambers
            .Where(c => c.Status is ChamberStatus.Running or ChamberStatus.Provisioning)
            .ToList();

        if (activeChambers.Count > 0)
        {
            sb.AppendLine("#### Active Detonation Chamber(s)");
            foreach (var chamber in activeChambers)
            {
                sb.AppendLine(
                    $"- **{chamber.ChamberId}** ({chamber.BrowserProfile}) — " +
                    $"[Open in NineLives]({portalBase}/#chambersCard) (auto-burns at `{chamber.ExpiresAtUtc:u}`)");
            }

            sb.AppendLine();
        }

        // Portal link
        sb.AppendLine($"🔗 **NineLives Case:** [{investigationCase.CaseId}]({portalBase}/cases/{Uri.EscapeDataString(investigationCase.CaseId)})");

        return sb.ToString();
    }

    private async Task<string> GetAccessTokenAsync(string scope, string imdsResource, CancellationToken ct)
    {
        if (_tokenCache.TryGetValue(scope, out var existing) &&
            DateTimeOffset.UtcNow < existing.ExpiresAtUtc.AddMinutes(-5))
        {
            return existing.AccessToken;
        }

        await _tokenLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_tokenCache.TryGetValue(scope, out existing) &&
                DateTimeOffset.UtcNow < existing.ExpiresAtUtc.AddMinutes(-5))
            {
                return existing.AccessToken;
            }

            var client = _httpClientFactory.CreateClient("sentinel");
            AzureOAuthTokenResponse? tokenResponse;

            if (_options.UseManagedIdentity)
            {
                var imdsUrl =
                    $"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={Uri.EscapeDataString(imdsResource)}";
                if (!string.IsNullOrWhiteSpace(_options.ClientId))
                {
                    imdsUrl += $"&client_id={Uri.EscapeDataString(_options.ClientId)}";
                }

                using var imdsRequest = new HttpRequestMessage(HttpMethod.Get, imdsUrl);
                imdsRequest.Headers.TryAddWithoutValidation("Metadata", "true");

                using var imdsResponse = await client.SendAsync(imdsRequest, ct).ConfigureAwait(false);
                if (!imdsResponse.IsSuccessStatusCode)
                {
                    var errBody = await imdsResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    throw new InvalidOperationException(
                        $"Azure IMDS token acquisition failed (HTTP {(int)imdsResponse.StatusCode}): {errBody}");
                }

                tokenResponse = await imdsResponse.Content.ReadFromJsonAsync(
                    OrchestratorJsonContext.Default.AzureOAuthTokenResponse,
                    ct).ConfigureAwait(false);
            }
            else
            {
                if (string.IsNullOrWhiteSpace(_options.TenantId) ||
                    string.IsNullOrWhiteSpace(_options.ClientId) ||
                    string.IsNullOrWhiteSpace(_options.ClientSecret))
                {
                    throw new InvalidOperationException(
                        "Sentinel Entra ID credentials (TenantId, ClientId, ClientSecret) are not configured.");
                }

                var tokenEndpoint =
                    $"https://login.microsoftonline.com/{Uri.EscapeDataString(_options.TenantId)}/oauth2/v2.0/token";

                using var formContent = new FormUrlEncodedContent(
                [
                    new KeyValuePair<string, string>("grant_type", "client_credentials"),
                    new KeyValuePair<string, string>("client_id", _options.ClientId),
                    new KeyValuePair<string, string>("client_secret", _options.ClientSecret),
                    new KeyValuePair<string, string>("scope", scope)
                ]);

                using var entraResponse = await client.PostAsync(tokenEndpoint, formContent, ct).ConfigureAwait(false);
                if (!entraResponse.IsSuccessStatusCode)
                {
                    var errBody = await entraResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    throw new InvalidOperationException(
                        $"Entra ID OAuth2 token acquisition failed (HTTP {(int)entraResponse.StatusCode}): {errBody}");
                }

                tokenResponse = await entraResponse.Content.ReadFromJsonAsync(
                    OrchestratorJsonContext.Default.AzureOAuthTokenResponse,
                    ct).ConfigureAwait(false);
            }

            if (tokenResponse is null || string.IsNullOrWhiteSpace(tokenResponse.AccessToken))
            {
                throw new InvalidOperationException("Azure OAuth2 endpoint returned an empty access_token.");
            }

            var expiresAtUtc = ResolveTokenExpiry(tokenResponse);
            _tokenCache[scope] = new CachedAccessToken(tokenResponse.AccessToken, expiresAtUtc);
            return tokenResponse.AccessToken;
        }
        finally
        {
            _tokenLock.Release();
        }
    }

    private static DateTimeOffset ResolveTokenExpiry(AzureOAuthTokenResponse token)
    {
        if (token.ExpiresIn is { } expiresInEl)
        {
            if (expiresInEl.ValueKind == JsonValueKind.Number && expiresInEl.TryGetInt64(out var seconds))
            {
                return DateTimeOffset.UtcNow.AddSeconds(seconds);
            }

            if (expiresInEl.ValueKind == JsonValueKind.String &&
                long.TryParse(expiresInEl.GetString(), CultureInfo.InvariantCulture, out var parsedSeconds))
            {
                return DateTimeOffset.UtcNow.AddSeconds(parsedSeconds);
            }
        }

        if (token.ExpiresOn is { } expiresOnEl)
        {
            if (expiresOnEl.ValueKind == JsonValueKind.Number && expiresOnEl.TryGetInt64(out var unixEpoch))
            {
                return DateTimeOffset.FromUnixTimeSeconds(unixEpoch);
            }

            if (expiresOnEl.ValueKind == JsonValueKind.String &&
                long.TryParse(expiresOnEl.GetString(), CultureInfo.InvariantCulture, out var parsedEpoch))
            {
                return DateTimeOffset.FromUnixTimeSeconds(parsedEpoch);
            }
        }

        return DateTimeOffset.UtcNow.AddMinutes(55);
    }

    private static List<string> BuildThreatTypes(InvestigationCase investigationCase)
    {
        var types = new List<string>();
        if (investigationCase.PhishingInspections.Any(p => p.Verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious))
        {
            types.Add("phishing");
        }

        if (investigationCase.ArtifactAnalyses.Any(a => a.Verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious))
        {
            types.Add("malware");
        }

        if (types.Count == 0)
        {
            types.Add("malicious-activity");
        }

        return types;
    }

    /// <summary>
    /// Strips Markdown control/injection characters (\r, \n, `, [, ], | and other control chars)
    /// and bounds length before interpolating untrusted values into Sentinel Markdown comments.
    /// </summary>
    public static string SanitizeMarkdownCell(string? value, int maxLength = 256)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        var limit = maxLength > 0 ? maxLength : 256;
        var sb = new StringBuilder(Math.Min(value.Length, limit));
        foreach (var ch in value)
        {
            if (ch is '\r' or '\n' or '`' or '[' or ']' or '|' || char.IsControl(ch))
            {
                continue;
            }

            sb.Append(ch);
            if (sb.Length >= limit)
            {
                break;
            }
        }

        return sb.ToString().Trim();
    }

    private static string EscapeStixValue(string raw) =>
        raw.Replace("\\", "\\\\", StringComparison.Ordinal)
           .Replace("'", "\\'", StringComparison.Ordinal);

    private static string? FirstNonEmpty(string? primary, string? fallback) =>
        !string.IsNullOrWhiteSpace(primary) ? primary : fallback;

    public void Dispose()
    {
        _tokenLock.Dispose();
    }

    private sealed record CachedAccessToken(string AccessToken, DateTimeOffset ExpiresAtUtc);
}

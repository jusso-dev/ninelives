using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Azure;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Sentinel;

public sealed partial class SentinelSoarClient : ISentinelSoarClient
{
    /// <summary>The confidence of an indicator that a person has named, on the scale of STIX. No machine gets to it.</summary>
    internal const int ConfirmedByAPerson = 95;

    private const string ArmResource = "https://management.azure.com/";
    private const string MonitorResource = "https://monitor.azure.com/";
    private const string SentinelApiVersion = "2024-03-01";
    private const string LogsIngestionApiVersion = "2023-01-01";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly SentinelOptions _options;
    private readonly ILogger<SentinelSoarClient> _logger;
    private readonly AzureTokenProvider _tokens;
    private readonly IIndicatorPolicy _indicatorPolicy;

    public SentinelSoarClient(
        IHttpClientFactory httpClientFactory,
        IOptions<SentinelOptions> options,
        IIndicatorPolicy indicatorPolicy,
        ILogger<SentinelSoarClient> logger,
        AzureTokenProvider? tokens = null)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _indicatorPolicy = indicatorPolicy;
        _logger = logger;
        _tokens = tokens ?? new AzureTokenProvider(httpClientFactory, options);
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

        // Declared outside the try block so that a failure part-way still reports what Sentinel already has.
        var commentPosted = false;
        var published = new List<string>();
        var names = new Dictionary<string, string>(StringComparer.Ordinal);
        var withdrawn = new List<string>();
        var failed = 0;

        try
        {
            var accessToken = await _tokens.GetTokenAsync(ArmResource, ct).ConfigureAwait(false);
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
            commentPosted = commentResponse.IsSuccessStatusCode;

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
            var alreadyPublished = investigationCase.SentinelSync?.CurrentIndicators(DateTimeOffset.UtcNow) ?? [];
            var isNamed = investigationCase.Resolution is { HasNamedIndicators: true };
            var publishable = SentLink.AsSent(_indicatorPolicy.SelectPublishable(investigationCase));
            var shouldPushTi = isNamed || (investigationCase.AssertsMaliciousActivity &&
                               (investigationCase.Verdict == ThreatVerdict.Malicious || investigationCase.RiskScore >= 60));

            if (shouldPushTi && investigationCase.ExtractedIocs.Count > 0)
            {
                var tiEndpoint = $"{baseWorkspaceUrl}/threatIntelligence/main/createIndicator?api-version={SentinelApiVersion}";
                var now = DateTimeOffset.UtcNow;
                var validUntil = now + SentinelSyncState.IndicatorLifetime;
                var confidence = isNamed && investigationCase.Resolution!.IsByAPerson ? ConfirmedByAPerson : Math.Clamp(investigationCase.RiskScore, 0, 100);
                var threatTypes = BuildThreatTypes(investigationCase);

                foreach (var ioc in publishable)
                {
                    // The API creates a new indicator on each call, so a repeated write-back would duplicate them.
                    if (BuildStixPattern(ioc) is not { } stixPattern || alreadyPublished.Contains(stixPattern))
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
                                isNamed ? $"Named as malicious by {(investigationCase.Resolution!.IsByAPerson ? "an analyst" : "a script")} in NineLives case {investigationCase.CaseId}."
                                    : $"Automated SOAR indicator from NineLives case {investigationCase.CaseId} " +
                                      $"(Verdict: {investigationCase.Verdict}, RiskScore: {RiskScores.Display(investigationCase.RiskScore, investigationCase.Verdict)}).",
                            Pattern = stixPattern,
                            PatternType = PatternTypeOf(stixPattern),
                            PatternVersion = "2.1",
                            ThreatIntelligenceTags = ["ninelives", investigationCase.CaseId],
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
                        published.Add(stixPattern);
                        if (await ReadNameAsync(tiResponse, ct).ConfigureAwait(false) is { } name)
                        {
                            names[name] = stixPattern;
                        }
                    }
                    else
                    {
                        var errBody = await tiResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                        _logger.LogWarning(
                            "Failed to push STIX indicator ({IocType}) to Sentinel (HTTP {StatusCode}): {Body}",
                            ioc.Type,
                            (int)tiResponse.StatusCode,
                            errBody);
                        failed++;
                        if (tiResponse.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
                        {
                            // The remaining indicators would be refused for the same reason. A later write-back sends them.
                            break;
                        }
                    }
                }
            }

            // 3. A mistake must not go on raising alerts until the indicators expire
            var unnamed = 0;
            var known = investigationCase.SentinelSync?.IndicatorNames ?? new Dictionary<string, string>();
            var wanted = isNamed ? publishable.Select(BuildStixPattern).OfType<string>().ToHashSet(StringComparer.Ordinal) : [];
            var isDecided = isNamed || investigationCase.IsFoundHarmless;
            if (isDecided)
            {
                unnamed = alreadyPublished.Except(known.Values).Except(wanted).Count();
            }

            foreach (var name in isDecided ? known.Where(k => !wanted.Contains(k.Value)).Select(k => k.Key) : [])
            {
                using var request = new HttpRequestMessage(HttpMethod.Delete, $"{baseWorkspaceUrl}/threatIntelligence/main/indicators/{Uri.EscapeDataString(name)}?api-version={SentinelApiVersion}");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
                using var response = await client.SendAsync(request, ct).ConfigureAwait(false);
                if (response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotFound)
                {
                    withdrawn.Add(name);
                    continue;
                }

                _logger.LogWarning("Sentinel did not delete indicator {Name} (HTTP {StatusCode}).", name, (int)response.StatusCode);
                failed++;
                if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
                {
                    break;
                }
            }

            var message = commentPosted
                ? $"Posted Sentinel incident comment and pushed {published.Count} STIX 2.1 indicator(s)."
                : $"Failed to post Sentinel incident comment; pushed {published.Count} STIX 2.1 indicator(s).";
            if (withdrawn.Count > 0)
            {
                message += $" Withdrew {withdrawn.Count} indicator(s), because an analyst found {(withdrawn.Count == 1 ? "it" : "them")} harmless.";
            }

            if (unnamed > 0)
            {
                message += $" {unnamed} indicator(s) from an earlier version have to be deleted in the threat intelligence page of Sentinel.";
            }

            if (failed > 0)
            {
                message += " Sentinel refused other indicators. Check that NineLives has the Microsoft Sentinel Contributor role.";
            }

            return new SentinelWriteBackResult(
                Succeeded: commentPosted,
                CommentPosted: commentPosted,
                ThreatIndicatorsPushed: published.Count,
                Message: message,
                PublishedIndicators: published,
                ThreatIndicatorsFailed: failed)
            { IndicatorNames = names, WithdrawnIndicators = withdrawn };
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
                CommentPosted: commentPosted,
                ThreatIndicatorsPushed: published.Count,
                Message: $"Sentinel write-back failed: {ex.Message}",
                PublishedIndicators: published)
            { IndicatorNames = names, WithdrawnIndicators = withdrawn };
        }
    }

    /// <summary>The indicator was accepted either way, so an answer that cannot be read is no failure.</summary>
    private static async Task<string?> ReadNameAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            return document.RootElement.ValueKind == JsonValueKind.Object && document.RootElement.TryGetProperty("name", out var name) && name.ValueKind == JsonValueKind.String ? name.GetString() : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public bool CanShipAudit =>
        _options.Enabled &&
        !string.IsNullOrWhiteSpace(_options.DceEndpoint) &&
        !string.IsNullOrWhiteSpace(_options.DcrImmutableId) &&
        !string.IsNullOrWhiteSpace(_options.AuditStreamName);

    public async Task<long?> ShipAuditEntriesToDcrAsync(
        IReadOnlyList<AuditEntry> entries,
        CancellationToken ct = default)
    {
        if (!CanShipAudit)
        {
            return null;
        }

        var endpoint =
            $"{_options.DceEndpoint.TrimEnd('/')}/dataCollectionRules/{Uri.EscapeDataString(_options.DcrImmutableId)}" +
            $"/streams/{Uri.EscapeDataString(_options.AuditStreamName)}?api-version={LogsIngestionApiVersion}";
        long? accepted = null;

        try
        {
            foreach (var (body, lastSequenceId) in BuildIngestionBatches(entries))
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = new ByteArrayContent(body) };
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
                request.Headers.Authorization = new AuthenticationHeaderValue(
                    "Bearer",
                    await _tokens.GetTokenAsync(MonitorResource, ct).ConfigureAwait(false));

                using var response = await _httpClientFactory.CreateClient("sentinel").SendAsync(request, ct).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    var errBody = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    _logger.LogWarning(
                        "Azure Monitor refused an audit batch with HTTP {StatusCode}: {Body}",
                        (int)response.StatusCode,
                        errBody.Length > 500 ? errBody[..500] : errBody);
                    return accepted;
                }

                accepted = lastSequenceId;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogError(ex, "Could not ship audit entries to Azure Monitor.");
        }

        return accepted;
    }

    /// <summary>Splits entries into request bodies below the 1 MB limit of the Logs Ingestion API.</summary>
    private static IEnumerable<(byte[] Body, long LastSequenceId)> BuildIngestionBatches(IReadOnlyList<AuditEntry> entries)
    {
        const int maxBytes = 900_000;
        using var body = new MemoryStream();
        var lastSequenceId = 0L;

        foreach (var entry in entries)
        {
            var record = JsonSerializer.SerializeToUtf8Bytes(ToDcrRecord(entry), OrchestratorJsonContext.Default.SentinelDcrAuditRecord);
            if (body.Length > 0 && body.Length + record.Length + 2 > maxBytes)
            {
                body.WriteByte((byte)']');
                yield return (body.ToArray(), lastSequenceId);
                body.SetLength(0);
            }

            body.WriteByte(body.Length == 0 ? (byte)'[' : (byte)',');
            body.Write(record);
            lastSequenceId = entry.SequenceId;
        }

        if (body.Length > 0)
        {
            body.WriteByte((byte)']');
            yield return (body.ToArray(), lastSequenceId);
        }
    }

    private static SentinelDcrAuditRecord ToDcrRecord(AuditEntry entry)
    {
        // Azure truncates fields at 64 KB. Doing it here also keeps one oversized entry from blocking all later ones.
        static string Limit(string value, int length = 1024) => value.Length <= length ? value : value[..length];

        return new SentinelDcrAuditRecord
        {
            TimeGenerated = entry.TimestampUtc,
            TimestampUtc = entry.TimestampUtc,
            SequenceId = entry.SequenceId,
            EntryId = entry.EntryId,
            Actor = Limit(entry.Actor),
            ActorRole = entry.ActorRole,
            AuthMethod = entry.AuthMethod,
            SourceIp = entry.SourceIp,
            Action = entry.Action,
            ResourceType = entry.ResourceType,
            ResourceId = Limit(entry.ResourceId),
            Outcome = entry.Outcome,
            DetailsJson = Limit(entry.DetailsJson, 16_000),
            PreviousHash = entry.PreviousHash,
            EntryHash = entry.EntryHash
        };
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

    /// <summary>Sentinel names the pattern type after the STIX object it matches, for example <c>domain-name</c>.</summary>
    private static string PatternTypeOf(string stixPattern) => stixPattern[1..stixPattern.IndexOf(':')];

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
        sb.AppendLine($"| {verdictBadge} | **{RiskScores.Display(investigationCase.RiskScore, investigationCase.Verdict)}** | `{SanitizeMarkdownCell(investigationCase.Severity)}` | {investigationCase.ExtractedIocs.Count} |");
        sb.AppendLine();

        if (investigationCase.Resolution is { } resolution)
        {
            sb.AppendLine($"**Closed as {resolution.Classification}** by {SanitizeMarkdownCell(resolution.ClosedBy)}: {SanitizeMarkdownCell(resolution.Comment, 1000, keepAddresses: true)}");
            sb.AppendLine();
        }

        // Before the lists, because the comment is cut at its end, and "unknown" without a reason reads as an all-clear
        WriteExplanation(sb, CaseExplainer.Explain(investigationCase, DateTimeOffset.UtcNow));

        // Defanged IoCs
        if (investigationCase.ExtractedIocs.Count > 0)
        {
            sb.AppendLine("#### Extracted Indicators (Defanged)");
            foreach (var ioc in investigationCase.ExtractedIocs.Take(20))
            {
                sb.AppendLine($"- **{ioc.Type}**: {AsDefanged(ioc.DefangedValue)}");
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
                    $"- {urlPrefix}**{inspection.Verdict}** (Score {RiskScores.Display(inspection.RiskScore, inspection.Verdict)}, HTTP {inspection.HttpStatusCode}, " +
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
                    $"SHA-256: `{artifact.Sha256}` | Verdict: **{artifact.Verdict}** ({RiskScores.Display(artifact.RiskScore, artifact.Verdict)}) | YARA: {yaraList}");
                if (artifact.Email is { } email)
                {
                    // As code, because Sentinel would make a link of an address
                    var sender = AsCode(email.From, "an unnamed sender");
                    sb.AppendLine(email is { IsReport: true, IsFromColleague: true }
                        ? $"  - Reported by {sender}"
                        : $"  - {(email.IsReport is true ? $"Reported by {sender}{StaticArtifactAnalyzer.NotConfirmed}" : $"From {sender}")}, replies go to {AsCode(email.ReplyTo, "the sender")}. Subject: {AsCode(email.Subject, "none")}. " +
                          $"Sender checks: {AsCode(email.Authentication, "none recorded")}{(email.HasUnprovenChecks is true ? " (whoever attached the email can have written them)" : string.Empty)}");
                }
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
                    $"| Total Engine Signals: {cyberbro.EngineResults.Count(e => e.Status != CyberbroAnalysisReport.NoAnswer)}");
                if (cyberbro.SkippedIndicatorCount > 0)
                {
                    sb.AppendLine($"- Indicators without a result (omitted or unanswered): {cyberbro.SkippedIndicatorCount}");
                }

                if (cyberbro.UnansweredEngines.Count > 0)
                {
                    sb.AppendLine($"- No answer from: {SanitizeMarkdownCell(string.Join(", ", cyberbro.UnansweredEngines))}");
                }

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

        var techniques = investigationCase.AttackTechniques;
        if (techniques.Count > 0)
        {
            sb.AppendLine("#### MITRE ATT&CK");
            foreach (var technique in techniques)
            {
                sb.AppendLine(
                    $"- [{technique.Id}](https://attack.mitre.org/techniques/{technique.Id.Replace('.', '/')}) {technique.Name} — " +
                    SanitizeMarkdownCell(string.Join("; ", technique.Evidence)));
            }

            sb.AppendLine();
        }

        if (investigationCase.Exposure is { } exposure)
        {
            sb.AppendLine($"#### Tenant Exposure (Defender XDR, last {exposure.LookbackDays} days)");
            if (exposure.ErrorMessage is not null)
            {
                sb.AppendLine($"- _Hunt incomplete_: {SanitizeMarkdownCell(exposure.ErrorMessage)}");
            }
            else if (exposure.Sightings.Count == 0)
            {
                sb.AppendLine("- No matches for the indicators that were searched.");
            }
            else
            {
                var (rows, devices, users, onlyReceived) = exposure.CountContacts();

                // Those with contact come first, so the list is complete as soon as it has someone else
                var atLeast = exposure.Truncated && rows == exposure.Sightings.Count ? "at least " : string.Empty;
                sb.AppendLine(rows == 0 ? exposure.Truncated ? $"- No contact among the {exposure.Sightings.Count} results that were kept." : "- Defender recorded no contact beyond email receipt for the indicators searched."
                    : devices + users == 0 ? "- Someone opened a link, connected, or has the file, but Defender names neither the device nor the user."
                    : $"- **{atLeast}{devices} device(s)** and **{atLeast}{users} user(s)** had contact: opened a link, connected, or have the file.");
                if (onlyReceived > 0)
                {
                    sb.AppendLine($"- **{(exposure.Truncated ? "at least " : string.Empty)}{onlyReceived} user(s)** only received an email with one of these indicators.");
                }

                foreach (var sighting in exposure.MostUrgentFirst().Take(10))
                {
                    var subject = string.Join(" / ", new[] { sighting.Device, sighting.User }.Where(v => v is not null));
                    sb.AppendLine($"  - {sighting.Source}: `{SanitizeMarkdownCell(subject)}` ({sighting.Hits} event(s), last {sighting.LastSeenUtc:u})");
                }
            }

            if (exposure.Truncated || exposure.Sightings.Count > 10)
            {
                sb.AppendLine($"- Showing {Math.Min(exposure.Sightings.Count, 10)} of {exposure.Sightings.Count} retained sightings.{(exposure.Truncated ? " Defender results were cut short." : string.Empty)}");
            }

            if (exposure.NotSearched is { Count: > 0 } notSearched)
            {
                sb.AppendLine($"- Not searched: {string.Join(", ", notSearched.GroupBy(s => s.Reason).Select(g => $"{g.Count()} ({SanitizeMarkdownCell(g.Key)})"))}");
            }

            sb.AppendLine();
        }

        if (investigationCase.EmailCopies is { } copies)
        {
            sb.AppendLine("#### Copies of the Email (Defender for Office 365)");
            sb.AppendLine($"- {SanitizeMarkdownCell(copies.Summarise())}");
            sb.AppendLine();
        }

        if (investigationCase.DefenderBlocks?.Where(b => b.Succeeded).ToList() is { Count: > 0 } blocks)
        {
            const int most = 10;
            sb.AppendLine("#### Blocked in Defender");
            foreach (var block in blocks.Take(most))
            {
                sb.AppendLine($"- {AsDefanged(CaseExplainer.Defang(block.Value))} — " + (block.RemovedAtUtc is { } removed
                    ? $"no longer, removed {removed:u} by {SanitizeMarkdownCell(block.RemovedBy)}"
                    : $"until {block.ExpiresAtUtc:u}, by {SanitizeMarkdownCell(block.RequestedBy)}"));
            }

            if (blocks.Count > most)
            {
                sb.AppendLine($"- _...and {blocks.Count - most} more in the case_");
            }

            sb.AppendLine();
        }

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

        // Sentinel refuses comments above 30,000 characters, which long links alone can reach.
        const int maxLength = 28_000;
        if (sb.Length > maxLength)
        {
            sb.Length = maxLength;
            sb.Length = sb.ToString().LastIndexOf('\n') + 1;
            sb.AppendLine().AppendLine("_This summary was shortened. The case has the rest._").AppendLine();
        }

        // Portal link
        sb.AppendLine($"🔗 **NineLives Case:** [{investigationCase.CaseId}]({portalBase}/cases/{Uri.EscapeDataString(investigationCase.CaseId)})");

        return sb.ToString();
    }

    private static void WriteExplanation(StringBuilder comment, CaseExplanation explanation)
    {
        const int most = 6;
        const int maxText = 600;
        void List(string title, IReadOnlyList<string> lines)
        {
            if (lines.Count == 0)
            {
                return;
            }

            comment.AppendLine($"#### {title}");
            foreach (var line in lines.Take(most))
            {
                comment.AppendLine($"- {line}");
            }

            if (lines.Count > most)
            {
                comment.AppendLine($"- _...and {lines.Count - most} more in the case_");
            }

            comment.AppendLine();
        }

        List("Why", [.. explanation.Reasons.Select(r => $"**{SanitizeMarkdownCell(r.Severity)}**: {SanitizeMarkdownCell(r.Text, maxText)}")]);
        List("Not Checked", [.. explanation.NotChecked.Select(gap => SanitizeMarkdownCell(gap, maxText))]);
    }

    /// <summary>The sender of an email decides how long its name is. The address is at the end, so a long text is cut in the middle.</summary>
    private static string AsCode(string? value, string otherwise)
    {
        const int start = 120;
        const int end = 120;
        var text = string.Join(' ', SanitizeMarkdownCell(value, int.MaxValue, inCode: true).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return text.Length == 0 ? otherwise : $"`{(text.Length <= start + end ? text : $"{text[..start]}…{text[^end..]}")}`";
    }

    private static string AsDefanged(string indicator) => $"`{Shorten(string.Concat(indicator.Where(ch => ch != '`' && !IsInvisible(ch))))}`";

    private static string Shorten(string value) => value.Length <= 200 ? value : value[..200] + "…";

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
    /// Strips Markdown control/injection characters (\r, \n, `, [, ], | and other control chars, and those that turn
    /// the direction of the text)
    /// and bounds length before interpolating untrusted values into Sentinel Markdown comments. Sentinel turns a bare
    /// address into a link, so addresses are defanged unless an analyst wrote them.
    /// </summary>
    /// <param name="inCode">Between backticks nothing works, so the text can stay as it is.</param>
    public static string SanitizeMarkdownCell(string? value, int maxLength = 256, bool keepAddresses = false, bool inCode = false)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        // First, because an address that is taken apart by one of these signs is whole again without it
        value = string.Concat(value.Replace("[.]", "(.)", StringComparison.Ordinal).Replace("[:]", "(:)", StringComparison.Ordinal).Where(ch => ch is not ('`' or '[' or ']' or '|') && (inCode || ch is not ('<' or '>' or '*')) && !IsInvisible(ch)));
        if (!keepAddresses)
        {
            value = value
                .Replace("http://", "hxxp://", StringComparison.OrdinalIgnoreCase)
                .Replace("https://", "hxxps://", StringComparison.OrdinalIgnoreCase)
                .Replace("www.", "www(.)", StringComparison.OrdinalIgnoreCase);
            value = OtherProtocol().Replace(value, "(:)//");
        }

        return value[..Math.Min(value.Length, maxLength > 0 ? maxLength : 256)].Trim();
    }

    [GeneratedRegex(@"(?<!hxxps?)://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherProtocol();

    /// <summary>A sign that ends the line, or that turns the direction of the text.</summary>
    private static bool IsInvisible(char ch) => char.IsControl(ch) || ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069');

    private static string EscapeStixValue(string raw) =>
        raw.Replace("\\", "\\\\", StringComparison.Ordinal)
           .Replace("'", "\\'", StringComparison.Ordinal);

    private static string? FirstNonEmpty(string? primary, string? fallback) =>
        !string.IsNullOrWhiteSpace(primary) ? primary : fallback;
}

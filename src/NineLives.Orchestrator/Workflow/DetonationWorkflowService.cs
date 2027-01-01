using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Cyberbro;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Workflow;

public sealed partial class DetonationWorkflowService : IDetonationWorkflowService, IDisposable
{
    private const int MaxUrlsToInspect = 10;
    private const int MaxTitleLength = 500;
    private const int MaxInputLength = 1024 * 1024;
    private const int MaxCommentLength = 4000;

    // The verdict of such a case is about the file. All others are about their links, whatever is added to them.
    private const string NothingToOpen = "The incident has no link to open, and NineLives does not run files.";
    private static readonly string[] Severities = ["High", "Medium", "Low", "Informational"];

    // Longer than a Logic Apps HTTP action keeps retrying, short enough that a deliberate re-run is a new case.
    private static readonly TimeSpan DuplicateIncidentWindow = TimeSpan.FromMinutes(10);

    // Extensions kept on redacted artifact filenames so analysts retain file type without preserving dotted surnames or IDs.
    private static readonly HashSet<string> SafeRedactedFileExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".eml", ".msg", ".ics", ".mbox", ".uue", ".vcf",
        ".pdf", ".doc", ".docx", ".docm", ".dot", ".dotx", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlt", ".xltx", ".xltm", ".xll", ".ppt", ".pptx", ".pptm", ".rtf", ".odt", ".ods", ".odp", ".one", ".onepkg",
        ".txt", ".csv", ".tsv", ".log", ".md", ".xml", ".json", ".yaml", ".yml", ".ini", ".cfg", ".html", ".htm", ".mht", ".mhtml", ".svg", ".hta",
        ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso", ".img", ".vhd", ".vhdx", ".dmg", ".pkg",
        ".js", ".jse", ".mjs", ".cjs", ".ts", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".ws", ".wsf", ".wsh", ".bat", ".cmd", ".sh", ".py", ".pyw", ".pl", ".rb", ".php", ".jar", ".class",
        ".exe", ".dll", ".ocx", ".msi", ".msp", ".msix", ".com", ".scr", ".pif", ".cpl", ".sys", ".drv", ".lnk", ".url", ".rdp", ".reg", ".inf", ".chm", ".apk", ".ipa", ".deb", ".rpm",
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".ico", ".avif", ".heic",
        ".dat", ".bin", ".p7m", ".p7s"
    };

    private readonly KeyedLocks _incidentLocks = new();
    private readonly KeyedLocks _writeBackLocks = new();

    // Defender has one entry for an indicator, whichever case has asked for it, so cases must not change them side by side
    private readonly SemaphoreSlim _blockLock = new(1, 1);

    private readonly IIocExtractor _iocExtractor;
    private readonly IPhishingInspector _phishingInspector;
    private readonly IStaticArtifactAnalyzer _staticArtifactAnalyzer;
    private readonly ICyberbroClient _cyberbroClient;
    private readonly INekoChamberOrchestrator _nekoOrchestrator;
    private readonly ISentinelSoarClient _sentinelClient;
    private readonly IDefenderClient _defenderClient;
    private readonly IIndicatorPolicy _indicatorPolicy;
    private readonly IAuditAndCaseStore _store;
    private readonly NineLivesSecurityOptions _securityOptions;
    private readonly IReadOnlyCollection<string> _ownDomains;
    private readonly TimeSpan _triageTimeLimit;
    private readonly ILogger<DetonationWorkflowService> _logger;

    public DetonationWorkflowService(
        IIocExtractor iocExtractor,
        IPhishingInspector phishingInspector,
        IStaticArtifactAnalyzer staticArtifactAnalyzer,
        ICyberbroClient cyberbroClient,
        INekoChamberOrchestrator nekoOrchestrator,
        ISentinelSoarClient sentinelClient,
        IDefenderClient defenderClient,
        IIndicatorPolicy indicatorPolicy,
        IAuditAndCaseStore store,
        IOptions<NineLivesSecurityOptions> securityOptions,
        IOptions<SentinelOptions> sentinelOptions,
        ILogger<DetonationWorkflowService> logger,
        IOptions<DefenderOptions>? defenderOptions = null)
    {
        _iocExtractor = iocExtractor;
        _phishingInspector = phishingInspector;
        _staticArtifactAnalyzer = staticArtifactAnalyzer;
        _cyberbroClient = cyberbroClient;
        _nekoOrchestrator = nekoOrchestrator;
        _sentinelClient = sentinelClient;
        _defenderClient = defenderClient;
        _indicatorPolicy = indicatorPolicy;
        _store = store;
        _securityOptions = securityOptions.Value;
        _ownDomains = defenderOptions?.Value.ProtectedDomains ?? [];
        _triageTimeLimit = TimeSpan.FromSeconds(Math.Clamp(sentinelOptions.Value.TriageTimeoutSeconds, 1, 600));
        _logger = logger;
    }

    public async Task<InvestigationCase> CreateAndTriageCaseAsync(
        CreateCaseRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(principal);

        if (request.Title?.Length > MaxTitleLength)
        {
            throw new ArgumentException($"Title must be at most {MaxTitleLength} characters.");
        }

        var severity = ParseSeverity(request.Severity);
        var externalId = ParseExternalId(request.ExternalId);
        if (externalId is not null && await _store.FindByExternalIdAsync(ResolveActor(principal), externalId, fileSha256: null, ct).ConfigureAwait(false) is { } earlier)
        {
            return earlier with { Existing = true };
        }

        if (!string.IsNullOrWhiteSpace(request.TargetUrl))
        {
            request = request with { TargetUrl = _iocExtractor.CompleteLink(request.TargetUrl) };
            if (!Uri.TryCreate(request.TargetUrl, UriKind.Absolute, out _))
            {
                throw new ArgumentException("This is not a link. Enter it as in https://example.com/page, or leave the field empty.");
            }
        }

        var combinedInput = BuildCombinedInput(request.RawInput, request.TargetUrl);
        if (combinedInput.Length > MaxInputLength)
        {
            throw new ArgumentException($"The input must be at most {MaxInputLength:N0} characters. Upload larger content as a file.");
        }

        // The source of an email is encoded, so searching it as text would miss its links and attachments
        var pastedEmail = await AnalyzePastedEmailAsync(request.RawInput, ct).ConfigureAwait(false);
        var extractedIocs = pastedEmail.Count == 0
            ? _iocExtractor.Extract(combinedInput, isMessage: true)
            // The pasted text is not the file that arrived, so its own hash means nothing
            : IndicatorLimits.Merge([_iocExtractor.Extract(request.TargetUrl), pastedEmail[0].CarvedIocs, CollectIndicators([.. pastedEmail.Skip(1)])]);

        var phishingInspections = request.RunPhishingInspection
            ? await InspectUrlsAsync(CollectDistinctUrls(request.TargetUrl, extractedIocs), ct).ConfigureAwait(false)
            : [];
        ct.ThrowIfCancellationRequested();

        CyberbroAnalysisReport? cyberbroReport = null;
        if (request.RunCyberbro && !string.IsNullOrWhiteSpace(combinedInput))
        {
            var lookup = pastedEmail.Count == 0 ? combinedInput : string.Join('\n', extractedIocs.Where(i => i.Type != IocType.Email).Select(i => i.Value));
            cyberbroReport = await _cyberbroClient.AnalyzeAsync(lookup, null, ct).ConfigureAwait(false);
        }

        var now = DateTimeOffset.UtcNow;
        var caseId = GenerateCaseId(now);
        var actor = ResolveActor(principal);
        var cleanedTitle = string.IsNullOrWhiteSpace(request.Title) ? string.Empty : CaseExplainer.WithoutInvisible(request.Title).Trim();
        var title = string.IsNullOrWhiteSpace(cleanedTitle) ? "Manual Threat Triage" : cleanedTitle;

        var investigationCase = WithEvidence(new InvestigationCase(
            CaseId: caseId,
            Title: title,
            Source: "Manual",
            SentinelIncidentId: null,
            SentinelIncidentNumber: null,
            SentinelSubscriptionId: null,
            SentinelResourceGroup: null,
            SentinelWorkspaceName: null,
            Severity: string.Empty,
            Status: CaseStatus.Open,
            CreatedBy: actor,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            RiskScore: 0,
            Verdict: ThreatVerdict.Unknown,
            RawInput: combinedInput,
            ExtractedIocs: extractedIocs,
            PhishingInspections: [],
            ArtifactAnalyses: pastedEmail,
            CyberbroReport: null,
            Chambers: []), [], phishingInspections, cyberbroReport);
        investigationCase = investigationCase with
        {
            Severity = NormalizeSeverity(severity, investigationCase.Verdict),
            IsSeverityChosen = severity is null || principal.AuthMethod == "ApiKey" ? null : true,
            ExternalId = externalId,
            TriagedAtUtc = now
        };

        investigationCase = await _store.CreateCaseAsync(investigationCase, CaseCreated(investigationCase, principal, sourceIp, request.TargetUrl), ct).ConfigureAwait(false);
        if (investigationCase.CaseId != caseId)
        {
            return investigationCase with { Existing = true };
        }

        await AuditBlockedLinksAsync(caseId, phishingInspections, principal, sourceIp, isTyped: url => pastedEmail.Count == 0 || url == request.TargetUrl).ConfigureAwait(false);

        if (request.LaunchDetonationChamber)
        {
            try
            {
                var chamber = await _nekoOrchestrator.LaunchChamberAsync(
                    caseId: caseId,
                    targetUrl: ResolvePrimaryUrl(request.TargetUrl, extractedIocs),
                    sampleSha256: null,
                    profile: request.BrowserProfile,
                    ttlMinutes: request.ChamberTtlMinutes,
                    actor: AuditActor.ForLaunch(principal, sourceIp),
                    ct: ct).ConfigureAwait(false);

                investigationCase = await WithLaunchedChamberAsync(investigationCase, chamber).ConfigureAwait(false);
            }
            catch (Exception launchFailure)
            {
                // The case is stored. With an error, a client would send it again and get a second one.
                _logger.LogWarning(launchFailure, "The chamber of the new case {CaseId} was not started.", caseId);
                var (noted, reason) = await NoteFailedLaunchAsync(caseId, actor, launchFailure).ConfigureAwait(false);
                investigationCase = (noted ?? investigationCase) with { DetonationError = reason };
            }
        }

        return investigationCase;
    }

    private static string? ParseExternalId(string? externalId)
    {
        const int maxLength = 200;
        var name = externalId?.Trim();
        return string.IsNullOrEmpty(name) ? null
            : name.Length <= maxLength && !name.Any(char.IsControl) ? name
            : throw new ArgumentException($"The externalId must have at most {maxLength} characters, on one line.");
    }

    public async Task<StaticArtifactAnalysisResult?> FindEarlierUploadAsync(AnalyzeSampleRequest request, AuthenticatedPrincipal principal, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(principal);
        if (ParseExternalId(request.ExternalId) is not { } name)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(request.CaseId))
        {
            throw new ArgumentException("The externalId names a new case, so it cannot be used together with a caseId.");
        }

        if (request.Content is not { Length: > 0 } content)
        {
            return null;
        }

        var sha256 = Convert.ToHexStringLower(SHA256.HashData(content));
        return await _store.FindByExternalIdAsync(ResolveActor(principal), name, sha256, ct).ConfigureAwait(false) is { } earlier ? DescribeEarlierUpload(earlier, sha256) : null;
    }

    private static StaticArtifactAnalysisResult DescribeEarlierUpload(InvestigationCase earlier, string sha256) => earlier.ArtifactAnalyses.First(a => a.Sha256 == sha256) with
    {
        CaseId = earlier.CaseId,
        Verdict = earlier.Verdict,
        RiskScore = earlier.RiskScore,
        CaseVerdict = earlier.Verdict,
        CaseRiskScore = earlier.RiskScore,
        Explanation = CaseExplainer.Explain(earlier, DateTimeOffset.UtcNow),
        Existing = true
    };

    /// <summary>Whoever opens the case later has to see that nobody has looked at the page.</summary>
    private async Task<(InvestigationCase? Case, string Reason)> NoteFailedLaunchAsync(string caseId, string actor, Exception failure)
    {
        var reason = failure is ArgumentException or InvalidOperationException or UpstreamServiceException ? failure.Message : "The log has the reason.";
        try
        {
            return (await _store.UpdateCaseAsync(caseId, c => c.Activity?.LastOrDefault()?.Summary == ChamberCaseLink.NotStarted ? c : c.WithActivity(actor, ChamberCaseLink.NotStarted, reason), CancellationToken.None).ConfigureAwait(false), reason);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Could not note on case {CaseId} that its chamber was not started.", caseId);
            return (null, reason);
        }
    }

    /// <summary>A link to an address inside the network can be an attempt to reach it through NineLives, whoever sent the link.</summary>
    /// <param name="isTyped">
    /// Whether the principal has entered a link. Emails and incidents bring links to the servers of the organisation every
    /// day, and every entry in the ledger can alert somebody.
    /// </param>
    private async Task AuditBlockedLinksAsync(string caseId, IEnumerable<PhishingInspectionResult> inspections, AuthenticatedPrincipal principal, string sourceIp, Func<string, bool>? isTyped = null)
    {
        // An attacker decides how many links an email has
        const int maxEntries = 10;
        foreach (var inspection in inspections.Where(i => i.BlockedReason is not null && (i.RiskScore > 0 || isTyped?.Invoke(i.OriginalUrl) == true)).Take(maxEntries))
        {
            await _store.AppendAuditAsync(new LedgerEntry(
                AuditActor.From(principal, sourceIp), "phishing.inspect.blocked_ssrf", "Url", caseId, "Denied",
                new() { ["url"] = inspection.OriginalUrl, ["reason"] = inspection.BlockedReason! })).ConfigureAwait(false);
        }
    }

    private static LedgerEntry CaseCreated(InvestigationCase investigationCase, AuthenticatedPrincipal principal, string sourceIp, string? targetUrl = null) => new(
        AuditActor.From(principal, sourceIp), "case.create", "InvestigationCase", investigationCase.CaseId, "Success",
        new()
        {
            ["title"] = investigationCase.Title,
            ["source"] = investigationCase.Source,
            ["sentinelIncidentId"] = investigationCase.SentinelIncidentId ?? string.Empty,
            ["targetUrl"] = targetUrl ?? string.Empty,
            ["verdict"] = investigationCase.Verdict.ToString(),
            ["riskScore"] = investigationCase.RiskScore.ToString(CultureInfo.InvariantCulture),
            ["iocCount"] = investigationCase.ExtractedIocs.Count.ToString(CultureInfo.InvariantCulture),
            ["phishingCount"] = investigationCase.PhishingInspections.Count.ToString(CultureInfo.InvariantCulture)
        });

    public async Task<SentinelIngestResponse> HandleSentinelIncidentAsync(
        SentinelIncidentWebhookPayload payload,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(principal);

        // Refused before anything is stored, so that the sender notices a value that Sentinel does not have
        payload = payload with { Severity = ParseSeverity(payload.Severity) ?? string.Empty };
        var (normalizedInput, primaryTargetUrl) = NormalizeSentinelIncidentInput(payload);
        var ignoredEntities = payload.Entities?.Count(e => string.IsNullOrWhiteSpace(e?.Value)) ?? 0;

        // Logic Apps retries a call that times out while the first one is still running. Without this, one incident
        // would produce several cases, comments and detonation sessions.
        using var incidentLock = await _incidentLocks.AcquireAsync(payload.IncidentId, ct).ConfigureAwait(false);
        var recent = await _store.FindRecentCasesByIncidentAsync(payload.IncidentId, DateTimeOffset.UtcNow - DuplicateIncidentWindow, ct).ConfigureAwait(false);
        var indicators = _iocExtractor.Extract(normalizedInput).Select(i => i.Value).ToList();
        var duplicate = recent.FirstOrDefault(c => indicators.Count == 0
            ? c.RawInput == normalizedInput
            : c.ExtractedIocs.Select(i => i.Value).ToHashSet(IndicatorComparer.Instance).IsSupersetOf(indicators));
        if (duplicate?.TriagedAtUtc is not null)
        {
            _logger.LogInformation(
                "Sentinel incident {IncidentId} was already triaged as {CaseId}; returning the existing case.",
                payload.IncidentId,
                duplicate.CaseId);

            // The earlier delivery may have failed before the incident got its chamber or its comment. This retry is the last chance.
            string? stillNotStarted = null;
            var link = primaryTargetUrl ?? ResolvePrimaryUrl(null, duplicate.ExtractedIocs);
            if (payload.AutoLaunchDetonation && link is null)
            {
                // The case says it already, and another entry would look like a change of somebody else
                stillNotStarted = NothingToOpen;
            }
            else if (payload.AutoLaunchDetonation && duplicate.Chambers.All(c => c.Status == ChamberStatus.Failed))
            {
                // Kasm may run the session of a launch that it did not answer, and must not run two
                (duplicate, stillNotStarted) = duplicate.Chambers.FirstOrDefault(c => !c.HasNeverRun && c.EndConfirmation is null) is { } unclear
                    ? (duplicate, unclear.BurnReason)
                    : await LaunchForIncidentAsync(duplicate, payload, link, principal, sourceIp).ConfigureAwait(false);
            }

            var known = payload.WriteBackToSentinel && duplicate.SentinelSync?.CommentedAtUtc is null
                ? await WriteBackAsync(duplicate, principal, sourceIp).ConfigureAwait(false)
                : new SentinelIngestResponse(duplicate, SentinelWriteBack: null);
            return known with { Existing = true, DetonationError = stillNotStarted, IgnoredEntityCount = ignoredEntities };
        }

        // Stored before any slow check, so that no incident is lost when one hangs or the caller gives up. From here on
        // the request's cancellation is ignored. A case left behind by a restart is picked up by the retry.
        ct = CancellationToken.None;
        var actor = ResolveActor(principal);
        var investigationCase = duplicate ?? NewIncidentCase(payload, normalizedInput, actor);
        if (duplicate is null)
        {
            investigationCase = await _store.CreateCaseAsync(investigationCase, CaseCreated(investigationCase, principal, sourceIp), ct).ConfigureAwait(false);
        }

        var caseId = investigationCase.CaseId;
        primaryTargetUrl ??= ResolvePrimaryUrl(null, investigationCase.ExtractedIocs);
        investigationCase = await TriageIncidentAsync(investigationCase, payload, primaryTargetUrl, principal, sourceIp).ConfigureAwait(false);
        await AuditBlockedLinksAsync(caseId, investigationCase.PhishingInspections, principal, sourceIp).ConfigureAwait(false);

        string? detonationError = null;
        if (payload.AutoLaunchDetonation)
        {
            (investigationCase, detonationError) = await LaunchForIncidentAsync(investigationCase, payload, primaryTargetUrl, principal, sourceIp).ConfigureAwait(false);
        }

        var response = payload.WriteBackToSentinel
            ? await WriteBackAsync(investigationCase, principal, sourceIp).ConfigureAwait(false)
            : new SentinelIngestResponse(investigationCase, SentinelWriteBack: null);
        return response with { DetonationError = detonationError, IgnoredEntityCount = ignoredEntities };
    }

    /// <summary>A chamber that does not start must not cost the incident its case and its comment.</summary>
    private async Task<(InvestigationCase Case, string? Error)> LaunchForIncidentAsync(
        InvestigationCase investigationCase,
        SentinelIncidentWebhookPayload payload,
        string? targetUrl,
        AuthenticatedPrincipal principal,
        string sourceIp)
    {
        try
        {
            if (targetUrl is null)
            {
                // An empty browser shows nothing, but Sentinel would say that something was detonated
                throw new InvalidOperationException(NothingToOpen);
            }

            var chamber = await _nekoOrchestrator.LaunchChamberAsync(
                caseId: investigationCase.CaseId,
                targetUrl: targetUrl,
                sampleSha256: null,
                profile: payload.BrowserProfile,
                ttlMinutes: null,
                actor: AuditActor.ForLaunch(principal, sourceIp),
                ct: CancellationToken.None).ConfigureAwait(false);
            return (await WithLaunchedChamberAsync(investigationCase, chamber).ConfigureAwait(false), null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Automatic detonation failed for Sentinel incident {IncidentId} (case {CaseId}); continuing write-back.",
                payload.IncidentId,
                investigationCase.CaseId);
            var (noted, reason) = await NoteFailedLaunchAsync(investigationCase.CaseId, ResolveActor(principal), ex).ConfigureAwait(false);
            return (noted ?? investigationCase, reason);
        }
    }

    private InvestigationCase NewIncidentCase(SentinelIncidentWebhookPayload payload, string normalizedInput, string actor)
    {
        var now = DateTimeOffset.UtcNow;
        var title = payload.Title?.Trim();
        return new InvestigationCase(
            CaseId: GenerateCaseId(now),
            Title: string.IsNullOrEmpty(title) ? $"Sentinel Incident {payload.IncidentId}" : title[..Math.Min(title.Length, MaxTitleLength)],
            Source: "MicrosoftSentinel",
            SentinelIncidentId: payload.IncidentId,
            SentinelIncidentNumber: payload.IncidentNumber,
            SentinelSubscriptionId: payload.SubscriptionId,
            SentinelResourceGroup: payload.ResourceGroupName,
            SentinelWorkspaceName: payload.WorkspaceName,
            Severity: NormalizeSeverity(payload.Severity, ThreatVerdict.Unknown),
            Status: CaseStatus.Open,
            CreatedBy: actor,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            RiskScore: 0,
            Verdict: ThreatVerdict.Unknown,
            RawInput: normalizedInput,
            ExtractedIocs: _iocExtractor.Extract(normalizedInput),
            PhishingInspections: [],
            ArtifactAnalyses: [],
            CyberbroReport: null,
            Chambers: []);
    }

    /// <summary>Runs every automated check under one time limit and records what finished.</summary>
    private async Task<InvestigationCase> TriageIncidentAsync(
        InvestigationCase investigationCase,
        SentinelIncidentWebhookPayload payload,
        string? primaryTargetUrl,
        AuthenticatedPrincipal principal,
        string sourceIp)
    {
        var actor = ResolveActor(principal);
        using var limit = new CancellationTokenSource(_triageTimeLimit);
        var inspecting = InspectUrlsAsync(CollectDistinctUrls(primaryTargetUrl, investigationCase.ExtractedIocs), limit.Token);
        var enriching = EnrichIncidentAsync(investigationCase, limit.Token);

        // Read-only, and done before write-back so the incident comment states who is already affected. It leaves out what
        // turned out to be harmless, but does not wait forever for a link that never answers.
        await Task.WhenAny(Task.WhenAll(inspecting, enriching), Task.Delay(_triageTimeLimit / 2, limit.Token)).ConfigureAwait(false);
        var known = investigationCase with
        {
            PhishingInspections = inspecting.IsCompletedSuccessfully ? await inspecting.ConfigureAwait(false) : [],
            CyberbroReport = enriching.IsCompletedSuccessfully ? await enriching.ConfigureAwait(false) : null
        };
        var hunting = HuntIncidentAsync(known, actor, limit.Token);
        await Task.WhenAll(inspecting, enriching, hunting).ConfigureAwait(false);

        var inspections = await inspecting.ConfigureAwait(false);
        var report = await enriching.ConfigureAwait(false);
        var exposure = await hunting.ConfigureAwait(false);
        return await _store.UpdateCaseAsync(
            investigationCase.CaseId,
            c =>
            {
                // An analyst can already have added checks of their own
                var triaged = WithEvidence(c, [], inspections, report);
                return (triaged with
                {
                    Exposure = exposure ?? c.Exposure,
                    Severity = string.IsNullOrWhiteSpace(payload.Severity) ? NormalizeSeverity(null, triaged.Verdict) : c.Severity,
                    TriagedAtUtc = DateTimeOffset.UtcNow
                }).WithActivity(actor, $"Finished automated triage: {triaged.Verdict}, risk {RiskScores.Display(triaged.RiskScore, triaged.Verdict)}");
            },
            triaged => new LedgerEntry(
                AuditActor.From(principal, sourceIp), "sentinel.incident.ingest", "InvestigationCase", triaged.CaseId, "Success",
                new()
                {
                    ["sentinelIncidentId"] = payload.IncidentId,
                    ["sentinelIncidentNumber"] = payload.IncidentNumber?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                    ["severity"] = triaged.Severity,
                    ["verdict"] = triaged.Verdict.ToString(),
                    ["riskScore"] = triaged.RiskScore.ToString(CultureInfo.InvariantCulture),
                    ["iocCount"] = triaged.ExtractedIocs.Count.ToString(CultureInfo.InvariantCulture),
                    ["autoDetonationRequested"] = payload.AutoLaunchDetonation.ToString(),
                    ["defenderDevicesExposed"] = (triaged.Exposure?.DeviceCount ?? 0).ToString(CultureInfo.InvariantCulture),
                    ["defenderUsersExposed"] = (triaged.Exposure?.UserCount ?? 0).ToString(CultureInfo.InvariantCulture),
                    ["writeBackRequested"] = payload.WriteBackToSentinel.ToString()
                }),
            CancellationToken.None).ConfigureAwait(false) ?? investigationCase;
    }

    /// <summary>
    /// Inspects URLs in parallel. One that fails or runs out of time is reported as not assessed, because leaving it out
    /// would read as if nothing was wrong with it.
    /// </summary>
    private async Task<IReadOnlyList<PhishingInspectionResult>> InspectUrlsAsync(IEnumerable<string> urls, CancellationToken ct)
    {
        // A site can take its time at every step, and whoever asked, such as a playbook, stops waiting after two minutes
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(_triageTimeLimit);
        return await Task.WhenAll(urls.Select(async url =>
        {
            try
            {
                return await _phishingInspector.InspectAsync(url, limit.Token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Phishing inspection failed for URL {Url}; continuing triage.", url);
                return new PhishingInspectionResult(
                    url, null, [], [], null, null, null, null, IsPunycode: false, HttpStatusCode: 0,
                    Findings: ["The inspection did not finish, so this URL has not been assessed."],
                    RiskScore: 0, ThreatVerdict.Unknown, DateTimeOffset.UtcNow);
            }
        })).ConfigureAwait(false);
    }

    private async Task<CyberbroAnalysisReport?> EnrichIncidentAsync(InvestigationCase investigationCase, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(investigationCase.RawInput))
        {
            return null;
        }

        try
        {
            return await _cyberbroClient.AnalyzeAsync(investigationCase.RawInput, null, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // One check that fails, for whatever reason, must not cost the incident the results of the others
            return new CyberbroAnalysisReport(
                string.Empty, Completed: false, [], [], 0, 0, DateTimeOffset.UtcNow, Explain(ex, "Enrichment", investigationCase.CaseId));
        }
    }

    private async Task<DefenderExposure?> HuntIncidentAsync(InvestigationCase investigationCase, string actor, CancellationToken ct)
    {
        if (!_defenderClient.IsEnabled)
        {
            return null;
        }

        try
        {
            return await _defenderClient.HuntAsync(investigationCase, actor, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new DefenderExposure(DateTimeOffset.UtcNow, actor, 0, 0, 0, Truncated: false, [], Explain(ex, "The search", investigationCase.CaseId));
        }
    }

    private string Explain(Exception exception, string check, string caseId)
    {
        if (exception is OperationCanceledException)
        {
            return $"{check} did not finish in time.";
        }

        _logger.LogError(exception, "{Check} failed for case {CaseId}; continuing triage.", check, caseId);
        return $"{check} failed. The log has the details.";
    }

    public Task<InvestigationCase?> UpdateCaseAsync(string caseId, UpdateCaseRequest request, AuthenticatedPrincipal principal, string sourceIp, CancellationToken ct = default, int? bulkBatchSize = null) =>
        ChangeCaseAsync(caseId, request, principal, sourceIp, listed: null, ct, bulkBatchSize);

    public async Task<AssignedCases> AssignCasesAsync(AssignCasesRequest request, AuthenticatedPrincipal principal, string sourceIp, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var comment = string.IsNullOrWhiteSpace(request.Comment) ? null : CaseExplainer.WithoutInvisible(request.Comment).Trim();
        if (string.IsNullOrWhiteSpace(comment))
        {
            comment = null;
        }

        var update = new UpdateCaseRequest(AssignedTo: request.AssignedTo ?? string.Empty, Comment: comment);
        // Validate assignee and handover note upfront so an invalid input never leaves the batch partially assigned.
        _ = ValidateUpdate(update, comment);

        var (assigned, left) = (new List<string>(), new List<string>());
        foreach (var listed in request.Cases.OfType<CaseOwner>().DistinctBy(c => c.CaseId))
        {
            try
            {
                var updated = await ChangeCaseAsync(listed.CaseId, update, principal, sourceIp, listed, ct).ConfigureAwait(false);
                (updated is null ? left : assigned).Add(listed.CaseId);
            }
            catch (InvalidOperationException)
            {
                left.Add(listed.CaseId);
            }
        }

        return new AssignedCases(assigned, left);
    }

    /// <param name="listed">How the case was in the list from which it is changed, without anybody having opened it.</param>
    private async Task<InvestigationCase?> ChangeCaseAsync(
        string caseId,
        UpdateCaseRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CaseOwner? listed,
        CancellationToken ct,
        int? bulkBatchSize = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(principal);

        var comment = string.IsNullOrWhiteSpace(request.Comment) ? null : CaseExplainer.WithoutInvisible(request.Comment).Trim();
        if (string.IsNullOrWhiteSpace(comment))
        {
            comment = null;
        }

        var severity = ValidateUpdate(request, comment);
        var actor = ResolveActor(principal);
        var changes = new Dictionary<string, string>();

        var result = await _store.UpdateCaseAsync(
            caseId,
            current => Looked(current, Change(current)),
            updated =>
            {
                if (changes.Count == 0 && comment is null)
                {
                    return null;
                }

                if (comment is not null)
                {
                    changes["comment"] = comment;
                }

                if (bulkBatchSize is > 1)
                {
                    changes["bulkClose"] = "true";
                    changes["bulkBatchSize"] = bulkBatchSize.Value.ToString(CultureInfo.InvariantCulture);
                }

                return new LedgerEntry(AuditActor.From(principal, sourceIp), "case.update", "InvestigationCase", caseId, "Success", changes);
            },
            ct).ConfigureAwait(false);

        // A no-op PATCH returns the unchanged case without writing case.update.
        // Bulk assignment returns only IDs, and a scoped writer may only see the outcome.
        if (result is not null && listed is null && changes.Count == 0 && principal.HasPermission(NineLivesPermissions.CasesRead))
        {
            await _store.AppendAuditAsync(LedgerEntry.CaseRead(principal, result.CaseId)).ConfigureAwait(false);
        }

        return result;

        // A playbook that assigns a case has not looked at it
        InvestigationCase Looked(InvestigationCase before, InvestigationCase after) =>
            ReferenceEquals(before, after) || before.FirstLookUtc is not null || principal.AuthMethod == "ApiKey" || listed is not null ? after : after with { FirstLookUtc = before.FindEarlierLook() ?? DateTimeOffset.UtcNow };

        InvestigationCase Change(InvestigationCase current)
        {
            changes.Clear();
            var next = current;

            var changesClosedCase = request.Status is not null ||
                request.AssignedTo is not null ||
                request.Severity is not null ||
                request.Classification is not null ||
                request.IsReporterAnswered is not null ||
                request.MaliciousIndicators is not null;
            if (principal.AuthMethod == "ApiKey" && changesClosedCase && current.Resolution is { IsByAPerson: true })
            {
                throw new CaseClosedByAnalystException($"{current.Resolution.ClosedBy} has closed this case, and a script cannot change the decision of a person or alter a closed case's assignee, severity, or reporter-answered state. Add a note instead.");
            }

            if (listed is not null && (current.Status == CaseStatus.Closed || !string.Equals(listed.AssignedTo ?? string.Empty, current.AssignedTo ?? string.Empty, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidOperationException("Somebody has taken or closed this case in the meantime.");
            }

            if (request.ExpectedActivityCount is { } seen && current.Activity?.Skip(seen).LastOrDefault(a => !a.IsAboutChamber) is { } latest)
            {
                throw new InvalidOperationException(
                    $"{latest.Actor} changed this case while you had it open ({latest.Summary}). Check the case and try again.");
            }

            if (request.AssignedTo is not null)
            {
                var assignee = string.IsNullOrWhiteSpace(request.AssignedTo) ? null : request.AssignedTo.Trim();
                if (!string.Equals(assignee, current.AssignedTo, StringComparison.OrdinalIgnoreCase))
                {
                    changes["assignedTo"] = assignee ?? string.Empty;
                    changes["previousAssignedTo"] = current.AssignedTo ?? string.Empty;
                    next = (next with { AssignedTo = assignee })
                        .WithActivity(actor, assignee is null ? "Cleared the assignee" : $"Assigned to {assignee}");
                }
            }

            if (severity is not null && severity != current.Severity)
            {
                changes["severity"] = severity;
                changes["previousSeverity"] = current.Severity;
                next = (next with { Severity = severity, IsSeverityChosen = principal.AuthMethod == "ApiKey" ? null : true })
                    .WithActivity(actor, $"Changed severity from {current.Severity} to {severity}");
            }

            var now = DateTimeOffset.UtcNow;
            if (request.IsReporterAnswered is { } isAnswered && (isAnswered || current.ReporterAnswer is not null))
            {
                changes["reporterAnswered"] = isAnswered ? "true" : "false";
                next = (next with { ReporterAnswer = isAnswered ? new ReporterAnswer(actor, now) : null })
                    .WithActivity(actor, isAnswered ? "Answered the reporter" : "Took back that the reporter was answered", atUtc: now);
            }

            if (request is { Status: CaseStatus.Closed, Classification: { } classification })
            {
                changes["status"] = nameof(CaseStatus.Closed);
                changes["previousStatus"] = current.Status.ToString();
                changes["classification"] = classification.ToString();
                changes["verdict"] = current.Verdict.ToString();
                changes["riskScore"] = current.RiskScore.ToString(CultureInfo.InvariantCulture);
                var named = ResolveNamedIndicators(current, request.MaliciousIndicators);
                var published = classification != CaseClassification.TruePositive ? null : named ?? _indicatorPolicy.SelectByEvidence(current);
                if (named is { Count: > 0 })
                {
                    changes["maliciousIndicators"] = string.Join(' ', named.Select(i => i.Value));
                    next = next.WithActivity(actor, $"Named {(named.Count == 1 ? "1 indicator" : $"{named.Count} indicators")} as malicious: {string.Join(", ", named.Select(i => i.DefangedValue))}", atUtc: now);
                }

                // An acknowledgement while open cannot cover a decision that had not yet been made.
                var needsFinalReply = current.Status != CaseStatus.Closed || current.Resolution?.Classification != classification;
                var updatedReporterAnswer = request.IsReporterAnswered is null && needsFinalReply
                    ? null
                    : next.ReporterAnswer;

                var priorHistory = current.Resolution is { } superseded
                    ? [.. current.AllPriorResolutions(), superseded]
                    : current.PriorResolutions;

                return (next with
                {
                    Status = CaseStatus.Closed,
                    ReporterAnswer = updatedReporterAnswer,

                    // Closing it a second time replaces the decision without opening the case
                    FirstResolution = current.FirstResolution ?? current.Resolution,
                    PriorResolutions = priorHistory,
                    Resolution = new CaseResolution(classification, comment!, actor, now)
                    {
                        Verdict = current.Verdict,
                        RiskScore = current.RiskScore,
                        MaliciousIndicators = published?.Select(i => i.Value).ToList(),
                        AreIndicatorsFromChecks = published is not null && named is null ? true : null
                    }
                }).WithActivity(actor, $"Closed as {classification}", comment, atUtc: now);
            }

            if (request.Status is { } status && status != current.Status)
            {
                changes["status"] = status.ToString();
                changes["previousStatus"] = current.Status.ToString();
                var isReopening = current.Status == CaseStatus.Closed;
                var summary = isReopening ? "Reopened the case"
                    : status == CaseStatus.InProgress ? "Started the investigation"
                    : "Returned the case to the queue";
                var priorHistory = isReopening && current.Resolution is { } previous
                    ? [.. current.AllPriorResolutions(), previous]
                    : current.PriorResolutions;
                return (next with
                {
                    Status = status,
                    Resolution = null,
                    // Reopening a closed case means any prior answer to the reporter may no longer match the outcome
                    // (the earlier "Answered the reporter" activity entry remains preserved in the timeline).
                    ReporterAnswer = isReopening && request.IsReporterAnswered is null ? null : next.ReporterAnswer,
                    FirstResolution = current.FirstResolution ?? current.Resolution,
                    PriorResolutions = priorHistory,
                    ReopenCount = isReopening ? (current.ReopenCount ?? 0) + 1 : current.ReopenCount
                }).WithActivity(actor, summary, comment);
            }

            return comment is null ? next : next.WithActivity(actor, listed is not null ? CaseActivity.HandoverNoteSummary : "Added a note", comment);
        }
    }

    /// <summary>A name that is not in the case would never be published, and nobody would notice.</summary>
    private List<ExtractedIoc>? ResolveNamedIndicators(InvestigationCase investigationCase, IReadOnlyList<string>? named)
    {
        if (named is null)
        {
            return null;
        }

        var known = investigationCase.ExtractedIocs.DistinctBy(i => i.Value, IndicatorComparer.Instance).ToDictionary(i => i.Value, IndicatorComparer.Instance);

        // First as it is: a stored link can have a defanged one inside of it, and to refang that would make another link
        return named.Select(n => known.ContainsKey(n.Trim()) ? n.Trim() : _iocExtractor.Refang(n.Trim())).Distinct(IndicatorComparer.Instance).Select(value =>
            !known.TryGetValue(value, out var ioc) ? throw new ArgumentException($"'{CaseExplainer.Defang(value)}' is not an indicator of this case.")
            : _indicatorPolicy.GetRefusal(ioc) is { } refusal ? throw new ArgumentException($"'{ioc.DefangedValue}' is never published: {refusal}.")
            : ioc).ToList();
    }

    /// <summary>Returns the requested severity in its canonical spelling, or null when it is not being changed.</summary>
    private static string? ValidateUpdate(UpdateCaseRequest request, string? comment)
    {
        if (request is { Status: null, AssignedTo: null, Severity: null, Classification: null, IsReporterAnswered: null } && comment is null)
        {
            throw new ArgumentException("Provide a status, assignee, severity, isReporterAnswered or comment to change.");
        }

        if (comment?.Length > MaxCommentLength)
        {
            throw new ArgumentException($"A comment must be at most {MaxCommentLength} characters.");
        }

        if (request.Status is { } status && !Enum.IsDefined(status) || request.Classification is { } value && !Enum.IsDefined(value))
        {
            throw new ArgumentException("Unknown status or classification.");
        }

        if (request.Status == CaseStatus.Closed && (request.Classification is null || comment is null))
        {
            throw new ArgumentException("Closing a case requires a classification and a comment.");
        }

        if (request.Status != CaseStatus.Closed && request.Classification is not null)
        {
            throw new ArgumentException("A classification can only be set when closing a case.");
        }

        if (request.MaliciousIndicators is { } named && (request.Classification != CaseClassification.TruePositive || named.Count > IndicatorPolicy.MaxPublishedPerCase || named.Any(string.IsNullOrWhiteSpace)))
        {
            throw new ArgumentException($"'maliciousIndicators' has up to {IndicatorPolicy.MaxPublishedPerCase} indicators of the case, and only when it is closed as a TruePositive.");
        }

        if (request.AssignedTo is { } assignee && (assignee.Trim().Length > 254 || assignee.Any(char.IsControl)))
        {
            throw new ArgumentException("The assignee must be an email address or name of up to 254 characters.");
        }

        return request.Severity is null ? null : ParseSeverity(request.Severity) ?? throw UnknownSeverity();
    }

    /// <summary>Returns the severity as Sentinel writes it, or null when there is none.</summary>
    private static string? ParseSeverity(string? severity) => string.IsNullOrWhiteSpace(severity)
        ? null
        : Severities.FirstOrDefault(s => string.Equals(s, severity.Trim(), StringComparison.OrdinalIgnoreCase)) ?? throw UnknownSeverity();

    private static ArgumentException UnknownSeverity() => new($"Severity must be one of {string.Join(", ", Severities)}.");

    public async Task<SentinelWriteBackResult?> WriteBackCaseAsync(
        string caseId,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default) =>
        await _store.GetCaseAsync(caseId, ct).ConfigureAwait(false) is { } investigationCase
            ? (await WriteBackAsync(investigationCase, principal, sourceIp).ConfigureAwait(false)).SentinelWriteBack
            : null;

    /// <summary>Not cancellable: whatever reaches Sentinel must also be recorded on the case.</summary>
    private async Task<SentinelIngestResponse> WriteBackAsync(
        InvestigationCase investigationCase,
        AuthenticatedPrincipal principal,
        string sourceIp)
    {
        // Two write-backs at once would both see the same indicators as unpublished.
        using var writeBackLock = await _writeBackLocks.AcquireAsync(investigationCase.CaseId, CancellationToken.None).ConfigureAwait(false);
        investigationCase = await _store.GetCaseAsync(investigationCase.CaseId, CancellationToken.None).ConfigureAwait(false) ?? investigationCase;

        var result = await _sentinelClient.WriteCaseSummaryToSentinelAsync(investigationCase, CancellationToken.None).ConfigureAwait(false);
        var published = result.PublishedIndicators ?? [];
        var withdrawn = result.WithdrawnIndicators ?? [];
        var entry = new LedgerEntry(
            AuditActor.From(principal, sourceIp), "sentinel.writeback", "InvestigationCase", investigationCase.CaseId,
            !result.Succeeded ? "Failed" : result.ThreatIndicatorsFailed > 0 ? "Partial" : "Success",
            new()
            {
                ["sentinelIncidentId"] = investigationCase.SentinelIncidentId ?? string.Empty,
                ["commentPosted"] = result.CommentPosted.ToString(),
                ["indicatorsPushed"] = result.ThreatIndicatorsPushed.ToString(CultureInfo.InvariantCulture),
                ["indicatorsWithdrawn"] = withdrawn.Count.ToString(CultureInfo.InvariantCulture),
                ["message"] = result.Message ?? string.Empty
            });
        if (!result.CommentPosted && published.Count == 0 && withdrawn.Count == 0)
        {
            await _store.AppendAuditAsync(entry).ConfigureAwait(false);
            return new SentinelIngestResponse(investigationCase, result);
        }

        var recorded = await RecordAsync(
            investigationCase.CaseId,
            c =>
            {
                var now = DateTimeOffset.UtcNow;
                var current = c.SentinelSync?.CurrentIndicators(now) ?? [];
                var names = (c.SentinelSync?.IndicatorNames ?? new Dictionary<string, string>()).Concat(result.IndicatorNames ?? new Dictionary<string, string>())
                    .Where(n => !withdrawn.Contains(n.Key)).DistinctBy(n => n.Key).ToDictionary();
                return c with
                {
                    SentinelSync = new SentinelSyncState(
                        result.CommentPosted ? now : c.SentinelSync?.CommentedAtUtc,
                        [.. current.Union(published).Where(pattern => withdrawn.Count == 0 || names.ContainsValue(pattern))],
                        current.Count > 0 ? c.SentinelSync!.IndicatorsExpireAtUtc
                            : published.Count > 0 ? now + SentinelSyncState.IndicatorLifetime
                            : null)
                    { IndicatorNames = names.Count > 0 ? names : null }
                };
            },
            entry).ConfigureAwait(false);
        return new SentinelIngestResponse(recorded ?? investigationCase, result);
    }

    /// <summary>The launch already linked the chamber in the store; this picks up that copy and any concurrent change.</summary>
    private async Task<InvestigationCase> WithLaunchedChamberAsync(InvestigationCase investigationCase, DetonationChamber chamber) =>
        (await _store.GetCaseAsync(investigationCase.CaseId, CancellationToken.None).ConfigureAwait(false) ?? investigationCase)
        .WithChamber(chamber);

    public async Task<InvestigationCase?> HuntCaseAsync(
        string caseId,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        var investigationCase = await _store.GetCaseAsync(caseId, ct).ConfigureAwait(false);
        if (investigationCase is null)
        {
            return null;
        }

        var redactionsBefore = CountPersonalDataRedactions(investigationCase);
        var exposure = await _defenderClient.HuntAsync(investigationCase, ResolveActor(principal), ct).ConfigureAwait(false);
        var actor = ResolveActor(principal);
        return await RecordAsync(
            caseId,
            c => CountPersonalDataRedactions(c) > redactionsBefore
                ? c.WithActivity(actor, "Skipped storing Defender hunt sightings because personal details were removed while the lookup was running")
                : (c with { Exposure = exposure }).WithActivity(actor, "Searched Defender XDR"),
            new LedgerEntry(
                AuditActor.From(principal, sourceIp), "defender.hunt", "InvestigationCase", caseId, exposure.ErrorMessage is null ? "Success" : "Failed",
                new()
                {
                    ["devices"] = exposure.DeviceCount.ToString(CultureInfo.InvariantCulture),
                    ["users"] = exposure.UserCount.ToString(CultureInfo.InvariantCulture),
                    ["lookbackDays"] = exposure.LookbackDays.ToString(CultureInfo.InvariantCulture),
                    ["error"] = exposure.ErrorMessage ?? string.Empty
                })).ConfigureAwait(false);
    }

    public async Task<InvestigationCase?> FindEmailCopiesAsync(
        string caseId,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        if (await _store.GetCaseAsync(caseId, ct).ConfigureAwait(false) is not { } investigationCase)
        {
            return null;
        }

        var redactionsBefore = CountPersonalDataRedactions(investigationCase);
        var found = await _defenderClient.FindEmailCopiesAsync(investigationCase, ResolveActor(principal), ct).ConfigureAwait(false);
        var actor = ResolveActor(principal);
        return await RecordAsync(
            caseId,
            c => CountPersonalDataRedactions(c) > redactionsBefore
                ? c.WithActivity(actor, "Skipped storing Defender mailbox copies because personal details were removed while the lookup was running")
                : (c with { EmailCopies = found.After(c.EmailCopies) }).WithActivity(actor, "Searched mailboxes for copies of the email"),
            new LedgerEntry(
                AuditActor.From(principal, sourceIp), "defender.email.search", "InvestigationCase", caseId, found.ErrorMessage is null ? "Success" : "Failed",
                new()
                {
                    ["copies"] = found.Copies.Count.ToString(CultureInfo.InvariantCulture),
                    ["mailboxes"] = found.Copies.Select(c => c.Recipient).Distinct(StringComparer.OrdinalIgnoreCase).Count().ToString(CultureInfo.InvariantCulture),
                    ["lookbackDays"] = found.LookbackDays.ToString(CultureInfo.InvariantCulture),
                    ["error"] = found.ErrorMessage ?? string.Empty
                })).ConfigureAwait(false);
    }

    private static int CountPersonalDataRedactions(InvestigationCase investigationCase) =>
        (investigationCase.Activity ?? []).Count(a => string.Equals(a.Summary, PersonalDetailsRemovedSummary, StringComparison.Ordinal));

    private const string PersonalDetailsRemovedSummary = "Removed personal details";

    public async Task<InvestigationCase?> MoveEmailCopiesAsync(
        string caseId,
        DefenderEmailRequest request,
        bool back,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        // One removes an email while somebody else puts it back, and Defender does both in any order
        await _blockLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await MoveEmailCopiesInTurnAsync(caseId, request, back, principal, sourceIp, ct).ConfigureAwait(false);
        }
        finally
        {
            _blockLock.Release();
        }
    }

    private async Task<InvestigationCase?> MoveEmailCopiesInTurnAsync(
        string caseId,
        DefenderEmailRequest request,
        bool back,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct)
    {
        const int maxReasonLength = 500;
        if (await _store.GetCaseAsync(caseId, ct).ConfigureAwait(false) is not { } investigationCase)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Trim().Length > maxReasonLength)
        {
            throw new ArgumentException($"A reason of up to {maxReasonLength} characters is required to {(back ? "put emails back" : "remove emails")}.");
        }

        // Everything is checked first, so that a refused email never leaves a request half done
        var known = investigationCase.EmailCopies?.Copies ?? [];
        var targets = (request.Copies ?? []).Select(r => known.FirstOrDefault(c => c.Is(r?.NetworkMessageId, r?.Recipient)) switch
        {
            null => throw new ArgumentException($"The email '{r?.NetworkMessageId}' to '{r?.Recipient}' is not one that the search for case {caseId} has found."),
            { IsRemoved: false } copy when back => throw new ArgumentException($"The email to '{copy.Recipient}' was not removed."),
            { IsInMailbox: false } copy when !back => throw new ArgumentException($"The email to '{copy.Recipient}' is not in the mailbox ({copy.Location})."),

            // Somebody else was faster. Asking Defender again would write their name out of the case. Without an answer, or
            // when a later search still finds it, it can be asked for again.
            { IsRemoved: true, IsRemovalUnconfirmed: not true, StillThereAtUtc: null } copy when !back => throw new ArgumentException(
                string.Create(CultureInfo.InvariantCulture, $"{copy.RemovedBy} has removed the email to '{copy.Recipient}' already, on {copy.RemovedAtUtc:yyyy-MM-dd HH:mm} UTC.")),
            var copy => copy
        }).Distinct().ToList();
        if (targets.Count == 0)
        {
            throw new ArgumentException($"Name the emails to {(back ? "put back" : "remove")}.");
        }

        if (!back)
        {
            // Two cases of one campaign can list the same mailbox copy; refuse a second confirmed removal just as within one case,
            // unless a fresh, successful search in this case still found the email in the mailbox long after the other case's removal.
            var otherRemovals = await _store.FindRemovedEmailsInOtherCasesAsync(
                caseId,
                [.. targets.Select(t => new EmailCopyReference(t.NetworkMessageId, t.Recipient))],
                ct).ConfigureAwait(false);
            var searchedAt = investigationCase.EmailCopies is { ErrorMessage: null } emailCopies
                ? emailCopies.SearchedAtUtc
                : (DateTimeOffset?)null;
            foreach (var copy in targets)
            {
                var latestOther = otherRemovals
                    .Where(r => copy.Is(r.NetworkMessageId, r.Recipient))
                    .OrderByDescending(r => r.RemovedAtUtc)
                    .FirstOrDefault();
                if (latestOther is not null &&
                    !(searchedAt is { } at && copy.IsInMailboxNow && at - latestOther.RemovedAtUtc > EmailCopies.TimeToRemove))
                {
                    var who = string.IsNullOrWhiteSpace(latestOther.RemovedBy) ? "Another administrator" : latestOther.RemovedBy;
                    throw new ArgumentException(string.Create(
                        CultureInfo.InvariantCulture,
                        $"{who} has removed the email to '{copy.Recipient}' already in case {latestOther.CaseId}, on {latestOther.RemovedAtUtc.ToUniversalTime():yyyy-MM-dd HH:mm} UTC."));
                }
            }
        }

        var (actor, reason, now) = (ResolveActor(principal), request.Reason.Trim(), DateTimeOffset.UtcNow);
        EmailCopy Removed(EmailCopy copy) => copy with { RemovedAtUtc = now, RemovedBy = actor, IsRemovalUnconfirmed = true, StillThereAtUtc = null, ReturnedAtUtc = null, ReturnedBy = null, Error = "Defender has not confirmed the removal." };
        if (!back)
        {
            // Before Defender is asked, so that neither a crash nor a search at the same time can lose what may be gone
            await _store.UpdateCaseAsync(caseId, c => c with { EmailCopies = Change(c.EmailCopies, targets, Removed) }, CancellationToken.None).ConfigureAwait(false);
        }

        var result = await _defenderClient.MoveEmailsAsync(investigationCase, targets, back, reason, actor).ConfigureAwait(false);
        EmailCopy Outcome(EmailCopy copy) => (result, back) switch
        {
            ({ Error: null }, true) => copy with { ReturnedAtUtc = now, ReturnedBy = actor, IsRemovalUnconfirmed = null, StillThereAtUtc = null, Error = null },
            ({ Error: null }, false) => Removed(copy) with { IsRemovalUnconfirmed = null, Error = null },
            ({ IsUnclear: true }, true) => copy with { Error = $"Defender did not confirm that it is back. {result.Error}" },
            ({ IsUnclear: true }, false) => Removed(copy) with { Error = $"Defender did not confirm the removal. {result.Error}" },
            (_, true) => copy with { Error = $"Could not be put back. {result.Error}" },

            // As it was before, because Defender has refused
            _ => targets.Find(t => t.Is(copy.NetworkMessageId, copy.Recipient))! with { Error = $"Could not be removed. {result.Error}" }
        };

        var emails = targets.Count == 1 ? "1 email" : $"{targets.Count} emails";
        var action = back ? "put back" : "remove";
        var summary = result.Error is null ? (back ? $"Had {emails} put back into mailboxes" : $"Had {emails} removed from mailboxes")
            : result.IsUnclear ? $"Asked Defender to {action} {emails}, which it did not confirm"
            : $"Defender refused to {action} {emails}";
        return await RecordAsync(
            caseId,
            c => (c with { EmailCopies = Change(c.EmailCopies, targets, Outcome) with { TrackingUrl = result.TrackingUrl } })
                .WithActivity(actor, summary, reason),
            new LedgerEntry(
                AuditActor.From(principal, sourceIp), back ? "defender.email.return" : "defender.email.remove", "InvestigationCase", caseId, result.Error is null ? "Success" : result.IsUnclear ? "Degraded" : "Failed",
                new()
                {
                    ["emails"] = targets.Count.ToString(CultureInfo.InvariantCulture),
                    ["recipients"] = string.Join(' ', targets.Select(t => t.Recipient).Distinct(StringComparer.OrdinalIgnoreCase)),
                    ["networkMessageIds"] = string.Join(' ', targets.Select(t => t.NetworkMessageId).Distinct(StringComparer.OrdinalIgnoreCase)),
                    ["reason"] = reason,
                    ["error"] = result.Error ?? string.Empty
                })).ConfigureAwait(false);
    }

    /// <summary>Changes these emails in the list. One that a search has dropped in the meantime is in it again afterwards.</summary>
    private static EmailCopies Change(EmailCopies? list, List<EmailCopy> targets, Func<EmailCopy, EmailCopy> change)
    {
        list ??= new EmailCopies(DateTimeOffset.UtcNow, string.Empty, 0, Truncated: false, []);
        var missing = targets.Where(t => !list.Copies.Any(c => c.Is(t.NetworkMessageId, t.Recipient)));
        return list with { Copies = [.. list.Copies.Select(c => targets.Exists(t => t.Is(c.NetworkMessageId, c.Recipient)) ? change(c) : c), .. missing.Select(change)] };
    }

    public async Task<InvestigationCase?> BlockCaseIndicatorsAsync(
        string caseId,
        DefenderBlockRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        await _blockLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await BlockCaseIndicatorsInTurnAsync(caseId, request, principal, sourceIp, ct).ConfigureAwait(false);
        }
        finally
        {
            _blockLock.Release();
        }
    }

    private async Task<InvestigationCase?> BlockCaseIndicatorsInTurnAsync(
        string caseId,
        DefenderBlockRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct)
    {
        var investigationCase = await _store.GetCaseAsync(caseId, ct).ConfigureAwait(false);
        if (investigationCase is null)
        {
            return null;
        }

        var blocks = await _defenderClient
            .BlockAsync(investigationCase, request.Indicators, request.Reason, ResolveActor(principal), ct)
            .ConfigureAwait(false);

        // A new result replaces the earlier one, except that a failed retry does not end a block that is still active.
        var succeeded = blocks.Count(b => b.Succeeded);
        return await RecordAsync(
            caseId,
            c => (c with
            {
                DefenderBlocks = (c.DefenderBlocks ?? [])
                    .Where(existing => !blocks.Any(b =>
                        IndicatorComparer.Instance.Equals(b.Value, existing.Value) &&
                        (b.Succeeded || !existing.Succeeded)))
                    .Concat(blocks)
                    .ToList()
            }).WithActivity(ResolveActor(principal), $"Blocked {succeeded} of {blocks.Count} indicators in Defender", request.Reason.Trim()),
            new LedgerEntry(
                AuditActor.From(principal, sourceIp), "defender.indicator.block", "InvestigationCase", caseId,
                succeeded == blocks.Count ? "Success" : succeeded == 0 ? "Failed" : "Partial",
                new()
                {
                    ["blocked"] = string.Join(' ', blocks.Where(b => b.Succeeded).Select(b => b.Type == IocType.Url ? SentLink.Of(b.Value) : b.Value)),
                    ["failed"] = string.Join(' ', blocks.Where(b => !b.Succeeded).Select(b => b.Type == IocType.Url ? SentLink.Of(b.Value) : b.Value)),
                    ["expiresAtUtc"] = blocks[0].ExpiresAtUtc.ToString("O", CultureInfo.InvariantCulture),
                    ["reason"] = request.Reason.Trim()
                })).ConfigureAwait(false);
    }

    public async Task<InvestigationCase?> UnblockCaseIndicatorsAsync(
        string caseId,
        DefenderUnblockRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        await _blockLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await UnblockCaseIndicatorsInTurnAsync(caseId, request, principal, sourceIp, ct).ConfigureAwait(false);
        }
        finally
        {
            _blockLock.Release();
        }
    }

    public async Task<bool> DeleteCaseAsync(string caseId, string reason, AuditActor actor, CancellationToken ct = default)
    {
        await _blockLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await _store.DeleteCaseAsync(caseId, reason, actor).ConfigureAwait(false);
        }
        finally
        {
            _blockLock.Release();
        }
    }

    [GeneratedRegex(@"[a-zA-Z0-9._%+\-]+@(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex EmailAddressRegex();

    public async Task<InvestigationCase?> RedactCasePersonalDataAsync(string caseId, string reason, AuditActor actor, CancellationToken ct = default)
    {
        const int maxReasonLength = 500;
        ArgumentNullException.ThrowIfNull(actor);
        if (reason?.Trim() is not { Length: > 0 and <= maxReasonLength } cleanReason)
        {
            throw new ArgumentException($"Give a reason with up to {maxReasonLength} characters. It goes into the ledger.");
        }

        await _blockLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var otherCampaignCases = 0;
            if (await _store.GetCaseAsync(caseId, ct).ConfigureAwait(false) is { } beforeRedact)
            {
                var beforeKey = beforeRedact.CampaignKey ?? SameEmail.CampaignKeyOf(beforeRedact);
                if (!string.IsNullOrWhiteSpace(beforeKey))
                {
                    otherCampaignCases = await _store.CountCampaignSiblingsAsync(beforeKey, caseId, ct).ConfigureAwait(false);
                }
            }

            var keptRemovedEmails = 0;
            return await _store.UpdateCaseSecurelyAsync(
                caseId,
                c =>
                {
                    var returnWindowCutoff = DateTimeOffset.UtcNow.AddDays(-30);
                    var removedCopies = c.EmailCopies?.Copies
                        .Where(copy => copy.IsRemoved && copy.RemovedAtUtc > returnWindowCutoff)
                        .Select(copy => copy with { Sender = "[Redacted]", Subject = "[Redacted]" })
                        .ToList();
                    keptRemovedEmails = removedCopies?.Count ?? 0;

                    var redactedCopies = keptRemovedEmails > 0 && c.EmailCopies is not null
                        ? c.EmailCopies with { Copies = removedCopies!, NotSearched = null, ErrorMessage = null }
                        : null;

                    // Field-aware scrubbing for email artifacts only: never alter script/binary MatchedIndicators or unrelated words.
                    var personalValues = new List<string>();
                    static void Collect(List<string> list, string? value)
                    {
                        var trimmed = value?.Trim();
                        if (trimmed is { Length: >= 2 })
                        {
                            list.Add(trimmed);
                        }
                    }

                    Collect(personalValues, c.Reporter?.Name);
                    Collect(personalValues, c.Reporter?.Address);
                    Collect(personalValues, c.Reporter?.Message);
                    foreach (var a in c.ArtifactAnalyses)
                    {
                        if (a.Email is { } em)
                        {
                            Collect(personalValues, em.From);
                            Collect(personalValues, em.SenderAddress);
                            Collect(personalValues, em.ReplyTo);
                            Collect(personalValues, em.Subject);
                            Collect(personalValues, em.Recipients);
                            Collect(personalValues, em.MessageId);
                            Collect(personalValues, em.Forwarded?.Sender);
                            Collect(personalValues, em.Forwarded?.Subject);
                        }
                    }

                    var orderedPersonal = personalValues
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .OrderByDescending(v => v.Length)
                        .ToList();

                    string ScrubEmailText(string text)
                    {
                        var result = text;
                        if (result.StartsWith("Email from ", StringComparison.Ordinal))
                        {
                            var checksIndex = result.IndexOf(". Sender checks:", StringComparison.Ordinal);
                            result = checksIndex >= 0
                                ? $"Email from [Redacted], subject \"[Redacted]\"{result[checksIndex..]}"
                                : "Email from [Redacted], subject \"[Redacted]\".";
                        }

                        // Always redact quoted forms (e.g. "Subject" / 'Sender'), and only replace unquoted values at non-word boundaries
                        // when >= 4 characters so short subjects such as "IT" never corrupt unrelated words like "bitsadmin".
                        foreach (var value in orderedPersonal)
                        {
                            result = result.Replace($"\"{value}\"", "\"[Redacted]\"", StringComparison.OrdinalIgnoreCase);
                            result = result.Replace($"'{value}'", "'[Redacted]'", StringComparison.OrdinalIgnoreCase);
                            if (value.Length >= 4)
                            {
                                result = Regex.Replace(
                                    result,
                                    $@"(?<!\w){Regex.Escape(value)}(?!\w)",
                                    "[Redacted]",
                                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                            }
                        }

                        return EmailAddressRegex().Replace(result, "[Redacted]");
                    }

                    static string RedactedFileName(string? original, int index)
                    {
                        var ext = Path.GetExtension(original ?? string.Empty);
                        var safeExt = SafeRedactedFileExtensions.Contains(ext)
                            ? ext.ToLowerInvariant()
                            : string.Empty;
                        return string.Create(CultureInfo.InvariantCulture, $"redacted-{index}{safeExt}");
                    }

                    // Map every artifact filename to a neutral placeholder (preserving recognized extensions only) so uploaded names
                    // such as "elena-vance-referral.eml" or "elena.vance" cannot linger in the case, search index, reports, or SOAR replays.
                    var fileNameMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    var redactedNames = new string[c.ArtifactAnalyses.Count];
                    for (var i = 0; i < c.ArtifactAnalyses.Count; i++)
                    {
                        var placeholder = RedactedFileName(c.ArtifactAnalyses[i].FileName, i + 1);
                        redactedNames[i] = placeholder;
                        if (!string.IsNullOrEmpty(c.ArtifactAnalyses[i].FileName))
                        {
                            fileNameMap.TryAdd(c.ArtifactAnalyses[i].FileName, placeholder);
                        }
                    }

                    var orderedFileNames = fileNameMap
                        .OrderByDescending(kv => kv.Key.Length)
                        .ToList();

                    // Single-pass filename substitution across explicit analyzer filename contexts only:
                    // never rescans generated placeholders (e.g. an artifact named "redacted" cannot mutate "redacted-1.pdf"),
                    // never alters ordinary finding prose (e.g. "File extension masquerading..."),
                    // and handles short filenames such as "Ana" in "Attachment Ana (Plain Text): ...".
                    var alt = string.Join("|", orderedFileNames.Select(kv => Regex.Escape(kv.Key)));
                    var filenamePattern = orderedFileNames.Count == 0
                        ? null
                        : new Regex(
                            $"(?:(?<quote>['\"])(?<name>{alt})\\k<quote>" +
                            $"|(?:(?<=^Attachment |^Contains )(?<name>{alt})(?= \\())" +
                            $"|(?:(?<=^)(?<name>{alt})(?=$|: ))" +
                            $"|(?:(?<=archive entry: )(?<name>{alt})(?=$|\\r|\\n))" +
                            $"|(?:(?<=The analysis of )(?<name>{alt})(?= ran out of time))" +
                            $"|(?:(?<=\\bfiles? in )(?<name>{alt})(?= (?:could not|went beyond|cannot be read)))" +
                            $"|(?:(?<=The archive )(?<name>{alt})(?= is damaged)))",
                            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

                    string ReplaceFileNames(string text)
                    {
                        var updated = TimedOutArchiveNamesRegex().Replace(text, "because analysis ran out of time ([Redacted]), so something in it");
                        if (filenamePattern is null)
                        {
                            return updated;
                        }

                        return filenamePattern.Replace(updated, match =>
                        {
                            var name = match.Groups["name"].Value;
                            var replacement = fileNameMap.TryGetValue(name, out var mapped) ? mapped : "redacted";
                            return match.Groups["quote"].Success
                                ? $"{match.Groups["quote"].Value}{replacement}{match.Groups["quote"].Value}"
                                : replacement;
                        });
                    }

                    string? ResolveSafeContainer(string? container, int artifactIndex)
                    {
                        if (container is null)
                        {
                            return null;
                        }

                        // Keep downloaded-file URLs intact so MITRE ATT&CK mapping and evidence deduplication keep working.
                        if (container.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                            || container.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                        {
                            return container;
                        }

                        // Associate children of duplicate parent filenames with their nearest preceding parent artifact.
                        for (var j = artifactIndex - 1; j >= 0; j--)
                        {
                            if (string.Equals(c.ArtifactAnalyses[j].FileName, container, StringComparison.OrdinalIgnoreCase))
                            {
                                return redactedNames[j];
                            }
                        }

                        return fileNameMap.TryGetValue(container, out var mapped)
                            ? mapped
                            : "redacted";
                    }

                    var redactedArtifacts = c.ArtifactAnalyses
                        .Select((a, idx) =>
                        {
                            var safeName = redactedNames[idx];
                            var safeContainer = ResolveSafeContainer(a.ContainedIn, idx);

                            // Replace filenames against the original text BEFORE email-header scrubbing so a subject
                            // prefix inside a filename (e.g. "Referral" inside "Referral - Elena Vance.pdf") cannot break
                            // filename matching. Keep email-header scrubbing strictly on email artifacts so command evidence
                            // on non-email attachments (e.g. "bitsadmin ") is never altered by an email subject.
                            string ScrubArtifactText(string text) => a.Email is null
                                ? ReplaceFileNames(text)
                                : ScrubEmailText(ReplaceFileNames(text));

                            var scrubbedFindings = a.Findings.Select(ScrubArtifactText).ToList();
                            var scrubbedReasons = a.Reasons is null
                                ? null
                                : a.Reasons.Select(r => r with { Text = ScrubArtifactText(r.Text) }).ToList();
                            var scrubbedRules = a.MatchedRules.Select(rule => rule with
                            {
                                MatchedIndicators = [.. rule.MatchedIndicators.Select(ScrubArtifactText)]
                            }).ToList();

                            return a.Email is null
                                ? a with
                                {
                                    FileName = safeName,
                                    ContainedIn = safeContainer,
                                    Findings = scrubbedFindings,
                                    Reasons = scrubbedReasons,
                                    MatchedRules = scrubbedRules,
                                    CarvedIocs = [.. a.CarvedIocs.Where(ioc => ioc.Type != IocType.Email)],
                                    QrCodes = null
                                }
                                : a with
                                {
                                    FileName = safeName,
                                    ContainedIn = safeContainer,
                                    CarvedIocs = [.. a.CarvedIocs.Where(ioc => ioc.Type != IocType.Email)],
                                    Findings = scrubbedFindings,
                                    Reasons = scrubbedReasons,
                                    MatchedRules = scrubbedRules,
                                    QrCodes = null,
                                    Email = a.Email with
                                    {
                                        From = "[Redacted]",
                                        ReplyTo = null,
                                        Subject = "[Redacted]",
                                        Text = null,
                                        HiddenText = null,
                                        Fingerprint = null,
                                        MessageId = null,
                                        SenderAddress = null,
                                        Recipients = null,
                                        Forwarded = null
                                    }
                                };
                        })
                        .ToList();

                    string ScrubAnalysedActivity(string summary)
                    {
                        const string prefix = "Analysed ";
                        string? mappedName = null;
                        string? rest = null;

                        // Match complete known filenames longest-first before looking for ": ", so colons inside
                        // a filename (e.g. "Report: Elena Vance.pdf") are never mistaken for the verdict separator.
                        foreach (var (orig, replacement) in orderedFileNames)
                        {
                            if (summary.Length > prefix.Length + orig.Length + 2
                                && summary.AsSpan(prefix.Length, orig.Length).Equals(orig.AsSpan(), StringComparison.OrdinalIgnoreCase)
                                && summary.AsSpan(prefix.Length + orig.Length, 2).Equals(": ".AsSpan(), StringComparison.Ordinal))
                            {
                                mappedName = replacement;
                                rest = summary[(prefix.Length + orig.Length + 2)..];
                                break;
                            }
                        }

                        if (rest is null)
                        {
                            var verdictMatch = AnalysedVerdictSeparatorRegex().Match(summary, prefix.Length);
                            if (!verdictMatch.Success)
                            {
                                return "Analysed redacted";
                            }

                            mappedName = "redacted";
                            rest = summary[(verdictMatch.Index + 2)..];
                        }

                        var reportedIndex = rest.IndexOf(". Reported by ", StringComparison.Ordinal);
                        if (reportedIndex >= 0)
                        {
                            rest = $"{rest[..reportedIndex]}. Reported by [Redacted]";
                        }
                        else if (rest.Contains("Reported by ", StringComparison.Ordinal))
                        {
                            rest = "Reported by [Redacted]";
                        }

                        return $"Analysed {mappedName}: {ReplaceFileNames(rest)}";
                    }

                    var redactedActivity = (c.Activity ?? [])
                        .Select(entry => entry.Summary.StartsWith("Analysed ", StringComparison.Ordinal)
                            ? entry with
                            {
                                Summary = ScrubAnalysedActivity(entry.Summary),
                                Comment = entry.Summary.Contains("Reported by ", StringComparison.Ordinal) ? null : entry.Comment
                            }
                            : entry.Summary.Contains("Reported by ", StringComparison.Ordinal)
                                ? entry with { Summary = "Reported by [Redacted]", Comment = null }
                                : entry)
                        .ToList();

                    var isSentinelCase = string.Equals(c.Source, "MicrosoftSentinel", StringComparison.Ordinal);
                    var redactedTitle = c.Title.StartsWith(SameEmail.Title, StringComparison.OrdinalIgnoreCase)
                        || c.Title.StartsWith("Email: ", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(c.Title, "Reported email (personal details removed)", StringComparison.Ordinal)
                        || (!isSentinelCase && c.ArtifactAnalyses.Any(a => a.Email is not null))
                        ? "Reported email (personal details removed)"
                        : isSentinelCase
                            ? c.SentinelIncidentNumber is { } incidentNumber
                                ? string.Create(CultureInfo.InvariantCulture, $"Sentinel incident #{incidentNumber} (personal details removed)")
                                : "Sentinel incident (personal details removed)"
                            : "Case (personal details removed)";

                    // Preserve only the redacted placeholder name and SHA-256 for SampleUpload cases; never keep user text or raw filenames.
                    var isSyntheticUploadMeta = string.Equals(c.Source, InvestigationCase.UploadSource, StringComparison.Ordinal)
                        && c.RawInput.StartsWith("file:", StringComparison.Ordinal)
                        && c.RawInput.Contains(" sha256:", StringComparison.Ordinal);
                    var redactedRawInput = isSyntheticUploadMeta && redactedArtifacts.Count > 0 && redactedArtifacts[0].Sha256.Length > 0
                        ? $"file:{redactedArtifacts[0].FileName} sha256:{redactedArtifacts[0].Sha256}"
                        : "[Personal details removed]";

                    var noteParts = new List<string>(2);
                    if (keptRemovedEmails > 0)
                    {
                        noteParts.Add($"Kept {keptRemovedEmails} removed-mailbox reference{(keptRemovedEmails == 1 ? string.Empty : "s")} so Defender can still return {(keptRemovedEmails == 1 ? "it" : "them")}.");
                    }

                    if (otherCampaignCases > 0)
                    {
                        noteParts.Add($"{otherCampaignCases.ToString(CultureInfo.InvariantCulture)} other case{(otherCampaignCases == 1 ? string.Empty : "s")} in the same campaign {(otherCampaignCases == 1 ? "was" : "were")} not changed.");
                    }

                    var note = noteParts.Count > 0 ? string.Join(" ", noteParts) : null;

                    return (c with
                    {
                        Title = redactedTitle,
                        RawInput = redactedRawInput,
                        ExtractedIocs = [.. c.ExtractedIocs.Where(ioc => ioc.Type != IocType.Email)],
                        ArtifactAnalyses = redactedArtifacts,
                        Exposure = null,
                        EmailCopies = redactedCopies,
                        Reporter = null,
                        ReporterAnswer = null,
                        CampaignKey = null,
                        Activity = redactedActivity
                    }).WithActivity(actor.Name, PersonalDetailsRemovedSummary, note);
                },
                updated => new LedgerEntry(
                    actor,
                    "case.personal_data.redacted",
                    "InvestigationCase",
                    caseId,
                    "Success",
                    new()
                    {
                        ["reason"] = cleanReason,
                        ["status"] = updated.Status.ToString(),
                        ["verdict"] = updated.Verdict.ToString(),
                        ["keptRemovedEmailCount"] = keptRemovedEmails.ToString(CultureInfo.InvariantCulture),
                        ["otherCampaignCasesNotChanged"] = otherCampaignCases.ToString(CultureInfo.InvariantCulture)
                    }),
                CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _blockLock.Release();
        }
    }

    public async Task<InvestigationCase?> RecheckCaseLinksAsync(
        string caseId,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (await _store.GetCaseAsync(caseId, ct).ConfigureAwait(false) is not { } existing)
        {
            return null;
        }

        static bool IsHttpUrl(ExtractedIoc ioc) =>
            ioc.Type == IocType.Url &&
            Uri.TryCreate(ioc.Value, UriKind.Absolute, out var uri) &&
            (uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase));

        var allUrlIocs = existing.ExtractedIocs.Where(IsHttpUrl).ToList();
        if (allUrlIocs.Count == 0)
        {
            throw new ArgumentException("This case has no HTTP or HTTPS links to check.");
        }

        var inspectedByUrl = existing.PhishingInspections
            .GroupBy(p => p.OriginalUrl, IndicatorComparer.Instance)
            .ToDictionary(g => g.Key, g => g.Last(), IndicatorComparer.Instance);
        // Select unvisited URLs ahead of previously incomplete/failed inspections (timeouts, DNS/connection errors,
        // or unfinished redirect chains) so repeated re-checks always make progress through unvisited links while
        // also retrying incomplete links in the same batch (up to 10), excluding deliberately skipped personal action links.
        static bool IsIncompleteInspection(PhishingInspectionResult result) =>
            result.BlockedReason is null &&
            !PhishingInspector.IsPersonalActionSkipped(result) &&
            (result.HttpStatusCode == 0 || result.Findings.Any(AnalysisGap.IsIn));
        var unvisitedTargets = allUrlIocs.Where(ioc => !inspectedByUrl.ContainsKey(ioc.Value)).ToList();
        var incompleteTargets = allUrlIocs
            .Where(ioc => inspectedByUrl.TryGetValue(ioc.Value, out var prev) && IsIncompleteInspection(prev))
            .ToList();
        var priorityTargets = unvisitedTargets.Concat(incompleteTargets).ToList();
        var targets = CollectDistinctUrls(null, priorityTargets.Count > 0 ? priorityTargets : allUrlIocs);
        var inspections = await InspectUrlsAsync(targets, ct).ConfigureAwait(false);
        await AuditBlockedLinksAsync(caseId, inspections, principal, sourceIp).ConfigureAwait(false);

        var actor = ResolveActor(principal);
        var previousVerdict = existing.Verdict;
        var checkedLabel = inspections.Count == 1 ? "1 link" : $"{inspections.Count} links";
        return await _store.UpdateCaseAsync(
            caseId,
            c =>
            {
                previousVerdict = c.Verdict;
                var updated = WithEvidence(c, [], inspections, lookup: null);
                if (c.Verdict == ThreatVerdict.Unknown && updated.Verdict == ThreatVerdict.Benign && HasUnopenedLinks(updated))
                {
                    updated = updated with { Verdict = ThreatVerdict.Unknown };
                }

                var comment = c.Status == CaseStatus.Closed &&
                              c.IsFoundHarmless &&
                              updated.Verdict is ThreatVerdict.Suspicious or ThreatVerdict.Malicious
                    ? "The case was previously closed as harmless; review the new link findings and reopen if needed. The first decision was preserved."
                    : null;
                return updated.WithActivity(actor, $"Re-checked {checkedLabel}: {updated.Verdict}", comment);
            },
            updated => new LedgerEntry(
                AuditActor.From(principal, sourceIp),
                "case.links.rechecked",
                "InvestigationCase",
                caseId,
                "Success",
                new()
                {
                    ["linksChecked"] = inspections.Count.ToString(CultureInfo.InvariantCulture),
                    ["previousVerdict"] = previousVerdict.ToString(),
                    ["verdict"] = updated.Verdict.ToString(),
                    ["riskScore"] = updated.RiskScore.ToString(CultureInfo.InvariantCulture),
                    ["status"] = updated.Status.ToString()
                }),
            CancellationToken.None).ConfigureAwait(false);
    }

    private async Task<InvestigationCase?> UnblockCaseIndicatorsInTurnAsync(
        string caseId,
        DefenderUnblockRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct)
    {
        const int maxReasonLength = 500;
        if (await _store.GetCaseAsync(caseId, ct).ConfigureAwait(false) is not { } investigationCase)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Trim().Length > maxReasonLength)
        {
            throw new ArgumentException($"A reason of up to {maxReasonLength} characters is required to remove a block.");
        }

        var now = DateTimeOffset.UtcNow;
        var active = (investigationCase.DefenderBlocks ?? []).Where(b => b.IsActive(now) && b.IndicatorId is not null).ToList();
        var targets = (request.Indicators ?? []).Distinct(IndicatorComparer.Instance)
            .Select(value => active.Find(b => IndicatorComparer.Instance.Equals(b.Value, value)) ?? throw new ArgumentException($"'{value}' is not blocked by case {caseId}.")).ToList();
        if (targets.Count == 0)
        {
            throw new ArgumentException("Name the indicators whose block is to be removed.");
        }

        var results = new List<(DefenderIndicatorBlock Block, string? KeptFor, string? Error)>();
        foreach (var block in targets)
        {
            // Defender has one entry for an indicator, whoever has asked for it
            var keptFor = await FindOtherCaseWithBlockAsync(caseId, block.Value, block.IndicatorId, now, CancellationToken.None).ConfigureAwait(false);
            results.Add((block, keptFor, keptFor is null ? await _defenderClient.UnblockAsync(block.IndicatorId!).ConfigureAwait(false) : null));
        }

        var actor = ResolveActor(principal);
        var removed = results.Where(r => r.Error is null).ToList();
        var kept = removed.Where(r => r.KeptFor is not null).ToList();
        return await RecordAsync(
            caseId,
            c => (c with
            {
                DefenderBlocks = [.. (c.DefenderBlocks ?? []).Select(b => results.Find(r => b.IsActive(now) && r.Block.IndicatorId == b.IndicatorId && IndicatorComparer.Instance.Equals(SentLink.Of(r.Block.Value), SentLink.Of(b.Value))) switch
                {
                    { Block: null } => b,
                    { Error: { } error } => b with { Error = $"Could not be removed. {error}" },
                    _ => b with { RemovedAtUtc = now, RemovedBy = actor, Error = null }
                })]
            }).WithActivity(
                actor,
                $"Removed {removed.Count} of {targets.Count} blocks in Defender" + (kept.Count == 0 ? string.Empty : $". Still blocked for another case: {string.Join(", ", kept.Select(r => $"{r.Block.Value} ({r.KeptFor})"))}"),
                request.Reason.Trim()),
            new LedgerEntry(
                AuditActor.From(principal, sourceIp), "defender.indicator.unblock", "InvestigationCase", caseId,
                removed.Count == targets.Count ? "Success" : removed.Count == 0 ? "Failed" : "Partial",
                new()
                {
                    ["removed"] = string.Join(' ', removed.Where(r => r.KeptFor is null).Select(r => r.Block.Type == IocType.Url ? SentLink.Of(r.Block.Value) : r.Block.Value)),
                    ["stillBlockedForOtherCases"] = string.Join(' ', kept.Select(r => r.Block.Type == IocType.Url ? SentLink.Of(r.Block.Value) : r.Block.Value)),
                    ["failed"] = string.Join(' ', results.Where(r => r.Error is not null).Select(r => r.Block.Type == IocType.Url ? SentLink.Of(r.Block.Value) : r.Block.Value)),
                    ["reason"] = request.Reason.Trim()
                })).ConfigureAwait(false);
    }

    private async Task<string?> FindOtherCaseWithBlockAsync(string caseId, string indicator, string? indicatorId, DateTimeOffset now, CancellationToken ct)
    {
        foreach (var candidate in await _store.FindCasesWithBlockAsync(indicator, now, ct).ConfigureAwait(false))
        {
            if (candidate != caseId && await _store.GetCaseAsync(candidate, ct).ConfigureAwait(false) is { DefenderBlocks: { } blocks } &&
                blocks.Any(b => b.IsActive(now) &&
                    IndicatorComparer.Instance.Equals(SentLink.Of(b.Value), SentLink.Of(indicator)) &&
                    (string.IsNullOrWhiteSpace(indicatorId) || string.IsNullOrWhiteSpace(b.IndicatorId) ||
                     string.Equals(b.IndicatorId, indicatorId, StringComparison.OrdinalIgnoreCase))))
            {
                return candidate;
            }
        }

        return null;
    }

    /// <summary>For what has already happened elsewhere, which is recorded even when the case has been deleted meanwhile.</summary>
    private async Task<InvestigationCase?> RecordAsync(string caseId, Func<InvestigationCase, InvestigationCase> change, LedgerEntry entry)
    {
        InvestigationCase? updated;
        try
        {
            updated = await _store.UpdateCaseAsync(caseId, change, _ => entry, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // A block that no case knows of could never be removed, so the case gets it even without an entry
            _logger.LogCritical(ex, "The ledger has no entry for {Action} of case {CaseId}, which has already happened.", entry.Action, caseId);
            await _store.UpdateCaseAsync(caseId, change, CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        if (updated is null)
        {
            await _store.AppendAuditAsync(entry).ConfigureAwait(false);
        }

        return updated;
    }

    public void Dispose() => _blockLock.Dispose();

    /// <summary>Callers record this as activity, so that nobody closes the case without having seen the new evidence.</summary>
    private InvestigationCase WithEvidence(
        InvestigationCase investigationCase,
        IReadOnlyList<StaticArtifactAnalysisResult> artifacts,
        IReadOnlyList<PhishingInspectionResult> inspections,
        CyberbroAnalysisReport? lookup)
    {
        // The same link can be opened again and still download the same file
        var downloads = inspections.Select(i => i.Download).OfType<StaticArtifactAnalysisResult>().SelectMany(d => d.WithAttachments())
            .Where(d => investigationCase.ArtifactAnalyses.All(a => (a.Sha256, a.ContainedIn) != (d.Sha256, d.ContainedIn))).DistinctBy(d => (d.Sha256, d.ContainedIn)).ToList();
        inspections = [.. inspections.Select(i => i with { Download = null })];
        IReadOnlyList<StaticArtifactAnalysisResult> allArtifacts = [.. investigationCase.ArtifactAnalyses, .. artifacts, .. downloads];

        // A phishing page that has been taken down since still was one, so a later look never weakens what was found
        IReadOnlyList<PhishingInspectionResult> allInspections =
            [.. investigationCase.PhishingInspections.Concat(inspections).GroupBy(i => i.OriginalUrl).Select(g => g.Aggregate(KeepStronger))];
        var report = CyberbroAnalysisReport.Merge(investigationCase.CyberbroReport, lookup);
        IReadOnlyList<ExtractedIoc> iocs = downloads.Count == 0 ? investigationCase.ExtractedIocs : IndicatorLimits.Merge([investigationCase.ExtractedIocs, CollectIndicators(downloads)]);
        var (riskScore, verdict) = ComputeCompositeRisk(allInspections, report, allArtifacts);
        return investigationCase with
        {
            ArtifactAnalyses = allArtifacts,
            ExtractedIocs = iocs,
            PhishingInspections = allInspections,
            CyberbroReport = report,
            RiskScore = riskScore,
            Verdict = verdict == ThreatVerdict.Benign && (investigationCase.Source != InvestigationCase.UploadSource || allArtifacts.Any(StaticArtifactAnalyzer.IsAboutItsLinks)) && LeadsToUnseenSite(iocs, allInspections)
                ? ThreatVerdict.Unknown
                : verdict
        };
    }

    /// <summary>
    /// An email or a shortcut is as harmless as the pages that it leads to, and so is an incident or a text that somebody has
    /// entered. A newsletter has dozens of links to the same few sites, so one page of each is enough.
    /// </summary>
    private static bool LeadsToUnseenSite(IReadOnlyList<ExtractedIoc> iocs, IReadOnlyList<PhishingInspectionResult> inspections)
    {
        var seen = inspections.SelectMany(i => i.RedirectChain.Append(i.OriginalUrl)).Select(PlaceOf).ToHashSet(StringComparer.Ordinal);
        return iocs.Where(i => i.Type == IocType.Url).Select(i => PlaceOf(i.Value)).Any(place => place.Length > 0 && !seen.Contains(place));
    }

    private static string PlaceOf(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) ? WellKnownDomains.PlaceOf(uri) : string.Empty;

    private const string RepeatCheckHostSwitchPrefix = "A repeat check led to a different host (";

    private PhishingInspectionResult KeepStronger(PhishingInspectionResult earlier, PhishingInspectionResult later)
    {
        static bool IsCompleteDestination(PhishingInspectionResult result) =>
            result.HttpStatusCode is >= 200 and < 300 &&
            result.Verdict != ThreatVerdict.Unknown &&
            result.BlockedReason is null &&
            !result.Findings.Any(AnalysisGap.IsIn);

        static bool IsIncompleteUnknown(PhishingInspectionResult result) =>
            result.Verdict == ThreatVerdict.Unknown &&
            result.BlockedReason is null &&
            (result.HttpStatusCode == 0 || result.Findings.Any(AnalysisGap.IsIn));

        // When an earlier check was an incomplete Unknown (e.g. a timed-out cross-domain redirect with score 15) and
        // a later Re-check Links run completed cleanly (200 OK), always prefer the completed result instead of keeping
        // the old timeout forever.
        var kept = IsIncompleteUnknown(earlier) && IsCompleteDestination(later)
            ? later
            : later.RiskScore < earlier.RiskScore || (later.Verdict == ThreatVerdict.Unknown && earlier.Verdict != ThreatVerdict.Unknown)
                ? earlier
                : later;
        var other = ReferenceEquals(kept, earlier) ? later : earlier;

        var findings = kept.Findings.ToList();
        foreach (var existingNote in other.Findings.Where(f => f.StartsWith(RepeatCheckHostSwitchPrefix, StringComparison.Ordinal)))
        {
            if (!findings.Contains(existingNote, StringComparer.Ordinal))
            {
                findings.Add(existingNote);
            }
        }

        var verdict = kept.Verdict;
        var riskScore = kept.RiskScore;

        if (IsCompleteDestination(kept) &&
            IsCompleteDestination(other) &&
            HostOf(other.FinalUrl) is { } otherHost &&
            !PhishingInspector.AreExpectedRepeatDestinations(kept, other, _ownDomains))
        {
            var note = $"{RepeatCheckHostSwitchPrefix}'{otherHost}'), which can indicate cloaking or a changing redirect.";
            if (!findings.Contains(note, StringComparer.Ordinal))
            {
                findings.Add(note);
            }

            if (verdict == ThreatVerdict.Benign)
            {
                verdict = ThreatVerdict.Suspicious;
                riskScore = Math.Max(riskScore, 25);
            }
        }

        return findings.Count == kept.Findings.Count && verdict == kept.Verdict && riskScore == kept.RiskScore
            ? kept
            : kept with { Findings = findings, RiskScore = riskScore, Verdict = verdict };

        static string? HostOf(string? url) =>
            Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.IdnHost.TrimEnd('.') is { Length: > 0 } host ? host : null;
    }

    public Task<InvestigationCase?> AddCheckToCaseAsync(
        string caseId,
        AuthenticatedPrincipal principal,
        CyberbroAnalysisReport? lookup = null,
        PhishingInspectionResult? inspection = null,
        LedgerEntry? entry = null)
    {
        ArgumentNullException.ThrowIfNull(principal);

        List<string> activity = [];
        if (lookup is not null)
        {
            var subject = lookup.SubmittedIndicators switch
            {
                [] => "indicators",
                [var only] => _iocExtractor.Defang(only),
                [var first, ..] => $"{_iocExtractor.Defang(first)} and {lookup.SubmittedIndicators.Count - 1} more"
            };
            activity.Add($"Looked up {subject}: {(lookup.Completed ? lookup.Verdict : "the lookup did not finish")}");
        }

        if (inspection is not null)
        {
            activity.Add($"Inspected {_iocExtractor.Defang(inspection.OriginalUrl)}: {inspection.Verdict}");
        }

        // The check has already run, so a caller who has stopped waiting must not cost the case its result
        return entry is null
            ? _store.UpdateCaseAsync(caseId, WithCheck, CancellationToken.None)
            : _store.UpdateCaseAsync(caseId, WithCheck, _ => entry, CancellationToken.None);

        InvestigationCase WithCheck(InvestigationCase c)
        {
            var answered = lookup is { Completed: true } ? lookup with { SkippedIndicatorCount = CountNotLookedUp(c, lookup) } : lookup;
            var checkedCase = WithEvidence(c, [], inspection is null ? [] : [inspection], answered);
            if (c.Verdict == ThreatVerdict.Unknown && checkedCase.Verdict == ThreatVerdict.Benign && HasUnopenedLinks(checkedCase))
            {
                checkedCase = checkedCase with { Verdict = ThreatVerdict.Unknown };
            }

            var actor = ResolveActor(principal);
            checkedCase = checkedCase.WithActivity(actor, string.Join(". ", activity));

            // If a repeat check raised the case's verdict to Suspicious or Malicious (for example, a destination host
            // change between two individually Benign checks) without the raw check summary ending in Suspicious/Malicious,
            // record the escalation explicitly so the closing analyst still sees it under Changed by others.
            var raisedToHarmful = checkedCase.Verdict is ThreatVerdict.Suspicious or ThreatVerdict.Malicious
                && checkedCase.Verdict > c.Verdict;
            var rawSummaryShowsHarmful =
                inspection is { Verdict: ThreatVerdict.Suspicious or ThreatVerdict.Malicious } ||
                lookup is { Completed: true, Verdict: ThreatVerdict.Suspicious or ThreatVerdict.Malicious };
            if (raisedToHarmful && !rawSummaryShowsHarmful)
            {
                checkedCase = checkedCase.WithActivity(actor, $"Case verdict raised to {checkedCase.Verdict}");
            }

            return checkedCase;
        }
    }

    private static bool HasUnopenedLinks(InvestigationCase investigationCase) =>
        investigationCase.ExtractedIocs.Any(i => i.Type == IocType.Url && investigationCase.PhishingInspections.All(p => !IndicatorComparer.Instance.Equals(p.OriginalUrl, i.Value)));

    /// <summary>One indicator that is known to be harmless must not make the case look as if all had been checked.</summary>
    private static int CountNotLookedUp(InvestigationCase investigationCase, CyberbroAnalysisReport lookup)
    {
        var earlier = investigationCase.CyberbroReport is { Completed: true } report ? report : null;
        var asked = lookup.SubmittedIndicators.Concat(earlier?.SubmittedIndicators ?? []).ToHashSet(IndicatorComparer.Instance);
        var remaining = investigationCase.ExtractedIocs.Count(i => CyberbroClient.CanBeLookedUp(i) && !asked.Contains(i.Value));
        return earlier is null ? remaining : Math.Min(remaining, earlier.SkippedIndicatorCount);
    }

    public async Task<AnalyzedSample> AnalyzeSampleAsync(AnalyzeSampleRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.FileName))
        {
            throw new ArgumentException("FileName is required for sample analysis.", nameof(request));
        }

        if (request.Content is not { Length: > 0 } sampleBytes)
        {
            throw new ArgumentException("ContentBase64 is required for sample analysis.", nameof(request));
        }

        var maxBytes = _securityOptions.EffectiveMaxSampleSizeBytes;
        if (sampleBytes.Length > maxBytes)
        {
            throw new SampleTooLargeException(
                $"Sample size ({sampleBytes.Length} bytes) exceeds maximum allowed size of {maxBytes} bytes.");
        }

        const int maxPassword = 256;
        if (request.Password?.Length > maxPassword)
        {
            throw new ArgumentException($"The password must have at most {maxPassword} characters.", nameof(request));
        }

        return new AnalyzedSample(
            await _staticArtifactAnalyzer.AnalyzeInTurnAsync(Path.GetFileName(request.FileName.Trim()), sampleBytes, ct, request.Password).ConfigureAwait(false),
            request.CaseId,
            request.RunCyberbroHashLookup,
            request.RunPhishingInspection,
            ParseExternalId(request.ExternalId));
    }

    public async Task<StaticArtifactAnalysisResult> RecordSampleAsync(
        AnalyzedSample sample,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(sample);
        ArgumentNullException.ThrowIfNull(principal);

        var analysisResult = sample.Result;
        var reporter = StaticArtifactAnalyzer.FindReporter(analysisResult);
        var senderForMute = reporter?.Address ?? analysisResult.Email?.SenderAddress;
        if (string.IsNullOrWhiteSpace(sample.CaseId) &&
            senderForMute is { Length: > 0 } reporterAddress &&
            IsMutedReporter(reporterAddress))
        {
            var sanitizedReporter = CaseExplainer.WithoutInvisible(reporterAddress);
            _logger.LogWarning("Refused report upload from muted reporter {Reporter} via {Actor}.", sanitizedReporter, ResolveActor(principal));
            await _store.AppendAuditAsync(new LedgerEntry(
                AuditActor.From(principal, sourceIp),
                "sample.reporter_muted",
                "StaticArtifact",
                analysisResult.Sha256,
                "Refused",
                new() { ["reporter"] = sanitizedReporter })).ConfigureAwait(false);
            throw new ReporterMutedException($"Reports from '{sanitizedReporter}' are temporarily muted by Security:MutedReporters.");
        }

        var safeFileName = analysisResult.FileName;
        var artifacts = analysisResult.WithAttachments().ToList();
        var sampleIocs = CollectIndicators(artifacts);

        // An email is about its links and attachments. Nobody else has seen the hash of the message itself.
        var lookup = analysisResult.Email is null
            ? string.Join('\n', artifacts.Select(a => a.Sha256).Where(h => h.Length > 0))
            : string.Join('\n', artifacts.Skip(1).Select(a => a.Sha256).Where(h => h.Length > 0).Concat(analysisResult.CarvedIocs.Where(i => i.Type != IocType.Email).Select(i => i.Value)));
        var original = StaticArtifactAnalyzer.FindReportedEmail(analysisResult);
        var lookingUp = sample.RunCyberbroHashLookup && lookup.Length > 0 ? _cyberbroClient.AnalyzeAsync(lookup, null, ct) : null;
        var inspections = sample.RunPhishingInspection && artifacts.Any(StaticArtifactAnalyzer.HasLinksToVisit)
            ? await InspectUrlsAsync(CollectDistinctUrls(null, sampleIocs), ct).ConfigureAwait(false)
            : [];
        var cyberbroReport = lookingUp is null ? null : await lookingUp.ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        var actor = ResolveActor(principal);
        var now = DateTimeOffset.UtcNow;
        var sampleCase = WithEvidence(new InvestigationCase(
            CaseId: GenerateCaseId(now),
            Title: (original ?? analysisResult).Email is { } email ? SameEmail.TitleOf(email, safeFileName) : $"Suspicious file: {safeFileName}",
            Source: InvestigationCase.UploadSource,
            SentinelIncidentId: null,
            SentinelIncidentNumber: null,
            SentinelSubscriptionId: null,
            SentinelResourceGroup: null,
            SentinelWorkspaceName: null,
            Severity: string.Empty,
            Status: CaseStatus.Open,
            CreatedBy: actor,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            RiskScore: 0,
            Verdict: ThreatVerdict.Unknown,
            RawInput: $"file:{safeFileName} sha256:{analysisResult.Sha256}",
            ExtractedIocs: sampleIocs,
            PhishingInspections: [],
            ArtifactAnalyses: [],
            CyberbroReport: null,
            Chambers: []), artifacts, inspections, cyberbroReport);
        sampleCase = reporter is null ? sampleCase : (sampleCase with { Reporter = reporter }).WithActivity(actor, StaticArtifactAnalyzer.Describe(reporter));

        // Whoever asks about a file wants to know about its links and what others know about it as well
        if (sampleCase.Verdict != analysisResult.Verdict)
        {
            analysisResult = analysisResult with
            {
                Findings = [sampleCase.Verdict == ThreatVerdict.Unknown
                    ? $"Not every link was opened or every question answered, so something {AnalysisGap.Marker}."
                    : $"The file itself is {analysisResult.Verdict}. Its links and threat intelligence make this {sampleCase.Verdict}.", .. analysisResult.Findings]
            };
        }

        analysisResult = analysisResult with { Verdict = sampleCase.Verdict, RiskScore = sampleCase.RiskScore };
        var targetCaseId = string.IsNullOrWhiteSpace(sample.CaseId) ? sampleCase.CaseId : sample.CaseId;
        var entry = new LedgerEntry(
            AuditActor.From(principal, sourceIp), "sample.analyze", "StaticArtifact", analysisResult.Sha256, "Success",
            new()
            {
                ["caseId"] = targetCaseId,
                ["fileName"] = analysisResult.FileName,
                ["sizeBytes"] = analysisResult.SizeBytes.ToString(CultureInfo.InvariantCulture),
                ["sha256"] = analysisResult.Sha256,
                ["detectedFileType"] = analysisResult.DetectedFileType,
                ["verdict"] = analysisResult.Verdict.ToString(),
                ["riskScore"] = analysisResult.RiskScore.ToString(CultureInfo.InvariantCulture),
                ["yaraMatchCount"] = analysisResult.MatchedRules.Count.ToString(CultureInfo.InvariantCulture),
                ["cyberbroHashLookup"] = sample.RunCyberbroHashLookup.ToString()
            });
        InvestigationCase? updatedCase;
        if (targetCaseId == sampleCase.CaseId)
        {
            updatedCase = await _store.CreateCaseAsync(sampleCase with { Severity = NormalizeSeverity(null, sampleCase.Verdict), ExternalId = sample.ExternalId, TriagedAtUtc = now }, entry, ct).ConfigureAwait(false);
            if (updatedCase.CaseId != sampleCase.CaseId)
            {
                return DescribeEarlierUpload(updatedCase, analysisResult.Sha256);
            }
        }
        else if ((updatedCase = await _store.UpdateCaseAsync(
            targetCaseId,
            c => WithEvidence(c with
            {
                ExtractedIocs = IndicatorLimits.Merge([c.ExtractedIocs, sampleIocs]),
                Reporter = CaseReporter.Of(c.Reporter, reporter),

                // Somebody else waits now (unless an API key attaches a sample to a case a person already closed)
                ReporterAnswer = reporter?.Message is null || (principal.AuthMethod == "ApiKey" && c.Resolution is { IsByAPerson: true })
                    ? c.ReporterAnswer
                    : null
            }, artifacts, inspections, cyberbroReport)
                .WithActivity(actor, $"Analysed {safeFileName}: {sampleCase.Verdict}{(reporter is null ? string.Empty : $". {StaticArtifactAnalyzer.Describe(reporter)}")}"),
            _ => entry,
            ct).ConfigureAwait(false)) is null)
        {
            throw new KeyNotFoundException($"Investigation case '{targetCaseId}' was not found.");
        }

        await AuditBlockedLinksAsync(targetCaseId, inspections, principal, sourceIp).ConfigureAwait(false);
        return analysisResult with { CaseId = targetCaseId, CaseVerdict = updatedCase.Verdict, CaseRiskScore = updatedCase.RiskScore, Explanation = CaseExplainer.Explain(updatedCase, DateTimeOffset.UtcNow) };
    }

    public static (int RiskScore, ThreatVerdict Verdict) ComputeCompositeRisk(
        IReadOnlyList<PhishingInspectionResult> phishingInspections,
        CyberbroAnalysisReport? cyberbroReport,
        IReadOnlyList<StaticArtifactAnalysisResult> artifactAnalyses)
    {
        var score = 0;
        var hasMalicious = false;
        var hasSuspicious = false;
        var hasAnySignal = false;
        var isIncomplete = false;

        foreach (var phishing in phishingInspections)
        {
            // A URL that could not be assessed is no evidence that a case is benign. It can be the one that matters.
            hasAnySignal |= phishing.Verdict != ThreatVerdict.Unknown;
            isIncomplete |= phishing.Verdict == ThreatVerdict.Unknown;
            if (phishing.RiskScore > score)
            {
                score = phishing.RiskScore;
            }

            if (phishing.Verdict == ThreatVerdict.Malicious)
            {
                hasMalicious = true;
            }
            else if (phishing.Verdict == ThreatVerdict.Suspicious)
            {
                hasSuspicious = true;
            }
        }

        foreach (var artifact in artifactAnalyses)
        {
            // A file that could only be read in part keeps the case from being called benign
            hasAnySignal |= artifact.Verdict != ThreatVerdict.Unknown;
            isIncomplete |= artifact.Verdict == ThreatVerdict.Unknown;
            if (artifact.RiskScore > score)
            {
                score = artifact.RiskScore;
            }

            if (artifact.Verdict == ThreatVerdict.Malicious)
            {
                hasMalicious = true;
            }
            else if (artifact.Verdict == ThreatVerdict.Suspicious)
            {
                hasSuspicious = true;
            }
        }

        if (cyberbroReport is { Completed: true })
        {
            hasAnySignal |= cyberbroReport.Verdict != ThreatVerdict.Unknown;

            if (cyberbroReport.MaliciousEngineCount >= 3)
            {
                score = Math.Max(score, 90);
                hasMalicious = true;
            }
            else if (cyberbroReport.MaliciousEngineCount >= 1)
            {
                score = Math.Max(score + 20, 75);
                hasMalicious = true;
            }
            else if (cyberbroReport.SuspiciousEngineCount >= 2)
            {
                score = Math.Max(score + 15, 55);
                hasSuspicious = true;
            }
            else if (cyberbroReport.SuspiciousEngineCount >= 1)
            {
                score = Math.Max(score + 10, 40);
                hasSuspicious = true;
            }
        }

        score = Math.Clamp(score, 0, 100);

        ThreatVerdict verdict;
        if (hasMalicious || score >= 70)
        {
            verdict = ThreatVerdict.Malicious;
        }
        else if (hasSuspicious || score >= 35)
        {
            verdict = ThreatVerdict.Suspicious;
        }
        else if (hasAnySignal && !isIncomplete)
        {
            verdict = ThreatVerdict.Benign;
        }
        else
        {
            verdict = ThreatVerdict.Unknown;
        }

        return (score, verdict);
    }

    private (string NormalizedInput, string? PrimaryTargetUrl) NormalizeSentinelIncidentInput(
        SentinelIncidentWebhookPayload payload)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(payload.Title))
        {
            sb.AppendLine(payload.Title.Trim());
        }

        if (!string.IsNullOrWhiteSpace(payload.Description))
        {
            sb.AppendLine(payload.Description.Trim());
        }

        string? primaryTargetUrl = null;

        if (payload.Entities is { Count: > 0 })
        {
            foreach (var entity in payload.Entities)
            {
                // A Logic Apps expression without a match leaves a null in the list
                if (string.IsNullOrWhiteSpace(entity?.Value))
                {
                    continue;
                }

                var kind = string.IsNullOrWhiteSpace(entity.Kind) ? "Entity" : entity.Kind.Trim();
                var value = entity.Value.Trim();

                sb.Append(kind).Append(": ").AppendLine(value);

                if (!string.IsNullOrWhiteSpace(entity.AdditionalData))
                {
                    sb.AppendLine(entity.AdditionalData.Trim());
                }

                if (primaryTargetUrl is null &&
                    kind.Equals("Url", StringComparison.OrdinalIgnoreCase))
                {
                    primaryTargetUrl = _iocExtractor.Refang(value);
                }
            }
        }

        // Truncated rather than rejected: an oversized incident still deserves triage.
        var input = sb.ToString().Trim();
        return (input.Length > MaxInputLength ? input[..MaxInputLength] : input, primaryTargetUrl);
    }

    /// <summary>The email and its attachments when the text is the source of an email, otherwise nothing.</summary>
    private async Task<List<StaticArtifactAnalysisResult>> AnalyzePastedEmailAsync(string? rawInput, CancellationToken ct)
    {
        // Ordinary text, which is nearly everything that is pasted, does not have to wait for the analysis of large files
        if (string.IsNullOrWhiteSpace(rawInput) || !StaticArtifactAnalyzer.LooksLikeEmail(rawInput.TrimStart()))
        {
            return [];
        }

        var analysis = await _staticArtifactAnalyzer.AnalyzeInTurnAsync("pasted-email", Encoding.UTF8.GetBytes(rawInput.TrimStart()), ct).ConfigureAwait(false);
        return analysis.Email is null ? [] : [.. analysis.WithAttachments()];
    }

    /// <summary>The hashes of all files first, because they identify the evidence, then what was found inside.</summary>
    private List<ExtractedIoc> CollectIndicators(IReadOnlyList<StaticArtifactAnalysisResult> artifacts) => IndicatorLimits.Merge(
        // A message inside an Outlook message is not a file and has no hashes
        [artifacts.Where(a => a.Sha256.Length > 0).SelectMany(a => new ExtractedIoc[]
        {
            new(IocType.Sha256, a.Sha256, _iocExtractor.Defang(a.Sha256)),
            new(IocType.Sha1, a.Sha1, _iocExtractor.Defang(a.Sha1)),
            new(IocType.Md5, a.Md5, _iocExtractor.Defang(a.Md5))
        }), .. artifacts.Select(a => a.CarvedIocs)]);

    /// <summary>
    /// Chooses the links to inspect. Links to well-known platforms come last, and so do further links to the same place, so
    /// that a few innocent links at the top of an email do not use up the limit before the one that matters.
    /// </summary>
    private List<string> CollectDistinctUrls(string? explicitTargetUrl, IReadOnlyList<ExtractedIoc> extractedIocs)
    {
        var places = new HashSet<string>(StringComparer.Ordinal);
        var links = extractedIocs
            .Where(ioc => ioc.Type == IocType.Url && !string.IsNullOrWhiteSpace(ioc.Value))
            .Select(ioc =>
            {
                var place = PlaceOf(ioc.Value);
                return (ioc.Value, Rank: place.Length == 0 ? 2 : places.Add(place) ? 0 : 1);
            })
            .ToList();

        var explicitTarget = string.IsNullOrWhiteSpace(explicitTargetUrl) ? [] : new[] { _iocExtractor.CompleteLink(explicitTargetUrl) };
        return explicitTarget
            .Concat(links.OrderBy(l => l.Rank).Select(l => l.Value))
            .Distinct(IndicatorComparer.Instance)
            .Take(MaxUrlsToInspect)
            .ToList();
    }

    private string? ResolvePrimaryUrl(string? explicitTargetUrl, IReadOnlyList<ExtractedIoc> extractedIocs)
    {
        if (!string.IsNullOrWhiteSpace(explicitTargetUrl))
        {
            return _iocExtractor.CompleteLink(explicitTargetUrl);
        }

        foreach (var ioc in extractedIocs)
        {
            if (ioc.Type == IocType.Url && !string.IsNullOrWhiteSpace(ioc.Value))
            {
                return ioc.Value;
            }
        }

        return null;
    }

    private static string BuildCombinedInput(string? rawInput, string? targetUrl)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
        {
            return targetUrl?.Trim() ?? string.Empty;
        }

        if (string.IsNullOrWhiteSpace(targetUrl))
        {
            return rawInput.Trim();
        }

        if (rawInput.Contains(targetUrl.Trim(), StringComparison.Ordinal))
        {
            return rawInput.Trim();
        }

        return $"{rawInput.Trim()}{Environment.NewLine}{targetUrl.Trim()}";
    }

    private static string GenerateCaseId(DateTimeOffset utcNow) =>
        $"CASE-{utcNow:yyyyMMdd}-{Guid.NewGuid().ToString("N")[..8].ToUpperInvariant()}";

    private static string ResolveActor(AuthenticatedPrincipal principal) =>
        !string.IsNullOrWhiteSpace(principal.Email) ? principal.Email : principal.Subject;

    private static string NormalizeSeverity(string? requestedSeverity, ThreatVerdict verdict)
    {
        if (!string.IsNullOrWhiteSpace(requestedSeverity))
        {
            return requestedSeverity.Trim();
        }

        return verdict switch
        {
            ThreatVerdict.Malicious => "High",
            ThreatVerdict.Suspicious => "Medium",
            ThreatVerdict.Benign => "Informational",
            _ => "Low"
        };
    }

    private bool IsMutedReporter(string address) =>
        _securityOptions.MutedReporters is { Count: > 0 } muted &&
        muted.Any(entry => !string.IsNullOrWhiteSpace(entry) && string.Equals(entry.Trim(), address.Trim(), StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex(@": (?:Malicious|Suspicious|Benign|Unknown)(?=$|\.)", RegexOptions.CultureInvariant)]
    private static partial Regex AnalysedVerdictSeparatorRegex();

    [GeneratedRegex(@"because analysis ran out of time \(.+?\), so something in it", RegexOptions.CultureInvariant)]
    private static partial Regex TimedOutArchiveNamesRegex();
}

/// <summary>Thrown when an incoming reported email comes from an address listed in <c>Security:MutedReporters</c>.</summary>
public sealed class ReporterMutedException(string message) : Exception(message);

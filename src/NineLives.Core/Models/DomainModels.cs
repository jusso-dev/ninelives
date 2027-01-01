using System.Text.Json.Serialization;
using NineLives.Core.Services;

namespace NineLives.Core.Models;

public static class NineLivesRoles
{
    public const string SocViewer = "SocViewer";
    public const string SocAnalyst = "SocAnalyst";
    public const string DetonationOperator = "DetonationOperator";
    public const string SoarAutomation = "SoarAutomation";
    public const string PlatformAdmin = "PlatformAdmin";

    public static readonly string[] All =
    [
        SocViewer,
        SocAnalyst,
        DetonationOperator,
        SoarAutomation,
        PlatformAdmin
    ];
}

public static class NineLivesPermissions
{
    public const string CasesRead = "cases:read";
    public const string CasesCreate = "cases:create";
    public const string CasesUpdate = "cases:update";
    public const string CasesDelete = "cases:delete";
    public const string InspectUrl = "inspect:url";
    public const string EnrichCyberbro = "enrich:cyberbro";
    public const string ArtifactsAnalyze = "artifacts:analyze";
    public const string ChambersRead = "chambers:read";
    public const string ChambersLaunch = "chambers:launch";
    public const string ChambersAccess = "chambers:access";
    public const string ChambersBurn = "chambers:burn";
    public const string ChambersQuarantine = "chambers:quarantine";
    public const string AuditRead = "audit:read";
    public const string AuditExport = "audit:export";
    public const string DefenderBlock = "defender:block";
    public const string DefenderHunt = "defender:hunt";
    public const string SentinelIngest = "sentinel:ingest";
    public const string SentinelWriteback = "sentinel:writeback";
    public const string AdminAuditShip = "admin:audit_ship";
    public const string AdminRbacRead = "admin:rbac_read";
    public const string AdminSessions = "admin:sessions";
    public const string AdminSystem = "admin:system";

    public static readonly IReadOnlyList<string> All =
    [
        AdminAuditShip,
        AdminRbacRead,
        AdminSessions,
        AdminSystem,
        ArtifactsAnalyze,
        AuditExport,
        AuditRead,
        CasesCreate,
        CasesDelete,
        CasesRead,
        CasesUpdate,
        ChambersAccess,
        ChambersBurn,
        ChambersLaunch,
        ChambersQuarantine,
        ChambersRead,
        DefenderBlock,
        DefenderHunt,
        EnrichCyberbro,
        InspectUrl,
        SentinelIngest,
        SentinelWriteback
    ];
}

public static class NineLivesRbacPolicy
{
    private static readonly IReadOnlyList<string> SocViewerPermissions =
    [
        // Whoever can read the whole ledger can also save it, and only the export says so in the ledger
        NineLivesPermissions.AuditExport,
        NineLivesPermissions.AuditRead,
        NineLivesPermissions.CasesRead,
        NineLivesPermissions.ChambersRead
    ];

    private static readonly IReadOnlyList<string> SocAnalystPermissions =
    [
        NineLivesPermissions.ArtifactsAnalyze,
        NineLivesPermissions.AuditExport,
        NineLivesPermissions.AuditRead,
        NineLivesPermissions.CasesCreate,
        NineLivesPermissions.CasesRead,
        NineLivesPermissions.CasesUpdate,
        NineLivesPermissions.ChambersRead,
        NineLivesPermissions.DefenderHunt,
        NineLivesPermissions.EnrichCyberbro,
        NineLivesPermissions.InspectUrl,
        NineLivesPermissions.SentinelWriteback
    ];

    private static readonly IReadOnlyList<string> DetonationOperatorPermissions =
    [
        NineLivesPermissions.ArtifactsAnalyze,
        NineLivesPermissions.AuditExport,
        NineLivesPermissions.AuditRead,
        NineLivesPermissions.CasesCreate,
        NineLivesPermissions.CasesRead,
        NineLivesPermissions.CasesUpdate,
        NineLivesPermissions.ChambersAccess,
        NineLivesPermissions.ChambersBurn,
        NineLivesPermissions.ChambersLaunch,
        NineLivesPermissions.ChambersRead,
        NineLivesPermissions.DefenderHunt,
        NineLivesPermissions.EnrichCyberbro,
        NineLivesPermissions.InspectUrl,
        NineLivesPermissions.SentinelWriteback
    ];

    private static readonly IReadOnlyList<string> SoarAutomationPermissions =
    [
        NineLivesPermissions.ArtifactsAnalyze,
        NineLivesPermissions.AuditRead,
        NineLivesPermissions.CasesCreate,
        NineLivesPermissions.CasesRead,
        NineLivesPermissions.CasesUpdate,
        NineLivesPermissions.ChambersBurn,
        NineLivesPermissions.ChambersLaunch,
        NineLivesPermissions.ChambersRead,
        NineLivesPermissions.DefenderHunt,
        NineLivesPermissions.EnrichCyberbro,
        NineLivesPermissions.InspectUrl,
        NineLivesPermissions.SentinelIngest,
        NineLivesPermissions.SentinelWriteback
    ];

    private static readonly IReadOnlyList<string> PlatformAdminPermissions = NineLivesPermissions.All;

    private static readonly IReadOnlyList<RbacRoleDefinition> RoleDefinitions =
    [
        new RbacRoleDefinition(
            Role: NineLivesRoles.SocViewer,
            EntraAppRoleValue: $"NineLives.{NineLivesRoles.SocViewer}",
            Description: "Read-only visibility into investigation cases, active detonation chambers, and the tamper-evident audit ledger.",
            Permissions: SocViewerPermissions),
        new RbacRoleDefinition(
            Role: NineLivesRoles.SocAnalyst,
            EntraAppRoleValue: $"NineLives.{NineLivesRoles.SocAnalyst}",
            Description: "Create, assign, annotate and close investigation cases, run SSRF-safe phishing inspection, Cyberbro CTI enrichment, static artifact analysis, Defender XDR exposure hunting, CEF audit export, and Sentinel write-back.",
            Permissions: SocAnalystPermissions),
        new RbacRoleDefinition(
            Role: NineLivesRoles.DetonationOperator,
            EntraAppRoleValue: $"NineLives.{NineLivesRoles.DetonationOperator}",
            Description: "All SocAnalyst capabilities plus launching, interactively accessing, and burning ephemeral Kasm Workspaces CE detonation chambers.",
            Permissions: DetonationOperatorPermissions),
        new RbacRoleDefinition(
            Role: NineLivesRoles.SoarAutomation,
            EntraAppRoleValue: $"NineLives.{NineLivesRoles.SoarAutomation}",
            Description: "Headless SOAR automation identity for Microsoft Sentinel incident ingestion, automated enrichment, and ephemeral chamber lifecycle without interactive KasmVNC access.",
            Permissions: SoarAutomationPermissions),
        new RbacRoleDefinition(
            Role: NineLivesRoles.PlatformAdmin,
            EntraAppRoleValue: $"NineLives.{NineLivesRoles.PlatformAdmin}",
            Description: "Full NineLives platform administration including RBAC policy inspection, Sentinel DCR audit shipping, tenant-wide Defender indicator blocking, admin workspace quarantine and release controls, and unrestricted detonation operations.",
            Permissions: PlatformAdminPermissions)
    ];

    public static IReadOnlyList<string> GetRolePermissions(string role)
    {
        if (string.IsNullOrWhiteSpace(role))
        {
            return [];
        }

        if (string.Equals(role, NineLivesRoles.SocViewer, StringComparison.OrdinalIgnoreCase))
        {
            return SocViewerPermissions;
        }

        if (string.Equals(role, NineLivesRoles.SocAnalyst, StringComparison.OrdinalIgnoreCase))
        {
            return SocAnalystPermissions;
        }

        if (string.Equals(role, NineLivesRoles.DetonationOperator, StringComparison.OrdinalIgnoreCase))
        {
            return DetonationOperatorPermissions;
        }

        if (string.Equals(role, NineLivesRoles.SoarAutomation, StringComparison.OrdinalIgnoreCase))
        {
            return SoarAutomationPermissions;
        }

        if (string.Equals(role, NineLivesRoles.PlatformAdmin, StringComparison.OrdinalIgnoreCase))
        {
            return PlatformAdminPermissions;
        }

        return [];
    }

    public static IReadOnlyList<string> ResolvePermissions(IEnumerable<string>? roles)
    {
        if (roles is null)
        {
            return [];
        }

        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var role in roles)
        {
            foreach (var permission in GetRolePermissions(role))
            {
                set.Add(permission);
            }
        }

        if (set.Count == 0)
        {
            return [];
        }

        var sorted = new List<string>(set);
        sorted.Sort(StringComparer.Ordinal);
        return sorted;
    }

    public static IReadOnlyList<RbacRoleDefinition> GetRoleDefinitions() => RoleDefinitions;
}

public static class RiskScores
{
    public static string Display(int score, ThreatVerdict verdict) =>
        Available(score, verdict) ? $"{score}/100" : "unavailable";

    // Correct only the generated suffix of earlier findings. Never rewrite quoted mail or free-form notes.
    internal static IReadOnlyList<string> DisplayFindings(IReadOnlyList<string> findings)
    {
        const string suffix = "): Unknown, risk 0/100.";
        static bool Legacy(string finding) => finding.EndsWith(suffix, StringComparison.Ordinal)
            && (finding.StartsWith("Contains ", StringComparison.Ordinal) || finding.StartsWith("Attachment ", StringComparison.Ordinal)
                || finding.StartsWith("The link downloads ", StringComparison.Ordinal));
        return findings.Any(Legacy)
            ? [.. findings.Select(f => Legacy(f) ? $"{f[..^suffix.Length]}): Unknown, risk unavailable." : f)]
            : findings;
    }

    // Older cases use zero as a placeholder when no verdict could be reached.
    public static bool Available(int? score, ThreatVerdict? verdict) =>
        score is > 0 || (score is 0 && verdict is not null and not ThreatVerdict.Unknown);
}

[JsonConverter(typeof(JsonStringEnumConverter<ThreatVerdict>))]
public enum ThreatVerdict
{
    Unknown = 0,
    Benign = 1,
    Suspicious = 2,
    Malicious = 3
}

[JsonConverter(typeof(JsonStringEnumConverter<IocType>))]
public enum IocType
{
    Url,
    Domain,
    IpAddress,
    Sha256,
    Sha1,
    Md5,
    Email,
    Cve
}

[JsonConverter(typeof(JsonStringEnumConverter<NekoBrowserProfile>))]
public enum NekoBrowserProfile
{
    Firefox,
    Chromium,
    TorBrowser
}

[JsonConverter(typeof(JsonStringEnumConverter<ChamberStatus>))]
public enum ChamberStatus
{
    Provisioning,
    Running,
    Quarantined,
    Terminating,
    Burned,
    Failed
}

public sealed record ExtractedIoc(
    IocType Type,
    string Value,
    string DefangedValue);

/// <param name="HostNotFound">
/// The host does not resolve. Such a URL cannot be opened, but unlike the other refusals it is no sign of an attempt to
/// reach the internal network: phishing domains are often taken down within hours.
/// </param>
public sealed record SsrfValidationResult(
    bool IsAllowed,
    string? Reason,
    IReadOnlyList<string> ResolvedAddresses,
    bool HostNotFound = false);

/// <param name="Download">The file that the link leads to instead of a page. A case keeps it with its other files.</param>
public sealed record PhishingInspectionResult(
    string OriginalUrl,
    string? FinalUrl,
    IReadOnlyList<string> RedirectChain,
    IReadOnlyList<string> ResolvedIpAddresses,
    string? TlsSubject,
    string? TlsIssuer,
    DateTimeOffset? TlsValidFromUtc,
    DateTimeOffset? TlsValidToUtc,
    bool IsPunycode,
    int HttpStatusCode,
    IReadOnlyList<string> Findings,
    int RiskScore,
    ThreatVerdict Verdict,
    DateTimeOffset InspectedAtUtc,
    string? BlockedReason = null,
    StaticArtifactAnalysisResult? Download = null)
{
    public IReadOnlyList<string> Findings { get; init; } = RiskScores.DisplayFindings(Findings);

    public bool RiskScoreAvailable => RiskScores.Available(RiskScore, Verdict);
}

public sealed record YaraRuleMatch(
    string RuleId,
    string RuleName,
    string Severity,
    string Description,
    IReadOnlyList<string> MatchedIndicators);

public sealed record StaticArtifactAnalysisResult(
    string FileName,
    long SizeBytes,
    string Sha256,
    string Sha1,
    string Md5,
    string DetectedFileType,
    double ShannonEntropy,
    bool IsHighEntropy,
    IReadOnlyList<YaraRuleMatch> MatchedRules,
    IReadOnlyList<ExtractedIoc> CarvedIocs,
    IReadOnlyList<string> Findings,
    int RiskScore,
    ThreatVerdict Verdict,
    DateTimeOffset AnalyzedAtUtc,
    EmailSummary? Email = null,
    string? ContainedIn = null,
    IReadOnlyList<StaticArtifactAnalysisResult>? Attachments = null,
    string? CaseId = null,
    IReadOnlyList<RiskReason>? Reasons = null)
{
    public IReadOnlyList<string> Findings { get; init; } = RiskScores.DisplayFindings(Findings);

    public bool RiskScoreAvailable => RiskScores.Available(RiskScore, Verdict);

    /// <summary>What the QR codes in a picture, a page or a PDF file say.</summary>
    public IReadOnlyList<string>? QrCodes { get; init; }

    /// <summary>The verdict of the whole case, which can have worse evidence than this file. Only in the answer to an upload.</summary>
    public ThreatVerdict? CaseVerdict { get; init; }

    public int? CaseRiskScore { get; init; }

    public bool CaseRiskScoreAvailable => RiskScores.Available(CaseRiskScore, CaseVerdict);

    /// <summary>What speaks against the whole case and what nobody has checked, in plain words. Only in the answer to an upload.</summary>
    public CaseExplanation? Explanation { get; init; }

    /// <summary>True when an upload with the same external ID had created the case before, and nothing was checked again. Only in the answer.</summary>
    public bool? Existing { get; init; }

    /// <summary>The file itself, followed by everything attached to it, each as an artefact of its own.</summary>
    public IEnumerable<StaticArtifactAnalysisResult> WithAttachments() =>
        (Attachments ?? []).SelectMany(a => a.WithAttachments()).Prepend(this with { Attachments = null });
}

/// <summary>Something that raised the risk of a file and is not a rule, such as a form that sends a password to another site.</summary>
/// <param name="Text">Also one of the findings.</param>
public sealed record RiskReason(int Points, string Text);

/// <param name="Authentication">What the receiving server found out about the sender, for example "spf=fail dmarc=fail".</param>
public sealed record EmailSummary(string From, string? ReplyTo, string Subject, string Authentication)
{
    /// <summary>The beginning of what its reader sees, without pictures and links.</summary>
    public string? Text { get; init; }

    /// <summary>Text that CSS or HTML hiding rules removed from the preview (for example preheader text, screen-reader text, or hidden filler), capped for analyst review.</summary>
    public string? HiddenText { get; init; }

    /// <summary>The same for two people who got the same email. Null when that cannot be told.</summary>
    public string? Fingerprint { get; init; }

    /// <summary>True when it only brings another email, as Outlook sends one that somebody reports.</summary>
    public bool? IsReport { get; init; }

    /// <summary>True when the email was attached to another one, whose sender can have written the results of the checks.</summary>
    public bool? HasUnprovenChecks { get; init; }

    /// <summary>True when the receiving server found that it comes from the organisation. Null when that is not certain.</summary>
    public bool? IsFromColleague { get; init; }

    /// <summary>What the first server called this message. All of its recipients have the same, and its sender can choose it.</summary>
    public string? MessageId { get; init; }

    /// <summary>The address in <see cref="From"/>, without the name.</summary>
    public string? SenderAddress { get; init; }

    /// <summary>The first people in To and Cc. The sender can write anybody there, and does not have to name those who got it.</summary>
    public string? Recipients { get; init; }

    /// <summary>What this one says about the email in its text that somebody has sent on. Its own sender is not the suspect then.</summary>
    public ForwardedEmail? Forwarded { get; init; }
}

/// <param name="Sender">Null when the text only has a name.</param>
public sealed record ForwardedEmail(string? Sender, string Subject);

/// <summary>Raised when an API key tries to alter a field on a case closed by a human analyst (non-retryable 409).</summary>
public sealed class CaseClosedByAnalystException(string message) : InvalidOperationException(message);

public sealed record CyberbroEngineResult(
    string EngineName,
    string Indicator,
    string Status,
    ThreatVerdict Verdict,
    string Summary);

public sealed record CyberbroAnalysisReport(
    string AnalysisId,
    bool Completed,
    IReadOnlyList<string> SubmittedIndicators,
    IReadOnlyList<CyberbroEngineResult> EngineResults,
    int MaliciousEngineCount,
    int SuspiciousEngineCount,
    DateTimeOffset RetrievedAtUtc,
    string? ErrorMessage = null,
    int SkippedIndicatorCount = 0)
{
    /// <summary>Status of an engine that was asked and returned nothing, for example because it has no API key.</summary>
    public const string NoAnswer = "no_answer";

    /// <summary>
    /// Benign only when an engine that can tell said so, and nothing was left out. An answer from WHOIS is not an all-clear.
    /// </summary>
    public ThreatVerdict Verdict =>
        MaliciousEngineCount > 0 ? ThreatVerdict.Malicious
        : SuspiciousEngineCount > 0 ? ThreatVerdict.Suspicious
        : SkippedIndicatorCount == 0 && EngineResults.Any(r => r.Verdict == ThreatVerdict.Benign) ? ThreatVerdict.Benign
        : ThreatVerdict.Unknown;

    /// <summary>Engines that answered for none of the indicators, so the analyst knows what was not checked.</summary>
    public IReadOnlyList<string> UnansweredEngines =>
        [.. EngineResults.GroupBy(r => r.EngineName).Where(g => g.All(r => r.Status == NoAnswer)).Select(g => g.Key)];

    public static CyberbroAnalysisReport FromResults(
        string analysisId,
        IReadOnlyList<string> indicators,
        IReadOnlyList<CyberbroEngineResult> results,
        DateTimeOffset retrievedAtUtc)
    {
        // Engines, not results: one engine that knows five of the indicators is still one opinion.
        int EnginesSaying(ThreatVerdict verdict) =>
            results.Where(r => r.Verdict == verdict).Select(r => r.EngineName).Distinct(StringComparer.OrdinalIgnoreCase).Count();

        return new CyberbroAnalysisReport(
            analysisId, Completed: true, indicators, results,
            EnginesSaying(ThreatVerdict.Malicious), EnginesSaying(ThreatVerdict.Suspicious), retrievedAtUtc);
    }

    /// <summary>
    /// Adds a later lookup. A repeated answer replaces the earlier one, so asking three times does not look like three
    /// engines agreeing, and an engine that fails to answer the second time keeps what it said before.
    /// </summary>
    public static CyberbroAnalysisReport? Merge(CyberbroAnalysisReport? existing, CyberbroAnalysisReport? incoming)
    {
        if (existing is null || incoming is null)
        {
            return existing ?? incoming;
        }

        if (!existing.Completed || !incoming.Completed)
        {
            return existing.Completed ? existing : incoming;
        }

        var results = incoming.EngineResults.Where(r => r.Status != NoAnswer)
            .Concat(existing.EngineResults)
            .Concat(incoming.EngineResults)
            .GroupBy(r => r.EngineName).SelectMany(engine => engine.DistinctBy(r => r.Indicator, IndicatorComparer.Instance))
            .ToList();
        var indicators = existing.SubmittedIndicators.Union(incoming.SubmittedIndicators, IndicatorComparer.Instance).ToList();
        return FromResults(incoming.AnalysisId, indicators, results, incoming.RetrievedAtUtc) with
        {
            SkippedIndicatorCount = incoming.SkippedIndicatorCount
        };
    }
}

/// <summary>The names of playbooks and scripts in the ledger and in the history of a case.</summary>
public static class Automation
{
    public const string ApiKeyDomain = "@automation.ninelives.local";
    public const string SentinelWebhook = "sentinel-soar@azure.local";

    public static bool IsName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name.EndsWith(ApiKeyDomain, StringComparison.OrdinalIgnoreCase) || name.Equals(SentinelWebhook, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Somebody got the access to a chamber.</summary>
public sealed record ChamberOpening(string Person, DateTimeOffset AtUtc);

/// <summary>Evidence that a launch without a provider ID has ended. A successful automatic cleanup has no incident reference.</summary>
public sealed record ChamberEndConfirmation(string Actor, DateTimeOffset AtUtc, string? Reference);

public sealed record DetonationChamber(
    string ChamberId,
    string CaseId,
    string ContainerId,
    string ContainerName,
    NekoBrowserProfile BrowserProfile,
    string? TargetUrl,
    string? SampleSha256,
    int AllocatedUdpStart,
    int AllocatedUdpEnd,
    string InternalEndpoint,
    string AccessUrl,
    string RoomPasswordHash,
    ChamberStatus Status,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? BurnedAtUtc = null,
    string? BurnReason = null,
    DateTimeOffset? QuarantinedAtUtc = null,
    string? QuarantinedBy = null,
    string? QuarantineReason = null,
    bool UpstreamTerminated = false,
    string? QuarantineWarning = null)
{
    /// <summary>What the reason of a failed launch contains when the product may run the session all the same.</summary>
    public const string SearchHint = "NINELIVES_CHAMBER_ID=";

    /// <summary>The browser, as its makers write it.</summary>
    [JsonIgnore]
    public string BrowserName => BrowserProfile == NekoBrowserProfile.TorBrowser ? "Tor Browser" : BrowserProfile.ToString();

    /// <summary>A launch that failed for certain, so that another one cannot lead to two sessions.</summary>
    [JsonIgnore]
    public bool HasNeverRun => Status == ChamberStatus.Failed && !(NeedsProviderCheck ?? (BurnReason?.Contains(SearchHint, StringComparison.Ordinal) == true));

    /// <summary>For older launches, the stored provider search hint identifies an ambiguous failure.</summary>
    public bool? NeedsProviderCheck { get; init; }

    public ChamberEndConfirmation? EndConfirmation { get; init; }

    /// <summary>Stands for a case when somebody only wants to look at a page.</summary>
    public const string WithoutCase = "CASE-ADHOC";

    /// <summary>
    /// Who has opened it, and when for the first time. That can be somebody else than who started it, and nobody. Null when
    /// a version of NineLives started it that did not store this.
    /// </summary>
    public IReadOnlyList<ChamberOpening>? OpenedBy { get; init; }

    /// <summary>The first request to end a provider session and the number of unsuccessful attempts, when recorded.</summary>
    public DateTimeOffset? EndRequestedAtUtc { get; init; }
    public int? EndFailures { get; init; }

    /// <summary>Who has asked for the end. The session can end later, and somebody else can have finished it.</summary>
    public string? BurnedBy { get; init; }

    /// <summary>What was left of its time when it was quarantined. The clock stands still then, and goes on after a release.</summary>
    public int? HeldSecondsLeft { get; init; }

    /// <summary>
    /// Removes the live session URL. In Kasm mode it embeds a bearer session token, so it may only leave the API
    /// through the audited, quarantine-aware <c>/chambers/{id}/token</c> endpoint.
    /// </summary>
    public DetonationChamber WithoutAccessUrl() => this with { AccessUrl = string.Empty };
}

public sealed record InvestigationCase(
    string CaseId,
    string Title,
    string Source,
    string? SentinelIncidentId,
    int? SentinelIncidentNumber,
    string? SentinelSubscriptionId,
    string? SentinelResourceGroup,
    string? SentinelWorkspaceName,
    string Severity,
    CaseStatus Status,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    int RiskScore,
    ThreatVerdict Verdict,
    string RawInput,
    IReadOnlyList<ExtractedIoc> ExtractedIocs,
    IReadOnlyList<PhishingInspectionResult> PhishingInspections,
    IReadOnlyList<StaticArtifactAnalysisResult> ArtifactAnalyses,
    CyberbroAnalysisReport? CyberbroReport,
    IReadOnlyList<DetonationChamber> Chambers,
    DefenderExposure? Exposure = null,
    IReadOnlyList<DefenderIndicatorBlock>? DefenderBlocks = null,
    SentinelSyncState? SentinelSync = null,
    string? AssignedTo = null,
    CaseResolution? Resolution = null,
    IReadOnlyList<CaseActivity>? Activity = null,
    DateTimeOffset? TriagedAtUtc = null)
{
    public bool RiskScoreAvailable => RiskScores.Available(RiskScore, Verdict);

    /// <summary>Who has sent the email in as a report. Null for a case that came in another way.</summary>
    public CaseReporter? Reporter { get; init; }

    /// <summary>Who has answered them last, and when.</summary>
    public ReporterAnswer? ReporterAnswer { get; init; }

    /// <summary>Where else in the organisation the emails of the case are. Null until somebody has searched.</summary>
    public EmailCopies? EmailCopies { get; init; }

    /// <summary>When a person first assigned, changed or closed the case, or noted something. Null as long as only machines have.</summary>
    public DateTimeOffset? FirstLookUtc { get; init; }

    /// <summary>When a message about it went to Teams, also when it was one message for several cases.</summary>
    public DateTimeOffset? NotifiedAtUtc { get; init; }

    /// <summary>What the message said about it.</summary>
    public ThreatVerdict? NotifiedVerdict { get; init; }

    /// <summary>
    /// How the case was closed before somebody opened it again. The time that a report took, and who decided, must not
    /// change because a colleague corrects it weeks later.
    /// </summary>
    public CaseResolution? FirstResolution { get; init; }

    /// <summary>
    /// Every earlier closure recorded before the case was reopened or re-closed, oldest first, so multi-reopen
    /// investigations never lose intermediate decisions.
    /// </summary>
    public IReadOnlyList<CaseResolution>? PriorResolutions { get; init; }

    /// <summary>Returns all earlier closures in chronological order, reconstructing intermediate pre-v1.2.11 closures from <see cref="Activity"/> when <see cref="PriorResolutions"/> was not recorded.</summary>
    public IReadOnlyList<CaseResolution> AllPriorResolutions()
    {
        if (PriorResolutions is { Count: > 0 } history)
        {
            return history;
        }

        var reconstructed = new List<CaseResolution>();
        if (Activity is { Count: > 0 })
        {
            const string closedPrefix = "Closed as ";
            var closeEntries = new List<(CaseActivity Activity, CaseClassification Classification)>();
            foreach (var entry in Activity)
            {
                if (entry.Summary.StartsWith(closedPrefix, StringComparison.Ordinal) &&
                    Enum.TryParse<CaseClassification>(entry.Summary[closedPrefix.Length..].Trim(), ignoreCase: true, out var classification) &&
                    Enum.IsDefined(classification))
                {
                    closeEntries.Add((entry, classification));
                }
            }

            // Exclude at most ONE matching entry for the currently active Resolution (preferring the newest matching close)
            // so rapid close/reopen/re-close cycles within 2 seconds never lose an earlier closure.
            var activeIndex = -1;
            if (Resolution is { } active)
            {
                for (var i = closeEntries.Count - 1; i >= 0; i--)
                {
                    var (entry, cls) = closeEntries[i];
                    if (cls == active.Classification &&
                        string.Equals(active.ClosedBy, entry.Actor, StringComparison.OrdinalIgnoreCase) &&
                        Math.Abs((active.ClosedAtUtc - entry.AtUtc).TotalSeconds) <= 2)
                    {
                        activeIndex = i;
                        break;
                    }
                }
            }

            var matchedFirst = false;
            for (var i = 0; i < closeEntries.Count; i++)
            {
                if (i == activeIndex)
                {
                    continue;
                }

                var (entry, classification) = closeEntries[i];
                if (!matchedFirst && FirstResolution is { } first &&
                    first.Classification == classification &&
                    string.Equals(first.ClosedBy, entry.Actor, StringComparison.OrdinalIgnoreCase) &&
                    Math.Abs((first.ClosedAtUtc - entry.AtUtc).TotalSeconds) <= 2)
                {
                    reconstructed.Add(first);
                    matchedFirst = true;
                }
                else
                {
                    reconstructed.Add(new CaseResolution(classification, entry.Comment ?? string.Empty, entry.Actor, entry.AtUtc));
                }
            }
        }

        if (reconstructed.Count > 0)
        {
            if (FirstResolution is { } first && first != Resolution &&
                !reconstructed.Any(r => r == first))
            {
                reconstructed.Insert(0, first);
            }

            return reconstructed;
        }

        return FirstResolution is { } fallback && fallback != Resolution ? [fallback] : [];
    }

    public int? ReopenCount { get; init; }

    /// <summary>The source of a case that began with a file or an email.</summary>
    public const string UploadSource = "SampleUpload";

    /// <summary>How the system that has sent the case names it. Unique for each sender, and for files together with the file.</summary>
    public string? ExternalId { get; init; }

    /// <summary>True when a request with the same <see cref="ExternalId"/> had created the case before. Only in the answer to it.</summary>
    public bool? Existing { get; init; }

    /// <summary>True when a person has chosen the severity. Their judgement comes before the risk that was computed.</summary>
    public bool? IsSeverityChosen { get; init; }

    /// <summary>MITRE ATT&amp;CK techniques derived from the evidence, so cases stored earlier gain them too.</summary>
    public IReadOnlyList<AttackTechnique> AttackTechniques => AttackTechniqueMapper.Map(PhishingInspections, ArtifactAnalyses);

    /// <summary>
    /// Whether the case's indicators may be presented to other systems as malicious. An analyst's conclusion that the
    /// case was harmless overrules the automated verdict.
    /// </summary>
    [JsonIgnore]
    public bool AssertsMaliciousActivity => Verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious && !IsFoundHarmless;

    [JsonIgnore]
    public bool IsFoundHarmless => Resolution?.Classification is CaseClassification.FalsePositive or CaseClassification.BenignPositive;

    /// <summary>
    /// When a person first worked on a case from a version that did not store it. Without this, a note on an old case would
    /// count as the first look after weeks.
    /// </summary>
    public DateTimeOffset? FindEarlierLook()
    {
        string[] work = ["Started the investigation", "Returned the case", "Reopened the case", "Closed as ", "Added a note", "Changed severity"];
        return (Activity ?? []).FirstOrDefault(a => !Automation.IsName(a.Actor) &&
            (work.Any(w => a.Summary.StartsWith(w, StringComparison.Ordinal)) || a.Summary.Equals($"Assigned to {a.Actor}", StringComparison.OrdinalIgnoreCase)))?.AtUtc;
    }

    public InvestigationCase WithActivity(string actor, string summary, string? comment = null, DateTimeOffset? atUtc = null) => this with
    {
        Activity = [.. Activity ?? [], new CaseActivity(atUtc ?? DateTimeOffset.UtcNow, actor, summary, comment)]
    };

    /// <summary>Why the chamber that was asked for did not start. Only in the answer to the creation of a case.</summary>
    public string? DetonationError { get; init; }

    /// <summary>What speaks against the case, and what nobody has checked. Only in answers, because it follows from the rest.</summary>
    public CaseExplanation? Explanation { get; init; }

    /// <summary>
    /// Deterministic hash identifying identical reports of one email campaign (fingerprint, sender, Reply-To, authentication,
    /// matched rules, static verdict and case verdict). Null when the case is not about a reported or uploaded email.
    /// </summary>
    public string? CampaignKey { get; init; }

    /// <summary>
    /// The case as others get it: explained, and without the addresses of live sessions. See <see cref="DetonationChamber.WithoutAccessUrl"/>.
    /// </summary>
    public InvestigationCase ForAnswer() => this with
    {
        Chambers = Chambers.Select(c => c.WithoutAccessUrl()).ToList(),
        Explanation = CaseExplainer.Explain(this, DateTimeOffset.UtcNow)
    };

    /// <summary>
    /// For somebody who may send or change a case, but not read any: what became of it, and nothing that others have added.
    /// </summary>
    public InvestigationCase OnlyOutcome() => new(
        CaseId, Title, Source, null, null, null, null, null, Severity, Status, CreatedBy, CreatedAtUtc, UpdatedAtUtc, RiskScore, Verdict, string.Empty, [], [], [], null, [],
        TriagedAtUtc: TriagedAtUtc)
    {
        ExternalId = ExternalId,
        Existing = Existing
    };

    /// <summary>Adds a chamber, or replaces the earlier copy of the same chamber (never duplicating live session URLs into the case record).</summary>
    public InvestigationCase WithChamber(DetonationChamber chamber)
    {
        var existing = Chambers.FirstOrDefault(c => c.ChamberId == chamber.ChamberId);
        // Confirmation is final. A delayed launch sync may still carry the earlier, unconfirmed copy.
        if (existing?.EndConfirmation is not null) return this;

        var safe = chamber.WithoutAccessUrl();
        return this with
        {
            Chambers = existing is not null
                ? Chambers.Select(c => c.ChamberId == safe.ChamberId ? safe : c).ToList()
                : [.. Chambers, safe]
        };
    }
}

/// <param name="Name">What the report says about its sender.</param>
/// <param name="IsConfirmed">True when the receiving server found that it comes from the organisation. Anyone can write a name.</param>
/// <param name="Message">What they have written with it, for example that they have entered their password. Null when a program wrote all of it.</param>
public sealed record CaseReporter(string Name, bool IsConfirmed, string? Message)
{
    /// <summary>The address in the same line. Null in a case from an older version, and when it cannot be told apart from the name.</summary>
    public string? Address { get; init; }

    /// <summary>
    /// True when the reporter's own note (excluding quoted older replies) affirmatively reports clicking, opening,
    /// downloading, running, entering credentials, or paying/wiring across supported languages. Null in pre-v1.2.15
    /// cases or when no message was written.
    /// </summary>
    public bool? ReportedInteraction { get; init; }

    /// <summary>A case can have several reports. Whoever reported an interaction or wrote something first waits for an answer, without letting an unverified sender displace a confirmed colleague's note.</summary>
    public static CaseReporter? Of(CaseReporter? known, CaseReporter? added)
    {
        if (known is null)
        {
            return added;
        }

        if (added is null)
        {
            return known;
        }

        if (known.Message is null && added.Message is not null)
        {
            return added;
        }

        if (known.IsConfirmed && !added.IsConfirmed)
        {
            return known;
        }

        var knownInteracted = known.ReportedInteraction ?? NineLives.Core.Services.ReporterInteraction.WasReported(known.Message);
        var addedInteracted = added.ReportedInteraction ?? NineLives.Core.Services.ReporterInteraction.WasReported(added.Message);
        return !knownInteracted && addedInteracted ? added : known;
    }
}

public sealed record ReporterAnswer(string By, DateTimeOffset AtUtc);

/// <summary>What Sentinel already has for a case, so a retry completes the write-back instead of repeating it.</summary>
/// <param name="IndicatorsExpireAtUtc">When the first of the published indicators expires and all may be published again.</param>
public sealed record SentinelSyncState(
    DateTimeOffset? CommentedAtUtc,
    IReadOnlyList<string> PublishedIndicators,
    DateTimeOffset? IndicatorsExpireAtUtc = null)
{
    public static readonly TimeSpan IndicatorLifetime = TimeSpan.FromDays(30);

    /// <summary>
    /// What Sentinel calls each indicator that it has ever received for the case, with its pattern. They are withdrawn by this
    /// name, also those that were published later than the first. Older cases do not have it.
    /// </summary>
    public IReadOnlyDictionary<string, string>? IndicatorNames { get; init; }

    /// <summary>The indicators Sentinel still holds.</summary>
    public IReadOnlyList<string> CurrentIndicators(DateTimeOffset now) => IndicatorsExpireAtUtc <= now ? [] : PublishedIndicators;
}

/// <param name="Severity"><c>Critical</c>, <c>High</c>, <c>Medium</c> or <c>Low</c>.</param>
/// <param name="Detail">The file with the finding, or what was found at a link.</param>
public sealed record VerdictReason(string Severity, string Text, string Detail, string? RuleId = null);

public sealed record CaseExplanation(IReadOnlyList<VerdictReason> Reasons, IReadOnlyList<string> NotChecked);

public sealed record AttackTechnique(
    string Id,
    string Name,
    IReadOnlyList<string> Evidence);

/// <summary>One group of matching events in the tenant's own Defender XDR telemetry.</summary>
public sealed record DefenderSighting(
    string Source,
    string? Device,
    string? User,
    string Indicator,
    long Hits,
    DateTimeOffset? FirstSeenUtc,
    DateTimeOffset? LastSeenUtc);

/// <summary>Who in the tenant has already encountered this case's indicators.</summary>
public sealed record DefenderExposure(
    DateTimeOffset HuntedAtUtc,
    string HuntedBy,
    int LookbackDays,
    int DeviceCount,
    int UserCount,
    bool Truncated,
    IReadOnlyList<DefenderSighting> Sightings,
    string? ErrorMessage = null,
    IReadOnlyList<DefenderSkippedIndicator>? NotSearched = null)
{
    /// <summary>These people only received an email. All others opened a link, connected or have the file.</summary>
    public static readonly IReadOnlyList<string> ReceiptSources = ["Email attachment", "Link in email"];

    /// <summary>Those with contact first, because they need help now.</summary>
    public IEnumerable<DefenderSighting> MostUrgentFirst() => Sightings.OrderBy(s => ReceiptSources.Contains(s.Source) ? 1 : 0).ThenByDescending(s => s.LastSeenUtc);

    /// <summary>Rows can name a device, a user, both or neither.</summary>
    public (int Rows, int Devices, int Users, int OnlyReceived) CountContacts()
    {
        var contacts = Sightings.Where(s => !ReceiptSources.Contains(s.Source)).ToList();
        var users = contacts.Select(s => s.User).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        return (contacts.Count, contacts.Select(s => s.Device).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Count(), users.Count,
            Sightings.Select(s => s.User).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Count(user => !users.Contains(user)));
    }
}

/// <summary>An email in one mailbox of the organisation, as Defender for Office 365 knows it.</summary>
/// <param name="NetworkMessageId">What Microsoft calls this email. Copies of it in several mailboxes can share the name.</param>
/// <param name="Location">Where it is now, or where it was delivered to, in the words of Defender.</param>
/// <param name="MatchedBy">What it has in common with the case, see <see cref="EmailMatch"/>.</param>
/// <param name="IsCertain">
/// True when it can only be the same email or has the same bad file. Everything else is a guess, because the sender of an email
/// can write the subject, the sender and the message ID of a harmless one into it.
/// </param>
/// <param name="IsInMailbox">False for one that was never delivered, or was delivered to a mailbox outside of Microsoft 365.</param>
public sealed record EmailCopy(
    string NetworkMessageId,
    string Recipient,
    string Sender,
    string Subject,
    DateTimeOffset? ReceivedAtUtc,
    string? Location,
    IReadOnlyList<string> MatchedBy,
    bool IsCertain,
    bool IsInMailbox)
{
    /// <summary>When somebody had Defender take it out of the mailbox. It does so within minutes, and does not report back.</summary>
    public DateTimeOffset? RemovedAtUtc { get; init; }

    public string? RemovedBy { get; init; }

    /// <summary>When somebody had it put back after that.</summary>
    public DateTimeOffset? ReturnedAtUtc { get; init; }

    public string? ReturnedBy { get; init; }

    /// <summary>What went wrong with the last request for it.</summary>
    public string? Error { get; init; }

    /// <summary>True when Defender has not answered the request to remove it, so that it may still be there.</summary>
    public bool? IsRemovalUnconfirmed { get; init; }

    /// <summary>When a search still found it in the mailbox long after the removal, which Defender had accepted.</summary>
    public DateTimeOffset? StillThereAtUtc { get; init; }

    /// <summary>It can be put back. That nobody knows whether it is gone is no reason to forget it.</summary>
    [JsonIgnore]
    public bool IsRemoved => RemovedAtUtc is not null && ReturnedAtUtc is null;

    [JsonIgnore]
    public bool IsInMailboxNow => IsInMailbox && (!IsRemoved || StillThereAtUtc is not null);

    /// <summary>One email can be in many mailboxes, and one mailbox can have many emails.</summary>
    public bool Is(string? networkMessageId, string? recipient) =>
        string.Equals(NetworkMessageId, networkMessageId, StringComparison.OrdinalIgnoreCase) && string.Equals(Recipient, recipient, StringComparison.OrdinalIgnoreCase);
}

public static class EmailMatch
{
    public const string Message = "message";
    public const string Attachment = "attachment";
    public const string SuspiciousAttachment = "suspicious-attachment";
    public const string Link = "link";
    public const string Sender = "sender";
}

public sealed record EmailCopies(
    DateTimeOffset SearchedAtUtc,
    string SearchedBy,
    int LookbackDays,
    bool Truncated,
    IReadOnlyList<EmailCopy> Copies,
    string? ErrorMessage = null,
    IReadOnlyList<DefenderSkippedIndicator>? NotSearched = null)
{
    /// <summary>Search terms beyond the per-kind limit. Older searches did not record this count.</summary>
    public int? TermsOmitted { get; init; }

    /// <summary>Rows within the result limit missing a message ID or recipient.</summary>
    public int? UnreadableRows { get; init; }

    /// <summary>The page of the Defender portal that shows what became of the last request to remove or return emails.</summary>
    public string? TrackingUrl { get; init; }

    /// <summary>The certain copies that a mailbox has or had. Everything else was stopped before, or only looks similar.</summary>
    public IEnumerable<EmailCopy> Delivered() => Copies.Where(c => c.IsCertain && (c.IsInMailbox || c.RemovedAtUtc is not null));

    /// <summary>For people who do not see the list. It names every removal, also one of an email that was no certain copy.</summary>
    public string Summarise()
    {
        static string Count(int count, string one, string many) => $"{count} {(count == 1 ? one : many)}";
        var sentences = new List<string>();
        var delivered = Delivered().ToList();
        if (ErrorMessage is not null)
        {
            sentences.Add($"The mailboxes could not be searched. {ErrorMessage}");
        }
        else if (delivered.Count == 0)
        {
            sentences.Add($"No certain copy in the Defender results for the terms searched over {LookbackDays} days.");
        }
        else
        {
            var mailboxes = delivered.Select(c => c.Recipient).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            sentences.Add($"{(Truncated ? "At least " : string.Empty)}{Count(delivered.Count, "copy", "copies")} in {Count(mailboxes, "mailbox", "mailboxes")} in the last {LookbackDays} days.");
        }

        if (ErrorMessage is not null && Copies.Count > 0)
        {
            sentences.Add("Listed copies are from an earlier search.");
        }
        else if (ErrorMessage is null)
        {
            if (UnreadableRows > 0)
            {
                sentences.Add($"Mailbox rows missing identifiers: {UnreadableRows}.");
            }

            if (TermsOmitted is null)
            {
                sentences.Add("Search term coverage was not recorded.");
            }
            else if (TermsOmitted > 0)
            {
                sentences.Add($"Search terms omitted at the limit: {TermsOmitted}.");
            }

            if (NotSearched is { Count: > 0 })
            {
                sentences.Add($"Search limitations: {NotSearched.Count}.");
            }

            if (Truncated)
            {
                sentences.Add("Defender results were cut short.");
            }
        }

        var removed = Copies.Where(c => c.IsRemoved).ToList();
        if (removed.Count == 0)
        {
            return string.Join(' ', sentences);
        }

        var stillThere = removed.Count(c => c.StillThereAtUtc is not null);
        var unconfirmed = removed.Count(c => c.StillThereAtUtc is null && c.IsRemovalUnconfirmed is true);
        sentences.Add($"NineLives asked Defender to remove {Count(removed.Count, "email", "emails")}.");
        if (unconfirmed > 0)
        {
            sentences.Add($"Defender did not confirm {unconfirmed} of them.");
        }

        if (stillThere > 0)
        {
            sentences.Add($"{stillThere} of them {(stillThere == 1 ? "was" : "were")} still in a mailbox at the last search.");
        }

        return string.Join(' ', sentences);
    }

    /// <summary>Defender needs some minutes, and its tables some more.</summary>
    public static readonly TimeSpan TimeToRemove = TimeSpan.FromHours(1);

    /// <summary>
    /// The result of a new search with what is known about earlier removals. An email that was removed stays in the list even
    /// when the search no longer finds it, because it could not be put back otherwise. A search that failed changes nothing.
    /// </summary>
    public EmailCopies After(EmailCopies? earlier)
    {
        if (earlier is null)
        {
            return this;
        }

        if (ErrorMessage is not null)
        {
            return this with { TrackingUrl = earlier.TrackingUrl, Copies = earlier.Copies, Truncated = earlier.Truncated };
        }

        var touched = earlier.Copies.Where(c => c.RemovedAtUtc is not null).ToList();
        EmailCopy Remember(EmailCopy copy) => touched.Find(t => t.Is(copy.NetworkMessageId, copy.Recipient)) is not { } known ? copy : copy with
        {
            RemovedAtUtc = known.RemovedAtUtc,
            RemovedBy = known.RemovedBy,
            ReturnedAtUtc = known.ReturnedAtUtc,
            ReturnedBy = known.ReturnedBy,
            Error = known.Error,
            IsRemovalUnconfirmed = known.IsRemovalUnconfirmed,
            StillThereAtUtc = known.IsRemoved && copy.IsInMailbox && SearchedAtUtc - known.RemovedAtUtc > TimeToRemove ? SearchedAtUtc : null
        };
        return this with
        {
            TrackingUrl = earlier.TrackingUrl,
            Copies = [.. Copies.Select(Remember), .. touched.Where(t => t.IsRemoved && !Copies.Any(c => c.Is(t.NetworkMessageId, t.Recipient)))]
        };
    }
}

/// <summary>Confirmed removal of one email copy in another case, used to refuse duplicate removals across cases of a campaign.</summary>
public sealed record RemovedEmailRecord(
    string CaseId,
    string NetworkMessageId,
    string Recipient,
    string RemovedBy,
    DateTimeOffset RemovedAtUtc);

/// <param name="TrackingUrl">Where the Defender portal shows the progress, if it said so.</param>
/// <param name="Error">Null when Defender accepted the request.</param>
/// <param name="IsUnclear">True when Defender can have done it all the same, for example because its answer came too late.</param>
public sealed record EmailMoveResult(string? TrackingUrl, string? Error, bool IsUnclear = false);

/// <summary>An indicator the hunt left out. Reported so that "no matches" is not mistaken for full coverage.</summary>
public sealed record DefenderSkippedIndicator(string DefangedValue, string Reason);

/// <summary>Whether Defender can block an indicator, and if not, why NineLives refuses.</summary>
public sealed record DefenderBlockOption(
    string Value,
    string DefangedValue,
    IocType Type,
    string? Action,
    string? Refusal);

public sealed record DefenderIndicatorBlock(
    string Value,
    IocType Type,
    bool Succeeded,
    string? IndicatorId,
    string Action,
    DateTimeOffset ExpiresAtUtc,
    string RequestedBy,
    DateTimeOffset RequestedAtUtc,
    string? Error = null)
{
    /// <summary>When somebody ended it before its time.</summary>
    public DateTimeOffset? RemovedAtUtc { get; init; }

    public string? RemovedBy { get; init; }

    public bool IsActive(DateTimeOffset now) => Succeeded && RemovedAtUtc is null && ExpiresAtUtc > now;
}

public sealed record StoreStatistics(
    long TotalCases,
    long TotalChambers,
    long ActiveChambers,
    long QuarantinedChambers,
    long TerminatingChambers,
    long ActiveCases,
    long UnassignedCases);

/// <summary>What a service outside answered last.</summary>
/// <param name="Problem">Why the last request failed. Null after one that was answered.</param>
public sealed record ConnectionState(string Name, DateTimeOffset? LastSuccessUtc, DateTimeOffset? LastFailureUtc, string? Problem)
{
    public DateTimeOffset? LastCheckUtc { get; init; }
    public string? CheckProblem { get; init; }
    public bool HasUnresolvedOutage { get; init; }

    /// <summary>False when the settings leave it out.</summary>
    public bool IsEnabled { get; init; } = true;
}

/// <param name="Problem">What an administrator has to change. Null when everything works.</param>
public sealed record ConnectionCheck(string Name, string? Problem);

/// <param name="Problem">Why nothing can be saved, as a sentence. Null when the database takes changes.</param>
/// <param name="FreeBytes">What the disk has left. Null when that is unknown, or for a database in memory.</param>
public sealed record StorageHealth(string? Problem, long? FreeBytes, long? DatabaseBytes, DateTimeOffset CheckedAtUtc)
{
    /// <summary>Below this, a day with many reports or a backup can fill the disk.</summary>
    public const long LowFreeBytes = 1024L * 1024 * 1024;

    public bool IsLow => FreeBytes < LowFreeBytes;

    /// <summary>For what SQLite reports when it cannot write. Null for everything else, for example when another program writes just now.</summary>
    public static string? Describe(int sqliteErrorCode) => sqliteErrorCode switch
    {
        8 => "The database is read-only.",
        10 => "The disk reports an error.",
        11 or 26 => "The database is damaged.",
        13 => "The disk is full.",
        14 => "The database file cannot be opened.",
        _ => null
    };
}

/// <summary>Nothing can be saved, for example because the disk is full. The message is for the person who tried.</summary>
public sealed class StorageUnavailableException(string problem, Exception inner) : Exception($"NineLives cannot save anything at the moment. {problem} Tell the administrator of NineLives.", inner);

/// <summary>The database did not keep an entry of the ledger, so the action cannot be accounted for.</summary>
public sealed class LedgerException(string message) : Exception(message);

public sealed class SampleTooLargeException(string message) : InvalidOperationException(message);

/// <summary>All chambers are in use. Unlike other refusals, this one passes.</summary>
public sealed class ChamberLimitException(string message) : InvalidOperationException(message);

/// <summary>Thrown when legacy Neko host firewall isolation could not be verified and <c>Neko:AllowUnverifiedFirewall</c> is false.</summary>
public sealed class SandboxNotIsolatedException(string message) : InvalidOperationException(message);

/// <summary>
/// An upstream dependency (Kasm Workspaces, Docker) was unreachable or did not complete a requested operation.
/// </summary>
public sealed class UpstreamServiceException : Exception
{
    public UpstreamServiceException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}

public sealed record AuditEntry(
    long SequenceId,
    string EntryId,
    DateTimeOffset TimestampUtc,
    string Actor,
    string ActorRole,
    string AuthMethod,
    string SourceIp,
    string Action,
    string ResourceType,
    string ResourceId,
    string Outcome,
    string DetailsJson,
    string PreviousHash,
    string EntryHash);

/// <summary>The last entry of a chain that has already been verified, from which verification can continue.</summary>
public sealed record AuditChainPosition(long SequenceId, string EntryHash);

/// <summary>One read of the local ledger and shipping cursor. Null means no acknowledgement is recorded.</summary>
public sealed record AuditBacklog(long Head, long? Acknowledged, long Waiting, DateTimeOffset? OldestUtc, DateTimeOffset MeasuredUtc);

/// <param name="Shipped">Entries accepted by this run, which can be more than zero even when a later batch failed.</param>
public sealed record AuditShippingResult(bool Succeeded, long Shipped);

public sealed record AuditVerificationResult(
    bool IsValid,
    long TotalEntries,
    long? FirstBrokenSequenceId,
    string? FailureReason,
    DateTimeOffset VerifiedAtUtc);

/// <summary>One sign-in that can still be used. A person can have several, one for each browser.</summary>
public sealed record SignedInSession(
    string SessionId,
    string Person,
    string DisplayName,
    IReadOnlyList<string> Roles,
    string AuthMethod,
    string SourceIp,
    DateTimeOffset SignedInAtUtc,
    DateTimeOffset ExpiresAtUtc)
{
    public DateTimeOffset? LastActivityUtc { get; init; }
    public DateTimeOffset? IdleUntilUtc { get; init; }
}

public sealed record AuthenticatedPrincipal(
    string Subject,
    string DisplayName,
    string Email,
    IReadOnlyList<string> Roles,
    string AuthMethod,
    string SessionId,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc)
{
    /// <summary>What the identity provider calls this sign-in, and the kind of name it gave the user. It needs both to sign out.</summary>
    public string? IdpSessionIndex { get; init; }

    public string? NameIdFormat { get; init; }

    /// <summary>What an API key is limited to. It can only take away from what the roles allow. Null for everybody else.</summary>
    public IReadOnlyList<string>? OnlyPermissions { get; init; }

    /// <summary>What they may do, sorted.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> Permissions => [.. NineLivesRbacPolicy.ResolvePermissions(Roles).Where(HasPermission)];

    public bool HasRole(params string[] allowedRoles)
    {
        if (Roles.Contains(NineLivesRoles.PlatformAdmin, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var role in allowedRoles)
        {
            if (Roles.Contains(role, StringComparer.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public bool HasPermission(string permission)
    {
        if (string.IsNullOrWhiteSpace(permission) || OnlyPermissions?.Contains(permission, StringComparer.OrdinalIgnoreCase) == false)
        {
            return false;
        }

        foreach (var role in Roles)
        {
            var permissions = NineLivesRbacPolicy.GetRolePermissions(role);
            for (var i = 0; i < permissions.Count; i++)
            {
                if (string.Equals(permissions[i], permission, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>All of them, for the ledger. With only the first one, what an administrator does could look like the work of an analyst.</summary>
    [JsonIgnore]
    public string RoleNames => Roles.Count > 0 ? string.Join(", ", Roles.Distinct(StringComparer.OrdinalIgnoreCase)) : NineLivesRoles.SocViewer;
}

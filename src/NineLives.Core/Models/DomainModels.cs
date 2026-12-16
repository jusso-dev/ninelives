using System.Text.Json.Serialization;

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
    Terminating,
    Burned,
    Failed
}

public sealed record ExtractedIoc(
    IocType Type,
    string Value,
    string DefangedValue);

public sealed record SsrfValidationResult(
    bool IsAllowed,
    string? Reason,
    IReadOnlyList<string> ResolvedAddresses);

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
    string? BlockedReason = null);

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
    DateTimeOffset AnalyzedAtUtc);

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
    string? ErrorMessage = null);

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
    string? BurnReason = null);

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
    string Status,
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
    IReadOnlyList<DetonationChamber> Chambers);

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

public sealed record AuditVerificationResult(
    bool IsValid,
    long TotalEntries,
    long? FirstBrokenSequenceId,
    string? FailureReason,
    DateTimeOffset VerifiedAtUtc);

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

    public string PrimaryRole => Roles.Count > 0 ? Roles[0] : NineLivesRoles.SocViewer;
}

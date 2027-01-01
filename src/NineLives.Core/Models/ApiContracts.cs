using System.Text.Json.Serialization;
using NineLives.Core.Serialization;

namespace NineLives.Core.Models;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record CreateCaseRequest(
    string Title,
    string? RawInput,
    string? TargetUrl,
    string? Severity,
    bool RunCyberbro = true,
    bool RunPhishingInspection = true,
    bool LaunchDetonationChamber = false,
    NekoBrowserProfile BrowserProfile = NekoBrowserProfile.Firefox,
    int? ChamberTtlMinutes = null)
{
    /// <summary>
    /// How the system that sends this names it, such as the number of an alert. A second request of the same sender with the same
    /// one gets the case that is there, also days later.
    /// </summary>
    public string? ExternalId { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record LaunchChamberRequest(
    string CaseId,
    string? TargetUrl,
    string? SampleSha256,
    NekoBrowserProfile BrowserProfile = NekoBrowserProfile.Firefox,
    int? TtlMinutes = null);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record ConfirmChamberEndRequest(string? Reference = null);

public sealed record UnconfirmedChamber(
    string ChamberId, string CaseId, string Owner, string Provider, string Status,
    DateTimeOffset CreatedAtUtc, DateTimeOffset ExpiresAtUtc, DateTimeOffset? SinceUtc, int? EndFailures);

public sealed record UnconfirmedChambers(DateTimeOffset MeasuredAtUtc, IReadOnlyList<UnconfirmedChamber> Items);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record BurnChamberRequest(
    string? Reason);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record ExtendChamberRequest(int? Minutes = null);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record QuarantineChamberRequest(
    string? Reason = null,
    bool TerminateUpstreamSession = false);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record ReleaseChamberRequest(
    string? Reason = null);

public sealed record DefenderBlockOptionsResponse(
    int ExpiryDays,
    int MaxIndicators,
    IReadOnlyList<DefenderBlockOption> Indicators);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record DefenderBlockRequest(
    IReadOnlyList<string> Indicators,
    string Reason);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record DefenderUnblockRequest(
    IReadOnlyList<string> Indicators,
    string Reason);

/// <summary>One of the emails that the last search for the case has found.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record EmailCopyReference(
    string NetworkMessageId,
    string Recipient);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record DefenderEmailRequest(
    IReadOnlyList<EmailCopyReference> Copies,
    string Reason);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record InspectUrlRequest(
    string Url,
    string? CaseId = null);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record EnrichIocsRequest(
    string RawText,
    string? CaseId = null,
    IReadOnlyList<string>? Engines = null);

/// <param name="Content">Sent as Base64. Decoded while the request is read, because the text of a large file would take twice its size again.</param>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record AnalyzeSampleRequest(
    string FileName,
    [property: JsonPropertyName("contentBase64"), JsonConverter(typeof(Base64ContentConverter))] byte[] Content,
    string? CaseId = null,
    bool RunCyberbroHashLookup = true,
    bool RunPhishingInspection = true,
    string? Password = null)
{
    /// <summary>
    /// How the system that sends this names it, such as the number of an alert. A second request of the same sender with the same
    /// one gets the case that is there, also days later.
    /// </summary>
    public string? ExternalId { get; init; }
}

public sealed record AnalyzedSample(
    StaticArtifactAnalysisResult Result,
    string? CaseId,
    bool RunCyberbroHashLookup,
    bool RunPhishingInspection,
    string? ExternalId = null);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record SentinelEntityDto(
    string Kind,
    string Value,
    string? AdditionalData = null);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record SentinelIncidentWebhookPayload(
    string IncidentId,
    int? IncidentNumber,
    string Title,
    string? Description,
    string Severity,
    string? SubscriptionId,
    string? ResourceGroupName,
    string? WorkspaceName,
    IReadOnlyList<SentinelEntityDto?>? Entities,
    bool AutoLaunchDetonation = false,
    NekoBrowserProfile BrowserProfile = NekoBrowserProfile.Firefox,
    bool WriteBackToSentinel = true);

public sealed record SentinelWriteBackResult(
    bool Succeeded,
    bool CommentPosted,
    int ThreatIndicatorsPushed,
    string? Message,
    IReadOnlyList<string>? PublishedIndicators = null,
    int ThreatIndicatorsFailed = 0)
{
    /// <summary>What Sentinel calls those that it has just received, with their patterns.</summary>
    [JsonIgnore]
    public IReadOnlyDictionary<string, string>? IndicatorNames { get; init; }

    /// <summary>The names of those that Sentinel no longer has, because the case was closed as harmless.</summary>
    public IReadOnlyList<string>? WithdrawnIndicators { get; init; }
}

public sealed record SentinelIngestResponse(
    InvestigationCase Case,
    SentinelWriteBackResult? SentinelWriteBack)
{
    /// <summary>Why the chamber that the caller asked for was not started.</summary>
    public string? DetonationError { get; init; }

    /// <summary>The incident had arrived before, with all of these indicators, so this is its case and not a new one.</summary>
    public bool Existing { get; init; }

    /// <summary>Entities of the incident without a value, which nobody has checked.</summary>
    public int IgnoredEntityCount { get; init; }
}

public sealed record ChamberAccessTokenResponse(
    string ChamberId,
    string AccessUrl,
    string EphemeralToken,
    DateTimeOffset ExpiresAtUtc,
    string? CleanAccessUrl = null,
    string? RoomPassword = null);

/// <summary>An indicator of a case, and whether other systems hear of it as malicious.</summary>
/// <param name="HasEvidence">A check has found it malicious itself, and not only the email or incident that it is in.</param>
/// <param name="IsPublished">Whether it is in exports, in Sentinel after the next write-back, and on the block list once the case is confirmed.</param>
/// <param name="Refusal">Why it is never published, for example because it belongs to your organisation.</param>
public sealed record JudgedIndicator(IocType Type, string Value, string DefangedValue, bool HasEvidence, bool IsPublished, string? Refusal);

public sealed record JudgedIndicators(IReadOnlyList<JudgedIndicator> Indicators, int MaxMalicious);

public sealed record BlockListEntry(IocType Type, string Value, string CaseId, DateTimeOffset ConfirmedAtUtc);

/// <summary>What people have confirmed as malicious, the newest first and each once.</summary>
public sealed record BlockList(IReadOnlyList<BlockListEntry> Indicators, int Days)
{
    public bool Truncated { get; init; }
}

public sealed record AuditQueryResponse(
    IReadOnlyList<AuditEntry> Entries,
    int TotalReturned,
    AuditVerificationResult ChainHealth,
    long TotalMatching);

/// <param name="Search">Text that any field of an entry contains, whatever its case.</param>
/// <param name="From">The first moment that counts.</param>
/// <param name="Before">The first moment that no longer counts.</param>
/// <param name="IsExport">All matches at once, up to <see cref="MaxExport"/>.</param>
/// <param name="CaseId">Only what is about this case, including its chambers and files, and not what merely mentions it.</param>
/// <param name="Actor">Only what this person, key or service has done, and not what merely mentions them.</param>
public sealed record AuditQuery(string? Search = null, string? Outcome = null, int Limit = 100, DateTimeOffset? From = null, DateTimeOffset? Before = null, bool IsExport = false, string? CaseId = null, string? Actor = null)
{
    /// <summary>The same text with links as they were seen. The console shows them so that nobody can click on them.</summary>
    public string? RefangedSearch { get; init; }

    public bool ExcludeCaseReads { get; init; }

    public const int MaxExport = 50_000;
}

public sealed record HealthStatusResponse(
    string Service,
    string Version,
    string Runtime,
    bool IsNativeAot,
    string Status,
    int ActiveChambers,
    bool CyberbroConfigured,
    bool SamlEnabled,
    bool SentinelConfigured,
    DateTimeOffset TimestampUtc,
    string DetonationProvider = "KasmCE",
    bool DefenderEnabled = false,
    bool EmailRemovalEnabled = false);

public sealed record SamlStatusResponse(
    bool Enabled,
    string EntityId,
    string AcsUrl,
    string MetadataUrl,
    string? IdpEntityId,
    bool Authenticated,
    AuthenticatedPrincipal? Principal,
    bool DevBootstrapEnabled = false,
    IReadOnlyList<string>? Permissions = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? NekoFirewallWarning = null,
    int IdleMinutes = 0,
    int? RemainingSeconds = null);

public sealed record RbacRoleDefinition(
    string Role,
    string EntraAppRoleValue,
    string Description,
    IReadOnlyList<string> Permissions);

public sealed record RbacMeResponse(
    string Subject,
    string Email,
    string DisplayName,
    string AuthMethod,
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> Permissions,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? NekoFirewallWarning = null);

public sealed record RbacMatrixResponse(
    bool RequireMappedRole,
    string DefaultRole,
    string AppRolePrefix,
    IReadOnlyList<RbacRoleDefinition> Roles,
    IReadOnlyDictionary<string, string> GroupToRoleMap);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record DevLoginRequest(
    string Email,
    string? DisplayName,
    IReadOnlyList<string>? Roles);

public sealed record ErrorResponse(
    string Error,
    string Message,
    string? CorrelationId = null);

public sealed record SamlAssertionValidationResult(
    bool IsValid,
    string? Error,
    string? AssertionId,
    string? InResponseTo,
    string? NameId,
    string? DisplayName,
    string? Email,
    IReadOnlyList<string> RawGroups,
    IReadOnlyList<string> MappedRoles,
    DateTimeOffset? NotOnOrAfterUtc)
{
    public string? NameIdFormat { get; init; }

    public string? SessionIndex { get; init; }

    [JsonIgnore]
    public DateTimeOffset? IssuedAtUtc { get; init; }

    [JsonIgnore]
    public IReadOnlyList<string> SignInNames { get; init; } = [];

    /// <summary>What an administrator needs to know in addition to <see cref="Error"/>. Not for the person who signs in.</summary>
    public string? Detail { get; init; }
}

/// <summary>The identity provider says that these sessions have ended.</summary>
public sealed record SamlLogoutRequest(string Id, IReadOnlyList<string> SessionIndexes);

public sealed record SamlAuthnRequestResult(
    string RequestId,
    string RedirectUrl,
    string RawXml);

public sealed record EndSessionsRequest(string Person);

/// <param name="Ended">How many sessions the person had. None is no error: somebody else can have been faster.</param>
/// <param name="ChambersEnded">How many running or starting chambers of the person were confirmed destroyed to cut off open browser tabs.</param>
/// <param name="ChambersFailed">How many chambers could not be confirmed destroyed upstream yet; access is blocked and the reaper retries.</param>
/// <param name="ChambersNeedingManualCleanup">How many interrupted provisioning chambers had no upstream ID to destroy automatically and need a manual check in Kasm or Docker.</param>
/// <param name="ManualCleanupInstructions">Per-chamber manual cleanup hints when <see cref="ChambersNeedingManualCleanup"/> is non-zero.</param>
public sealed record EndSessionsResult(
    string Person,
    int Ended,
    int ChambersEnded = 0,
    int ChambersFailed = 0,
    int ChambersNeedingManualCleanup = 0,
    IReadOnlyList<string>? ManualCleanupInstructions = null)
{
    public IReadOnlyList<string> Unconfirmed { get; init; } = [];
}

public sealed record EmergencyUse(string EntryId, string Person, DateTimeOffset AtUtc, int Pending);

/// <summary>What an administrator wants to know about the service itself.</summary>
/// <param name="Warnings">What NineLives said about its settings when it started.</param>
/// <param name="Settings">The settings in force that people ask about, in words and without secrets.</param>
public sealed record SystemStatusResponse(
    string Version,
    string Commit,
    DateTimeOffset StartedAtUtc,
    IReadOnlyList<ConnectionState> Connections,
    IReadOnlyList<string> Warnings,
    StorageHealth Storage,
    IReadOnlyList<SystemSetting> Settings,
    IReadOnlyList<CaseSource> Sources,
    IReadOnlyList<SystemSetting>? Jobs = null,
    IReadOnlyList<SystemSetting>? Secrets = null)
{
    public DateTimeOffset MeasuredAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public EmergencyUse? EmergencyUse { get; init; }
    public bool AuditShippingEnabled { get; init; }
    public AuditBacklog? AuditBacklog { get; init; }
}

/// <summary>Something other than a person that can get in. No secrets.</summary>
/// <param name="LimitedTo">The only permissions that it has of its roles, or the only address that it opens. Empty when nothing limits it.</param>
/// <param name="LastUsedUtc">Since NineLives has started. Null when nobody has used it since then.</param>
public sealed record AccessKey(string Name, IReadOnlyList<string> Roles, IReadOnlyList<string> LimitedTo, DateTimeOffset? LastUsedUtc);

/// <summary>A playbook or script that brings cases in. When one stops, everything else only looks quiet.</summary>
/// <param name="Kind">What it brings, as in <see cref="InvestigationCase.Source"/>, because one key can serve several playbooks. Null when it has never brought anything.</param>
/// <param name="LastWeek">How many cases it has brought in the last seven days.</param>
/// <param name="IsQuiet">True when it has brought nothing for three days, but several cases in the two weeks before.</param>
public sealed record CaseSource(string Name, string? Kind, int LastWeek, DateTimeOffset? NewestUtc, bool IsQuiet);

public sealed record SystemSetting(string Name, string Value);

/// <param name="Reason">Goes into the ledger, for example the number of a request for erasure.</param>
public sealed record DeleteCaseRequest(string Reason);

/// <param name="Reason">Goes into the ledger (never copy sensitive personal text into the reason itself).</param>
public sealed record RedactPersonalDataRequest(string Reason);

using System.Text.Json.Serialization;

namespace NineLives.Core.Models;

[JsonConverter(typeof(JsonStringEnumConverter<CaseStatus>))]
public enum CaseStatus
{
    Open,
    InProgress,
    Closed
}

/// <summary>The same classifications Microsoft Sentinel uses when an incident is closed.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<CaseClassification>))]
public enum CaseClassification
{
    TruePositive,
    BenignPositive,
    FalsePositive,
    Undetermined
}

/// <summary>What an analyst concluded. The automated verdict is kept separately and never overwritten.</summary>
public sealed record CaseResolution(
    CaseClassification Classification,
    string Comment,
    string ClosedBy,
    DateTimeOffset ClosedAtUtc);

/// <summary>One entry in a case's timeline: a note, or a change with an optional explanation.</summary>
public sealed record CaseActivity(
    DateTimeOffset AtUtc,
    string Actor,
    string Summary,
    string? Comment = null);

/// <summary>
/// Changes to a case. Omitted fields stay as they are, and an empty <paramref name="AssignedTo"/> clears the assignee.
/// Closing requires a classification and a comment.
/// </summary>
/// <param name="ExpectedActivityCount">
/// How many timeline entries the caller has seen. When someone else has added one since, the change is refused, so
/// one analyst cannot unknowingly take or reopen a case that a colleague is working on.
/// </param>
public sealed record UpdateCaseRequest(
    CaseStatus? Status = null,
    string? AssignedTo = null,
    string? Severity = null,
    CaseClassification? Classification = null,
    string? Comment = null,
    int? ExpectedActivityCount = null);

/// <summary>Filters for the case queue. Null means any.</summary>
/// <param name="MostUrgentFirst">
/// Orders by unassigned, then risk, then severity, then age, so an untouched case does not sink below ones being worked.
/// Otherwise the most recently updated case comes first.
/// </param>
public sealed record CaseQuery(
    IReadOnlyList<CaseStatus>? Statuses = null,
    string? AssignedTo = null,
    bool Unassigned = false,
    ThreatVerdict? Verdict = null,
    string? Search = null,
    bool MostUrgentFirst = false,
    int Limit = 50,
    int Offset = 0);

/// <summary>What the queue shows of a case. The whole case can hold megabytes of input, indicators and evidence.</summary>
public sealed record CaseSummary(
    string CaseId,
    string Title,
    string Source,
    string? SentinelIncidentId,
    int? SentinelIncidentNumber,
    string Severity,
    CaseStatus Status,
    string? AssignedTo,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    ThreatVerdict Verdict,
    int RiskScore,
    int IndicatorCount);

/// <param name="Cases">One page.</param>
/// <param name="Total">Matches across all pages.</param>
/// <param name="VerdictCounts">Matches per verdict, ignoring the verdict filter so the other choices stay visible.</param>
public sealed record CaseQueueResponse(
    IReadOnlyList<CaseSummary> Cases,
    long Total,
    IReadOnlyDictionary<string, long> VerdictCounts);

/// <summary>Who performed an action, as recorded in the audit ledger.</summary>
public sealed record AuditActor(string Name, string Role, string AuthMethod, string SourceIp)
{
    private const string SystemPrefix = "system:";

    [JsonIgnore]
    public bool IsSystem => Name.StartsWith(SystemPrefix, StringComparison.Ordinal);

    /// <summary>A background task of NineLives itself rather than a person or an API client.</summary>
    public static AuditActor System(string component) => new(SystemPrefix + component, "System", "Internal", "127.0.0.1");

    public static AuditActor From(AuthenticatedPrincipal principal, string? sourceIp) => new(
        string.IsNullOrWhiteSpace(principal.Email) ? principal.Subject : principal.Email,
        principal.PrimaryRole,
        principal.AuthMethod,
        string.IsNullOrWhiteSpace(sourceIp) ? "unknown" : sourceIp.Trim());
}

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

/// <summary>Somebody who has reported an email. The name is what the report says, and no proof.</summary>
/// <param name="Text">What they wrote with it.</param>
public sealed record CaseReport(DateTimeOffset ReportedAtUtc, string Reporter, string? Text = null);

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
    int Offset = 0)
{
    /// <summary>Only cases that were closed as this.</summary>
    public CaseClassification? Classification { get; init; }

    /// <summary>Only cases with exactly this title.</summary>
    public string? Title { get; init; }

    /// <summary>Only cases that something happened to since then, for whoever takes over the shift.</summary>
    public DateTimeOffset? ChangedSince { get; init; }
}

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
    int IndicatorCount)
{
    /// <summary>What a closed case turned out to be.</summary>
    public CaseClassification? Classification { get; init; }

    /// <summary>How many people have reported the email, when there are several.</summary>
    public int? ReportCount { get; init; }

    /// <summary>The newest note of a person, shortened.</summary>
    public string? LastNote { get; init; }

    /// <summary>The indicator that the search found, exactly or as a part of it.</summary>
    public string? MatchedIndicator { get; init; }

    /// <summary>The name of a file in the case that the search found.</summary>
    public string? MatchedFile { get; init; }
}

/// <param name="Cases">One page.</param>
/// <param name="Total">Matches across all pages.</param>
/// <param name="VerdictCounts">Matches per verdict, ignoring the verdict filter so the other choices stay visible.</param>
public sealed record CaseQueueResponse(
    IReadOnlyList<CaseSummary> Cases,
    long Total,
    IReadOnlyDictionary<string, long> VerdictCounts)
{
    /// <summary>Cases that the search would find without the other filters. An indicator can be in one that is closed.</summary>
    public long MatchesElsewhere { get; init; }
}

/// <param name="Cases">Those with the same file first, then those that share the most.</param>
/// <param name="Total">How many there are, also when only some of them are listed.</param>
public sealed record RelatedCases(IReadOnlyList<RelatedCase> Cases, int Total);

/// <summary>Another case with the same file, or with an indicator that says something.</summary>
/// <param name="SharedFiles">What the first few of the same files are called in the other case.</param>
/// <param name="SharedIndicators">The first few of the other indicators, without the hashes of those files.</param>
/// <param name="SharedCount">How many of both there are.</param>
public sealed record RelatedCase(
    string CaseId,
    string Title,
    CaseStatus Status,
    CaseClassification? Classification,
    ThreatVerdict Verdict,
    DateTimeOffset UpdatedAtUtc,
    IReadOnlyList<string> SharedFiles,
    IReadOnlyList<string> SharedIndicators,
    int SharedCount);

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

using System.Text.Json.Serialization;
using NineLives.Core.Services;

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
    DateTimeOffset ClosedAtUtc)
{
    /// <summary>
    /// The automated verdict that the analyst had before them. Evidence can still be added to a closed case, and then its
    /// verdict changes. Null for cases that were closed before this was recorded.
    /// </summary>
    public ThreatVerdict? Verdict { get; init; }

    public int? RiskScore { get; init; }

    public bool RiskScoreAvailable => RiskScores.Available(RiskScore, Verdict);

    /// <summary>
    /// The indicators that are published for a true positive, and no others: those that somebody has named when they closed the
    /// case, or those that the checks had found by then. Evidence that comes later must not get in under their decision.
    /// Null for cases that were closed before this was recorded, and for every other classification.
    /// </summary>
    public IReadOnlyList<string>? MaliciousIndicators { get; init; }

    /// <summary>True when nobody has named the indicators, so that they are what the checks had found.</summary>
    public bool? AreIndicatorsFromChecks { get; init; }

    [JsonIgnore]
    public bool HasNamedIndicators => Classification == CaseClassification.TruePositive && MaliciousIndicators is not null && AreIndicatorsFromChecks is not true;

    /// <summary>A script can close cases as well, but what it says is not the judgement of a person.</summary>
    [JsonIgnore]
    public bool IsByAPerson => !Automation.IsName(ClosedBy);
}

/// <summary>One entry in a case's timeline: a note, or a change with an optional explanation.</summary>
public sealed record CaseActivity(
    DateTimeOffset AtUtc,
    string Actor,
    string Summary,
    string? Comment = null)
{
    private static readonly string[] ChamberVerbs = ["Started ", "Opened ", "Quarantined ", "Released ", "Burned ", "Verified "];

    /// <summary>Somebody did something with an isolated browser of the case, which changes nothing in the case itself.</summary>
    [JsonIgnore]
    public bool IsAboutChamber => Summary == ChamberNotStarted || (Summary.Contains(" an isolated ", StringComparison.Ordinal) && Array.Exists(ChamberVerbs, verb => Summary.StartsWith(verb, StringComparison.Ordinal)));

    public const string ChamberNotStarted = "The isolated browser was not started";

    /// <summary>Shared shift-handover note attached via bulk queue assignment; distinct from an individual investigation note.</summary>
    public const string HandoverNoteSummary = "Added a handover note";
}

/// <summary>
/// Changes to a case. Omitted fields stay as they are, and an empty <paramref name="AssignedTo"/> clears the assignee.
/// Closing requires a classification and a comment.
/// </summary>
/// <param name="ExpectedActivityCount">
/// How many timeline entries the caller has seen. When someone else has added one since, the change is refused, so
/// one analyst cannot unknowingly take or reopen a case that a colleague is working on.
/// </param>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record UpdateCaseRequest(
    CaseStatus? Status = null,
    string? AssignedTo = null,
    string? Severity = null,
    CaseClassification? Classification = null,
    string? Comment = null,
    int? ExpectedActivityCount = null)
{
    /// <summary>True after somebody has answered whoever reported the email, and false to take that back.</summary>
    public bool? IsReporterAnswered { get; init; }

    /// <summary>
    /// Only when closing as a true positive: which indicators of the case are malicious. An empty list means none. Without it,
    /// those with evidence of their own count.
    /// </summary>
    public IReadOnlyList<string>? MaliciousIndicators { get; init; }
}

/// <summary>Filters for the case queue. Null means any.</summary>
/// <param name="MostUrgentFirst">
/// Orders by unassigned, then a severity that a person has chosen, where an incident of Sentinel with a high one counts as well, then risk, then whether the reporter waits for an answer, then severity, then age, so an untouched case does not sink below ones being worked.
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

    /// <summary>
    /// In the order in which they were created. A new case is always at the end, and a change does not move one, so that
    /// somebody who reads page by page misses none.
    /// </summary>
    public bool OldestFirst { get; init; }

    /// <summary>
    /// In the order in which they were last changed. Each change has a time of its own, so whoever asks for what comes after
    /// the last one misses none: a case that changes meanwhile comes again at the end.
    /// </summary>
    public bool OldestChangeFirst { get; init; }

    /// <summary>Only cases whose last change is later than this.</summary>
    public DateTimeOffset? ChangedAfter { get; init; }

    /// <summary>
    /// Optional tie-breaker case ID paired with <see cref="ChangedAfter"/> so pagination by <c>sort=changed</c>
    /// never skips cases that share the exact same <c>updatedAtUtc</c> timestamp at a page boundary.
    /// </summary>
    public string? ChangedAfterId { get; init; }

    /// <summary>
    /// Only cases that Teams has to hear of, those with the words of a colleague first: they come from a playbook, are checked,
    /// and have at least this verdict or something that a confirmed colleague has written. Without those that a message was
    /// about, unless their verdict has become worse since.
    /// </summary>
    public ThreatVerdict? UntoldFrom { get; init; }

    /// <summary>Created at this moment or later (inclusive), matching <see cref="ClosedFrom"/> and period reports.</summary>
    public DateTimeOffset? CreatedFrom { get; init; }

    public DateTimeOffset? CreatedAfter { get; init; }

    public DateTimeOffset? CreatedBefore { get; init; }

    /// <summary>Closed for the first time at this moment or later. A case that was corrected afterwards does not count again.</summary>
    public DateTimeOffset? ClosedFrom { get; init; }

    public DateTimeOffset? ClosedBefore { get; init; }

    /// <summary>
    /// Of the reports with the same subject only the most urgent one, and next to it those in which somebody has written
    /// something and waits for an answer: up to three confirmed colleagues, and one other sender. A wave of one email would
    /// otherwise push everything else off a short list.
    /// </summary>
    public bool OnePerEmail { get; init; }

    /// <summary>
    /// Groups identical, untouched (or jointly handed-over) open reports of one email campaign into a single queue row while
    /// keeping differing reports, unanswered reporter messages, and individually worked cases as separate standout rows.
    /// </summary>
    public bool GroupCampaigns { get; init; }

    /// <summary>
    /// Only cases judged <see cref="ThreatVerdict.Benign"/> that contain a calendar invitation (<c>.ics</c>) with extracted
    /// URLs and no recorded link inspections (such as invitations analysed before v1.2.4).
    /// </summary>
    public bool NeedsCalendarLinkRecheck { get; init; }

    /// <summary>
    /// Shift-handover follow-up filter: <c>"reply"</c> for closed reported-email cases whose reporter has not yet been
    /// answered, or <c>"removal"</c> for cases with an incomplete or failed Defender mailbox email removal.
    /// </summary>
    public string? NeedsFollowUp { get; init; }

    /// <summary>All matches at once, up to <see cref="MaxExport"/>, and without what only the queue shows.</summary>
    public bool IsExport { get; init; }

    public const int MaxExport = 50_000;

    public const int MaxPage = 200;

    public const int MaxHours = 24 * 366;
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
    /// <summary>When the automated checks had finished. Until then, the verdict is Unknown because nobody knows yet.</summary>
    public DateTimeOffset? TriagedAtUtc { get; init; }

    /// <summary>How the system that has sent the case names it.</summary>
    public string? ExternalId { get; init; }

    /// <summary>What a closed case turned out to be.</summary>
    public CaseClassification? Classification { get; init; }

    public DateTimeOffset? ClosedAtUtc { get; init; }

    public string? ClosedBy { get; init; }

    public bool RiskScoreAvailable => RiskScores.Available(RiskScore, Verdict);

    /// <summary>The verdict changes when somebody adds evidence to a closed case.</summary>
    public ThreatVerdict? VerdictWhenClosed { get; init; }

    /// <summary>What to send as <c>expectedActivityCount</c>, so that nothing is changed that has changed.</summary>
    public int ActivityCount { get; init; }

    /// <summary>When a person first did something with the case.</summary>
    public DateTimeOffset? FirstLookUtc { get; init; }

    /// <summary>True when a colleague has written something with the report and the email is not harmless.</summary>
    public bool HasWordsOfColleague => ReporterMessage is not null && IsReporterConfirmed is true && Verdict != ThreatVerdict.Benign;

    /// <summary>The first decision. It differs from the current one when somebody has opened the case again.</summary>
    public DateTimeOffset? FirstClosedAtUtc { get; init; }

    public string? FirstClosedBy { get; init; }

    public CaseClassification? FirstClassification { get; init; }

    public int? ReopenCount { get; init; }

    public bool? IsSeverityChosen { get; init; }

    /// <summary>The rules that matched in files and emails, each with its number and name, only in an export. A comma separates them.</summary>
    public string? Rules { get; init; }

    /// <summary>How many open cases have the title of this reported email, when there are several.</summary>
    public int? OpenReportCount { get; init; }

    /// <summary>How many identical reports of the same campaign this queue row represents when <see cref="CaseQuery.GroupCampaigns"/> is true (null when 1).</summary>
    public int? CampaignCount { get; init; }

    /// <summary>Individual reports grouped under this queue row (up to 200), including the representative row itself, so they can be assigned or closed together.</summary>
    public IReadOnlyList<CampaignMember>? GroupedCases { get; init; }

    /// <summary>True when at least one other open report with the same title has a different <see cref="InvestigationCase.CampaignKey"/>.</summary>
    public bool? HasDifferingReport { get; init; }

    /// <summary>The newest note of a person, shortened.</summary>
    public string? LastNote { get; init; }

    /// <summary>Who has reported the email, as the report says.</summary>
    public string? ReportedBy { get; init; }

    /// <summary>False when anybody can have sent the report with that name. Null when nobody has reported it.</summary>
    public bool? IsReporterConfirmed { get; init; }

    /// <summary>What they have written with it, shortened. Somebody can have entered a password.</summary>
    public string? ReporterMessage { get; init; }

    /// <summary>When somebody has answered them last.</summary>
    public DateTimeOffset? ReporterAnsweredAtUtc { get; init; }

    /// <summary>The indicator, or the sender or recipients of an email, that the search found, exactly or as a part of it.</summary>
    public string? MatchedIndicator { get; init; }

    /// <summary>The name of a file in the case that the search found.</summary>
    public string? MatchedFile { get; init; }

    /// <summary>True when the search found something that a person has written: a note, a conclusion, or a message with a report.</summary>
    public bool? IsMatchedInNote { get; init; }
}

/// <summary>One identical report inside a grouped campaign row of the queue.</summary>
public sealed record CampaignMember(
    string CaseId,
    string? ReportedBy,
    bool? IsReporterConfirmed,
    string? AssignedTo,
    int ActivityCount,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? ReporterAnsweredAtUtc);

/// <param name="Cases">One page.</param>
/// <param name="Total">Matches across all pages (individual cases).</param>
/// <param name="VerdictCounts">Matches per verdict, ignoring the verdict filter so the other choices stay visible.</param>
public sealed record CaseQueueResponse(
    IReadOnlyList<CaseSummary> Cases,
    long Total,
    IReadOnlyDictionary<string, long> VerdictCounts)
{
    /// <summary>Cases that the search would find without the other filters. An indicator can be in one that is closed.</summary>
    public long MatchesElsewhere { get; init; }

    /// <summary>Total number of queue rows when <see cref="CaseQuery.GroupCampaigns"/> collapses identical campaign reports.</summary>
    public long? GroupedTotal { get; init; }

    /// <summary>Number of stored <see cref="ThreatVerdict.Benign"/> calendar invitations (<c>.ics</c>) with unvisited links (e.g. from before v1.2.4).</summary>
    public long UncheckedCalendarInvites { get; init; }
}

/// <summary>Who has how many active cases, for whoever has to share them out.</summary>
/// <param name="Person">Null for the cases that nobody has.</param>
/// <param name="NotStarted">Those with the status Open, of all of them.</param>
/// <param name="OverADay">Those that came in more than 24 hours ago.</param>
public sealed record CaseWorkload(string? Person, int Active, int NotStarted, int OverADay, DateTimeOffset OldestCreatedAtUtc);

/// <summary>What somebody else has done in a case that concerns the person who asks.</summary>
public sealed record CaseChange(string CaseId, string Title, string Actor, string Summary, DateTimeOffset AtUtc)
{
    /// <summary>
    /// The latest change that this person should know of, or null. In their own case, that is everything. Otherwise it is that
    /// somebody has taken the case from them, or has decided again after they had closed it. Whatever happened before they
    /// did something themselves is known to them.
    /// </summary>
    public static CaseChange? For(string person, string caseId, string title, string? assignedTo, IReadOnlyList<CaseActivity> activity)
    {
        const string closed = "Closed as ";
        ArgumentNullException.ThrowIfNull(activity);
        bool IsPerson(string? name) => string.Equals(name, person, StringComparison.OrdinalIgnoreCase);
        bool GivesTo(CaseActivity entry) => entry.Summary.Equals($"Assigned to {person}", StringComparison.OrdinalIgnoreCase);
        static bool IsNewHarmfulEvidence(string summary) =>
            ((summary.StartsWith("Re-checked ", StringComparison.Ordinal) ||
              summary.StartsWith("Inspected ", StringComparison.Ordinal) ||
              summary.StartsWith("Looked up ", StringComparison.Ordinal)) &&
             (summary.EndsWith(": Malicious", StringComparison.Ordinal) ||
              summary.EndsWith(": Suspicious", StringComparison.Ordinal))) ||
            summary == "Case verdict raised to Malicious" ||
            summary == "Case verdict raised to Suspicious";

        static bool IsAutomatedCheck(string summary) =>
            summary.StartsWith("Inspected ", StringComparison.Ordinal) ||
            summary.StartsWith("Looked up ", StringComparison.Ordinal) ||
            summary.StartsWith("Re-checked ", StringComparison.Ordinal) ||
            summary.StartsWith("Case verdict raised to ", StringComparison.Ordinal);

        var (isTheirs, hasDecided, hadIt) = (IsPerson(assignedTo), false, false);
        CaseActivity? news = null;
        foreach (var entry in activity)
        {
            var isDecision = entry.Summary.StartsWith(closed, StringComparison.Ordinal);
            var givesAway = !GivesTo(entry) && (entry.Summary.StartsWith("Assigned to ", StringComparison.Ordinal) || entry.Summary == "Cleared the assignee");
            if (IsPerson(entry.Actor))
            {
                // Keep an unread harmful re-check/escalation alert across the analyst's own automated checks
                // until they take a deliberate action (decision, reopen, assignment, or note).
                var keepHarmfulAlert = hasDecided && news is not null && IsNewHarmfulEvidence(news.Summary) && IsAutomatedCheck(entry.Summary);
                if (!keepHarmfulAlert)
                {
                    // Whoever has given a case away themselves does not have to know where it goes
                    news = null;
                }

                hasDecided |= isDecision;
                hadIt = (hadIt || GivesTo(entry)) && !givesAway;
                continue;
            }

            if (news is { IsAboutChamber: false } && entry.IsAboutChamber)
            {
                // A browser that was opened and burned must not hide what somebody has written before
                continue;
            }

            var isLoss = hadIt && givesAway;
            var isNewHarmfulEvidence = IsNewHarmfulEvidence(entry.Summary);
            if (isTheirs || isLoss || (hasDecided && (isDecision || entry.Summary == "Reopened the case" || isNewHarmfulEvidence)))
            {
                news = entry;
            }

            hadIt = (hadIt || GivesTo(entry)) && !isLoss;
        }

        return news is null ? null : new CaseChange(caseId, title, news.Actor, news.Summary, news.AtUtc);
    }
}

/// <param name="Cases">Those with the same file first, then those with the same email, then those that share the most.</param>
/// <param name="Total">How many there are, also when only some of them are listed.</param>
public sealed record RelatedCases(IReadOnlyList<RelatedCase> Cases, int Total);

/// <summary>Another case with the same file or email, or with an indicator that says something.</summary>
/// <param name="SharedFiles">What the first few of the same files are called in the other case.</param>
/// <param name="SharedIndicators">The first few of the other indicators, without the hashes of those files.</param>
/// <param name="SharedCount">How many of both there are.</param>
/// <param name="HasSameEmail">Whether an email of the same sender with the same subject is in it. Each copy can have a link and a file of its own.</param>
/// <param name="SamePages">The first few links to the same page with other parameters, which can be different for each reader. They do not count as shared.</param>
/// <param name="Finding">What was found when it was closed.</param>
public sealed record RelatedCase(
    string CaseId,
    string Title,
    CaseStatus Status,
    CaseClassification? Classification,
    ThreatVerdict Verdict,
    DateTimeOffset UpdatedAtUtc,
    IReadOnlyList<string> SharedFiles,
    IReadOnlyList<string> SharedIndicators,
    int SharedCount,
    bool HasSameEmail,
    IReadOnlyList<string> SamePages,
    string? Finding)
{
    /// <summary>
    /// Whether everything that the first case is about is in this one, too. Only then does a harmless decision say something
    /// about the first case, because anybody can copy a link or a file from a harmless email into a bad one.
    /// </summary>
    public bool HasSameEvidence { get; init; }
}

/// <param name="Cases">Those with the same email on which nobody has worked yet.</param>
/// <param name="Others">How many more open cases have the same title. Something is different, somebody works on it or has written something with the report.</param>
public sealed record SameEmailCases(IReadOnlyList<SameEmailCase> Cases, int Others, int MoreIdentical = 0);

/// <param name="Reporter">What the report says about its sender, which is no proof.</param>
/// <param name="ActivityCount">What to send as <c>expectedActivityCount</c>, so that nothing is closed that has changed.</param>
public sealed record SameEmailCase(string CaseId, string? Reporter, ThreatVerdict Verdict, CaseStatus Status, string? AssignedTo, DateTimeOffset CreatedAtUtc, int ActivityCount);

/// <summary>Individual reply draft for one reporter of a campaign, keeping each reporter's own case ID, verification state and answer status.</summary>
public sealed record CampaignReporterReply(
    string CaseId,
    string? Reporter,
    bool? IsReporterConfirmed,
    CaseStatus Status,
    CaseClassification? Classification,
    ReporterReply Reply,
    int ActivityCount);

public sealed record CampaignRepliesResponse(
    IReadOnlyList<CampaignReporterReply> Reporters,
    int Total,
    int UnansweredTotal = 0,
    CaseClassification? ParentClassification = null);

/// <summary>Gives cases of the queue to somebody, optionally with one shared handover note. Whoever does that has not looked at them.</summary>
/// <param name="AssignedTo">Empty for nobody.</param>
/// <param name="Comment">Optional handover note recorded on each assigned case.</param>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record AssignCasesRequest(string? AssignedTo, IReadOnlyList<CaseOwner?> Cases, string? Comment = null);

/// <param name="AssignedTo">Who had the case in the list. One that somebody has taken since then stays with them.</param>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record CaseOwner(string CaseId, string? AssignedTo = null);

/// <param name="Left">Those that are as they were, because somebody has taken, closed or deleted them.</param>
public sealed record AssignedCases(IReadOnlyList<string> Assigned, IReadOnlyList<string> Left);

/// <summary>Closes several cases with the same finding: other reports of the same email, or cases that somebody has selected in the queue.</summary>
/// <param name="Cases">Those that the analyst has seen in the list, each with the activity count that it had there.</param>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record CloseCasesRequest(CaseClassification? Classification, string Comment, IReadOnlyList<SeenCase?> Cases);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record SeenCase(string CaseId, int ActivityCount);

/// <param name="Left">Those that are still open, because somebody has changed them or they do not look the same any more.</param>
/// <param name="AlreadyClosed">Those that somebody else has closed, or the same person with a request whose answer got lost.</param>
public sealed record ClosedCases(IReadOnlyList<string> Closed, IReadOnlyList<string> Left, IReadOnlyList<string> AlreadyClosed);

/// <summary>Who performed an action, as recorded in the audit ledger.</summary>
public sealed record AuditActor(string Name, string Role, string AuthMethod, string SourceIp)
{
    public const string SystemPrefix = "system:";

    [JsonIgnore]
    public bool IsSystem => Name.StartsWith(SystemPrefix, StringComparison.Ordinal);

    /// <summary>A background task of NineLives itself rather than a person or an API client.</summary>
    public static AuditActor System(string component) => new(SystemPrefix + component, "System", "Internal", "127.0.0.1");

    // Only the launch path needs to recheck the requesting session after awaiting the provider.
    [JsonIgnore]
    public AuthenticatedPrincipal? LaunchSession { get; init; }

    public static AuditActor ForLaunch(AuthenticatedPrincipal principal, string? sourceIp) =>
        From(principal, sourceIp) with { LaunchSession = principal.AuthMethod is "SAML2" or "DevBootstrap" ? principal : null };

    public static AuditActor From(AuthenticatedPrincipal principal, string? sourceIp) => new(
        string.IsNullOrWhiteSpace(principal.Email) ? principal.Subject : principal.Email,
        principal.RoleNames,
        principal.AuthMethod,
        string.IsNullOrWhiteSpace(sourceIp) ? "unknown" : sourceIp.Trim());
}

/// <summary>What the ledger is told about an action. It adds the number, the time and the hashes itself.</summary>
public sealed record LedgerEntry(
    AuditActor Actor,
    string Action,
    string ResourceType,
    string ResourceId,
    string Outcome,
    Dictionary<string, string> Details)
{
    // Reads deliberately omit roles, network address, authentication method and all case contents.
    public static LedgerEntry CaseRead(AuthenticatedPrincipal reader, string ids, string resource = "InvestigationCase", string outcome = "Success")
    {
        var account = string.IsNullOrWhiteSpace(reader.Email) ? reader.Subject : reader.Email;
        return new(new AuditActor(account, "", "", ""), "case.read", resource, ids, outcome, new());
    }
}

using NineLives.Core.Models;

namespace NineLives.Core.Interfaces;

public interface IIocExtractor
{
    /// <param name="isProgramCode">Leaves out names such as "shell.run" that only look like domains.</param>
    /// <param name="isMessage">Also takes "www.example.com" and "example.com/path" for links, as mail and chat programs do.</param>
    IReadOnlyList<ExtractedIoc> Extract(string? rawText, bool isProgramCode = false, bool isMessage = false);

    /// <summary>Returns a link that somebody has typed or copied, in its usual form and with a protocol.</summary>
    string CompleteLink(string link);

    string Defang(string indicator);
    string Refang(string indicator);
}

public interface ISsrfGuard
{
    Task<SsrfValidationResult> ValidateUrlAsync(string url, CancellationToken ct = default);
    bool IsBlockedIpAddress(System.Net.IPAddress address);
    bool IsAllowedWebPort(int port) => port is 80 or 443 or 8080 or 8443;
}

public interface IIndicatorPolicy
{
    /// <summary>
    /// Returns why an indicator must not be blocked, published or exported, or null when it is safe to act on.
    /// </summary>
    string? GetRefusal(ExtractedIoc ioc);

    /// <summary>
    /// The indicators of a case that may be presented to other systems as malicious. Each needs its own evidence: a
    /// malicious email also contains the genuine links of the brand it imitates.
    /// </summary>
    IReadOnlyList<ExtractedIoc> SelectPublishable(InvestigationCase investigationCase);

    /// <summary>Those that a check has found malicious themselves, whatever anybody has decided. A person starts with these.</summary>
    IReadOnlyList<ExtractedIoc> SelectByEvidence(InvestigationCase investigationCase);

    /// <summary>True for the sites of the organisation and for the portal, which everybody there uses.</summary>
    bool IsProtectedHost(string host);
}

public interface IPhishingInspector
{
    Task<PhishingInspectionResult> InspectAsync(string url, CancellationToken ct = default);
}

public interface IStaticArtifactAnalyzer
{
    StaticArtifactAnalysisResult Analyze(string fileName, ReadOnlySpan<byte> content);

    /// <summary>Waits until there is enough memory for another analysis. Whoever serves requests uses this one.</summary>
    /// <param name="password">For a protected file. It does not show up in the result.</param>
    Task<StaticArtifactAnalysisResult> AnalyzeInTurnAsync(string fileName, byte[] content, CancellationToken ct = default, string? password = null);
}

public interface IAuditHashChain
{
    string GenesisHash { get; }
    string ComputeEntryHash(
        long sequenceId,
        string entryId,
        DateTimeOffset timestampUtc,
        string actor,
        string actorRole,
        string authMethod,
        string sourceIp,
        string action,
        string resourceType,
        string resourceId,
        string outcome,
        string detailsJson,
        string previousHash);
    /// <summary>Verifies entries that follow <paramref name="after"/>, or the start of the chain when it is null.</summary>
    AuditVerificationResult VerifyChain(IReadOnlyList<AuditEntry> orderedEntries, AuditChainPosition? after = null);
    /// <summary>Whether the hash of the entry fits its fields. It says nothing about the entries around it.</summary>
    bool IsUnchanged(AuditEntry entry);
    string FormatAsCef(AuditEntry entry);
}

public interface IAuditAndCaseStore
{
    Task InitializeAsync(CancellationToken ct = default);

    Task<UnconfirmedChambers> UnconfirmedChambersAsync(CancellationToken ct);
    Task<bool> ConfirmChamberEndAsync(string chamberId, string reference, AuditActor actor);
    Task<HashSet<string>> WorkspacesToEndAsync(CancellationToken ct);
    Task<bool> IsRoleCleanupPendingAsync(string chamberId, CancellationToken ct);
    Task<EmergencyUse?> PendingEmergencyUseAsync(CancellationToken ct);

    Task<AuditEntry> AppendAuditAsync(
        string actor,
        string actorRole,
        string authMethod,
        string sourceIp,
        string action,
        string resourceType,
        string resourceId,
        string outcome,
        string detailsJson,
        CancellationToken ct = default);

    Task<AuditEntry> AppendAuditAsync(LedgerEntry entry);

    Task<IReadOnlyList<AuditEntry>> GetAuditEntriesAsync(int limit = 100, long? afterSequenceId = null, CancellationToken ct = default);

    /// <summary>Finds the newest matching entries in the whole ledger, and counts all that match.</summary>
    Task<(IReadOnlyList<AuditEntry> Entries, long TotalMatching)> SearchAuditAsync(AuditQuery query, CancellationToken ct = default);

    /// <summary>Re-reads and verifies every entry.</summary>
    Task<AuditVerificationResult> VerifyAuditChainAsync(CancellationToken ct = default);

    /// <summary>
    /// Returns the last verification when it is younger than <paramref name="maxAge"/>. Otherwise verifies the entries
    /// added since, and everything again every 15 minutes, so the cost does not grow with the age of the ledger.
    /// Concurrent callers share one verification.
    /// </summary>
    Task<AuditVerificationResult> GetRecentAuditVerificationAsync(TimeSpan maxAge, CancellationToken ct = default);

    /// <summary>When each of these, by the name that it has in <see cref="InvestigationCase.CreatedBy"/>, has last brought a case in, for each kind of case.</summary>
    Task<IReadOnlyList<CaseSource>> GetCaseSourcesAsync(IReadOnlyList<string> names, DateTimeOffset now, CancellationToken ct = default);

    Task<StoreStatistics> GetStatisticsAsync(CancellationToken ct = default);

    /// <summary>The active cases of each person, most first, and those that nobody has.</summary>
    Task<IReadOnlyList<CaseWorkload>> GetWorkloadAsync(CancellationToken ct = default);

    /// <summary>
    /// Tries to write something, because a full disk leaves everything readable. The answer can be as old as
    /// <paramref name="maxAge"/>.
    /// </summary>
    Task<StorageHealth> GetStorageHealthAsync(TimeSpan maxAge, CancellationToken ct = default);

    /// <summary>Null if the local ledger and cursor cannot be reconciled.</summary>
    Task<AuditBacklog?> GetAuditBacklogAsync(CancellationToken ct = default);

    /// <summary>The last audit entry that Sentinel has accepted, or zero.</summary>
    Task<long> GetAuditShippingPositionAsync(CancellationToken ct = default);
    Task SetAuditShippingPositionAsync(long sequenceId, CancellationToken ct = default);

    /// <summary>
    /// Why the newest entries of the ledger seem to be missing, or the whole ledger seems to be another one, or null. The file
    /// for log collectors did not fit when NineLives started, which no check of the chain can notice.
    /// </summary>
    string? MissingEntries { get; }

    Task SaveCaseAsync(InvestigationCase investigationCase, CancellationToken ct = default);

    /// <summary>
    /// Stores a new case together with its entry in the ledger, so that a crash cannot leave one without the other. Returns it
    /// with the time of its creation, which is always later than that of the case before. When the same sender has a case with
    /// the same external ID, it returns that one and stores nothing.
    /// </summary>
    Task<InvestigationCase> CreateCaseAsync(InvestigationCase investigationCase, LedgerEntry entry, CancellationToken ct = default);

    /// <summary>The case that this sender has created with its own name for it, if there is one.</summary>
    /// <param name="fileSha256">For an upload, the file. Whoever sends an email chooses its Message-ID, and must not get the verdict of another one with it.</param>
    Task<InvestigationCase?> FindByExternalIdAsync(string createdBy, string externalId, string? fileSha256, CancellationToken ct = default);
    Task<InvestigationCase?> GetCaseAsync(string caseId, CancellationToken ct = default);

    /// <summary>All cases that can have an active block of the indicator in Defender. Their blocks have to be looked at, because the case of letters is ignored here. Two links that differ only behind a "#" are one block.</summary>
    Task<IReadOnlyList<string>> FindCasesWithBlockAsync(string indicator, DateTimeOffset now, CancellationToken ct = default);

    /// <summary>Confirmed, still-removed email copies matching any of <paramref name="copies"/> in cases other than <paramref name="excludeCaseId"/>.</summary>
    Task<IReadOnlyList<RemovedEmailRecord>> FindRemovedEmailsInOtherCasesAsync(string excludeCaseId, IReadOnlyList<EmailCopyReference> copies, CancellationToken ct = default);

    /// <summary>Deletes closed cases that nobody has changed since then, with their chambers, and records which ones. Returns how many it was.</summary>
    Task<int> DeleteClosedCasesAsync(DateTimeOffset unchangedSince, int limit, CancellationToken ct = default);

    /// <summary>
    /// Deletes one case with its ended chambers, and records it. What earlier changes have left in the free space of the file
    /// is removed at the next start. Answers false when there is no such case.
    /// </summary>
    /// <exception cref="InvalidOperationException">Something of the case still has an effect outside. The message says what.</exception>
    Task<bool> DeleteCaseAsync(string caseId, string reason, AuditActor actor);

    /// <summary>
    /// Applies a change to the stored case and returns the result, or null when the case does not exist. Reading and
    /// writing are one transaction, so simultaneous changes to a case are all kept. <paramref name="change"/> must not block.
    /// </summary>
    Task<InvestigationCase?> UpdateCaseAsync(
        string caseId,
        Func<InvestigationCase, InvestigationCase> change,
        CancellationToken ct = default);

    /// <summary>Like the other one, and writes the entry for the ledger in the same transaction.</summary>
    /// <param name="describe">Gets the changed case. When it returns null, there was nothing to change, and nothing is stored.</param>
    Task<InvestigationCase?> UpdateCaseAsync(
        string caseId,
        Func<InvestigationCase, InvestigationCase> change,
        Func<InvestigationCase, LedgerEntry?> describe,
        CancellationToken ct = default);

    /// <summary>
    /// Like <see cref="UpdateCaseAsync(string, Func{InvestigationCase, InvestigationCase}, Func{InvestigationCase, LedgerEntry?}, CancellationToken)"/>,
    /// but overwrites freed SQLite pages with zeros, truncates the WAL and schedules free-space cleanup on next start so removed
    /// personal data does not linger on disk.
    /// </summary>
    Task<InvestigationCase?> UpdateCaseSecurelyAsync(
        string caseId,
        Func<InvestigationCase, InvestigationCase> change,
        Func<InvestigationCase, LedgerEntry?> describe,
        CancellationToken ct = default);

    /// <summary>Counts stored <see cref="ThreatVerdict.Benign"/> calendar invitations (<c>.ics</c>) with extracted URLs and no recorded link inspections.</summary>
    Task<long> CountUncheckedCalendarInvitesAsync(CancellationToken ct = default);

    /// <summary>The cases that were created for an incident since then, the newest first. One incident can have several alerts.</summary>
    Task<IReadOnlyList<InvestigationCase>> FindRecentCasesByIncidentAsync(string incidentId, DateTimeOffset sinceUtc, CancellationToken ct = default);

    /// <summary>Cases sharing an identical reported-email <see cref="InvestigationCase.CampaignKey"/>, newest first, along with the total matching count.</summary>
    Task<(IReadOnlyList<InvestigationCase> Cases, int Total)> FindCasesByCampaignKeyAsync(string campaignKey, int limit = 200, CancellationToken ct = default);
    Task<(IReadOnlyList<InvestigationCase> Cases, int Total, int SameTitleTotal)> FindOpenCampaignCasesAsync(string campaignKey, string excludeCaseId, string title, string? assignedTo, string severity, string? latestHandoverNote, int limit = 200, CancellationToken ct = default);
    Task<int> CountCampaignSiblingsAsync(string campaignKey, string excludeCaseId, CancellationToken ct = default);
    Task<int> CountUnansweredCampaignCasesAsync(string campaignKey, string excludeCaseId, CancellationToken ct = default);

    Task<CaseQueueResponse> QueryCasesAsync(CaseQuery query, CancellationToken ct = default);

    /// <summary>
    /// What others have done in the cases that this person has, has lost or has decided, the newest first.
    /// </summary>
    Task<IReadOnlyList<CaseChange>> GetChangesByOthersAsync(string person, DateTimeOffset sinceUtc, CancellationToken ct = default);

    /// <summary>The people who have signed in or worked on a case.</summary>
    Task<IReadOnlyList<string>> GetPeopleAsync(CancellationToken ct = default);

    /// <summary>Other cases with one of these indicators or files, or an email of the same sender with the same subject. The ones with the same file come first, then those with the email.</summary>
    /// <param name="emails">Those that have a sender and a subject.</param>
    /// <param name="pages">Links without their parameters, for cases with others.</param>
    Task<RelatedCases> FindRelatedCasesAsync(string caseId, IReadOnlyList<string> indicators, IReadOnlyList<StaticArtifactAnalysisResult> files, IReadOnlyList<EmailSummary> emails, IReadOnlyList<string> pages, CancellationToken ct = default);

    Task SaveChamberAsync(DetonationChamber chamber, CancellationToken ct = default);
    Task<DetonationChamber?> GetChamberAsync(string chamberId, CancellationToken ct = default);
    /// <summary>Lists active chambers first, then the newest. Without a limit, returns every chamber ever launched.</summary>
    Task<IReadOnlyList<DetonationChamber>> ListChambersAsync(bool activeOnly = false, CancellationToken ct = default, int? limit = null);
}

/// <summary>
/// Server-side revocation list for otherwise stateless session tokens, so sign-out ends the session everywhere.
/// </summary>
public interface ISessionRevocationStore
{
    /// <returns>False when the session had already ended.</returns>
    Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset expiresAtUtc, CancellationToken ct = default);
    bool IsSessionRevoked(string sessionId);
    DateTimeOffset Deadline(AuthenticatedPrincipal principal);
    Task<bool> RecordActivityAsync(AuthenticatedPrincipal principal, CancellationToken ct);

    /// <summary>Notes a sign-in, so that an administrator can see and end it. The token itself is in the browser only.</summary>
    Task RememberSessionAsync(AuthenticatedPrincipal principal, string sourceIp, CancellationToken ct = default);

    /// <summary>All sessions that can still be used, newest first.</summary>
    Task<IReadOnlyList<SignedInSession>> GetSessionsAsync(CancellationToken ct = default);

    /// <summary>Notes which session came from a sign-in at the identity provider, so that it can end the session.</summary>
    Task RememberIdpSessionAsync(string sessionIndex, string sessionId, DateTimeOffset expiresAtUtc, CancellationToken ct = default);

    /// <summary>The sessions that came from a sign-in at the identity provider and can still be used.</summary>
    Task<IReadOnlyList<(string SessionId, DateTimeOffset ExpiresAtUtc)>> FindIdpSessionsAsync(string sessionIndex, CancellationToken ct = default);

    /// <summary>Records when an administrator ended all sessions of a person, so chamber access tokens issued before then are rejected too.</summary>
    Task RecordSessionsEndedAsync(string person, DateTimeOffset endedAtUtc, CancellationToken ct = default, bool endOwned = false);

    /// <summary>When an administrator last ended all sessions of this person, or null if never.</summary>
    DateTimeOffset? GetSessionsEndedBefore(string person);
}

public interface INekoChamberOrchestrator
{
    Task<DetonationChamber> LaunchChamberAsync(
        string caseId,
        string? targetUrl,
        string? sampleSha256,
        NekoBrowserProfile profile,
        int? ttlMinutes,
        AuditActor actor,
        CancellationToken ct = default);

    /// <summary>Notes on the chamber and on its case that somebody opens it, once for each person. Returns the chamber as it is now, which can have stopped running.</summary>
    Task<DetonationChamber?> RecordOpeningAsync(string chamberId, AuditActor actor, CancellationToken ct = default);

    /// <summary>Gives a running chamber more time, at most the longest time of a new one from now.</summary>
    /// <exception cref="InvalidOperationException">It does not run any more, or cannot get more.</exception>
    Task<DetonationChamber?> ExtendChamberAsync(string chamberId, int minutes, AuditActor actor, CancellationToken ct = default);

    Task<DetonationChamber?> BurnChamberAsync(
        string chamberId,
        string reason,
        AuditActor actor,
        CancellationToken ct = default);

    /// <summary>Burns the chamber only if it is still <see cref="ChamberStatus.Running"/> or <see cref="ChamberStatus.Provisioning"/> under lock, leaving quarantined chambers untouched.</summary>
    Task<DetonationChamber?> BurnActiveChamberAsync(
        string chamberId,
        string reason,
        AuditActor actor,
        CancellationToken ct = default);

    Task<DetonationChamber?> QuarantineChamberAsync(
        string chamberId,
        string reason,
        AuditActor actor,
        bool terminateUpstreamSession = false,
        CancellationToken ct = default);

    Task<DetonationChamber?> ReleaseChamberAsync(
        string chamberId,
        string reason,
        AuditActor actor,
        CancellationToken ct = default);

    Task<int> ReapExpiredChambersAsync(CancellationToken ct = default);

    /// <summary>What the chamber asks for when it is opened, or null when it asks for nothing.</summary>
    Task<string?> GetRoomPasswordAsync(DetonationChamber chamber, CancellationToken ct = default);
}

public interface ICyberbroClient
{
    Task<CyberbroAnalysisReport> AnalyzeAsync(
        string rawText,
        IReadOnlyList<string>? engines = null,
        CancellationToken ct = default);
}

public interface ISentinelSoarClient
{
    Task<SentinelWriteBackResult> WriteCaseSummaryToSentinelAsync(
        InvestigationCase investigationCase,
        CancellationToken ct = default);

    /// <summary>Whether Sentinel and the audit data collection rule are configured.</summary>
    bool CanShipAudit { get; }

    /// <summary>
    /// Sends entries in order and returns the sequence ID of the last one Azure accepted, or null when it accepted none.
    /// </summary>
    Task<long?> ShipAuditEntriesToDcrAsync(
        IReadOnlyList<AuditEntry> entries,
        CancellationToken ct = default);
}

public interface IAuditShipper
{
    /// <summary>Sends every entry Sentinel does not have yet.</summary>
    Task<AuditShippingResult> ShipPendingAsync(CancellationToken ct = default);
}

public interface IDefenderClient
{
    bool IsEnabled { get; }

    /// <summary>Whether the deployment lets NineLives change mailboxes. It does not by default.</summary>
    bool CanRemoveEmails { get; }

    /// <summary>Searches tenant telemetry for the case's indicators. Upstream failures are reported in the result.</summary>
    Task<DefenderExposure> HuntAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default);

    /// <summary>
    /// Finds the emails of the case, and others with the same bad file or link, in the mailboxes of the organisation. Changes
    /// nothing there. Upstream failures are reported in the result.
    /// </summary>
    Task<EmailCopies> FindEmailCopiesAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default);

    /// <summary>
    /// Has Defender take emails out of their mailboxes, or put them back. It never deletes them for good: their recipient and an
    /// administrator can restore them. Upstream failures are returned.
    /// </summary>
    Task<EmailMoveResult> MoveEmailsAsync(InvestigationCase investigationCase, IReadOnlyList<EmailCopy> copies, bool back, string reason, string actor);

    /// <summary>States which of the case's indicators can be blocked, using the same rules as <see cref="BlockAsync"/>.</summary>
    DefenderBlockOptionsResponse GetBlockOptions(InvestigationCase investigationCase);

    /// <summary>
    /// Blocks indicators across the tenant. Throws <see cref="ArgumentException"/> without blocking anything when any
    /// requested value is unsafe or does not belong to the case.
    /// </summary>
    Task<IReadOnlyList<DefenderIndicatorBlock>> BlockAsync(
        InvestigationCase investigationCase,
        IReadOnlyList<string> indicators,
        string reason,
        string actor,
        CancellationToken ct = default);

    /// <summary>Ends a block. Returns why it could not be ended, or null when it is gone.</summary>
    Task<string?> UnblockAsync(string indicatorId);
}

public interface IDetonationWorkflowService
{
    Task<InvestigationCase> CreateAndTriageCaseAsync(
        CreateCaseRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default);

    Task<SentinelIngestResponse> HandleSentinelIncidentAsync(
        SentinelIncidentWebhookPayload payload,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default);

    /// <summary>
    /// Changes status, assignee or severity, or adds a note. Returns null when the case does not exist, and throws
    /// <see cref="ArgumentException"/> without changing anything when the request is invalid, or
    /// <see cref="InvalidOperationException"/> when someone else changed the case first.
    /// </summary>
    Task<InvestigationCase?> UpdateCaseAsync(
        string caseId,
        UpdateCaseRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default,
        int? bulkBatchSize = null);

    /// <summary>Gives the active ones of these cases to somebody, each with its own entry in the ledger.</summary>
    Task<AssignedCases> AssignCasesAsync(AssignCasesRequest request, AuthenticatedPrincipal principal, string sourceIp, CancellationToken ct = default);

    /// <summary>
    /// Writes the case to its Sentinel incident and records what was written. Returns null when the case does not exist.
    /// </summary>
    Task<SentinelWriteBackResult?> WriteBackCaseAsync(
        string caseId,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default);

    /// <summary>Returns null when the case does not exist.</summary>
    Task<InvestigationCase?> HuntCaseAsync(string caseId, AuthenticatedPrincipal principal, string sourceIp, CancellationToken ct = default);

    /// <summary>Returns null when the case does not exist.</summary>
    Task<InvestigationCase?> FindEmailCopiesAsync(string caseId, AuthenticatedPrincipal principal, string sourceIp, CancellationToken ct = default);

    /// <summary>
    /// Has emails that the last search found removed from their mailboxes, or put back. Returns null when the case does not
    /// exist, and throws <see cref="ArgumentException"/> without changing a mailbox when one of them is not in the list.
    /// </summary>
    Task<InvestigationCase?> MoveEmailCopiesAsync(
        string caseId,
        DefenderEmailRequest request,
        bool back,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default);

    /// <summary>Returns null when the case does not exist.</summary>
    Task<InvestigationCase?> BlockCaseIndicatorsAsync(
        string caseId,
        DefenderBlockRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default);

    /// <summary>
    /// Ends blocks of the case before their time. One that another case has asked for, too, stays in Defender. Returns null when
    /// the case does not exist.
    /// </summary>
    /// <summary>
    /// Waits for blocks and removals of emails that are under way, because nobody could undo them after the case is gone.
    /// Otherwise like <see cref="IAuditAndCaseStore.DeleteCaseAsync"/>.
    /// </summary>
    Task<bool> DeleteCaseAsync(string caseId, string reason, AuditActor actor, CancellationToken ct = default);

    /// <summary>
    /// Removes personal details (reporter identity and message, email headers/body, pasted text, exposure sightings and
    /// non-removed mailbox copies) from an open or closed case without deleting threat evidence, active Defender blocks,
    /// chambers or decisions.
    /// </summary>
    Task<InvestigationCase?> RedactCasePersonalDataAsync(string caseId, string reason, AuditActor actor, CancellationToken ct = default);

    /// <summary>
    /// Visits unchecked (or all) HTTP/HTTPS links on an existing case and updates its verdict and explanation while
    /// preserving its status and recorded analyst decisions (including <see cref="InvestigationCase.FirstResolution"/>).
    /// </summary>
    Task<InvestigationCase?> RecheckCaseLinksAsync(
        string caseId,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default);

    Task<InvestigationCase?> UnblockCaseIndicatorsAsync(
        string caseId,
        DefenderUnblockRequest request,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default);

    /// <summary>
    /// Adds a single lookup or link inspection to a case, together with its entry for the ledger. Returns null when the case
    /// does not exist, and then there is no entry either.
    /// </summary>
    Task<InvestigationCase?> AddCheckToCaseAsync(
        string caseId,
        AuthenticatedPrincipal principal,
        CyberbroAnalysisReport? lookup = null,
        PhishingInspectionResult? inspection = null,
        LedgerEntry? entry = null);

    /// <summary>Checks and analyses an uploaded file. Nothing is stored, and the result does not hold the content.</summary>
    Task<AnalyzedSample> AnalyzeSampleAsync(AnalyzeSampleRequest request, CancellationToken ct = default);

    /// <summary>What an earlier upload of the same file by this sender with the same external ID has led to, or null. Nothing is checked again.</summary>
    Task<StaticArtifactAnalysisResult?> FindEarlierUploadAsync(AnalyzeSampleRequest request, AuthenticatedPrincipal principal, CancellationToken ct = default);

    /// <summary>Looks up what the analysis found and adds it to the requested case, or to a new one.</summary>
    Task<StaticArtifactAnalysisResult> RecordSampleAsync(
        AnalyzedSample sample,
        AuthenticatedPrincipal principal,
        string sourceIp,
        CancellationToken ct = default);
}

public interface ISaml2ServiceProvider
{
    string BuildServiceProviderMetadataXml();
    SamlAuthnRequestResult CreateAuthnRequest(string? relayState = null);
    SamlAssertionValidationResult ValidateSamlResponse(string samlResponseBase64);

    /// <summary>Returns the address that signs the user out at the identity provider, or null when there is none.</summary>
    string? CreateLogoutRequest(AuthenticatedPrincipal principal);

    /// <summary>Returns null for anything but a request of the identity provider.</summary>
    /// <param name="isCompressed">True for a request in an address, false for one in a form.</param>
    SamlLogoutRequest? ReadLogoutRequest(string samlRequestBase64, bool isCompressed);

    /// <summary>Returns the address that tells the identity provider that a session has ended, or null when there is none.</summary>
    /// <param name="isDone">False when the request did not say which session to end.</param>
    string? CreateLogoutResponse(string requestId, string? relayState, bool isDone);
}

public interface ISessionTokenService
{
    string IssueSessionToken(AuthenticatedPrincipal principal);
    AuthenticatedPrincipal? ValidateSessionToken(string token);
    string IssueChamberAccessToken(string chamberId, string subject, DateTimeOffset expiresAtUtc);
    bool ValidateChamberAccessToken(string token, string expectedChamberId, out string? subject);
    bool ValidateChamberAccessToken(string token, string expectedChamberId, out string? subject, out DateTimeOffset? issuedAtUtc);
}

public interface ISentinelHmacValidator
{
    bool ValidateSignature(ReadOnlySpan<byte> requestBody, string? signatureHeader, string? timestampHeader = null);

    /// <summary>The same, with the reason for whoever looks into the ledger. A valid signature has none.</summary>
    string? FindProblem(ReadOnlySpan<byte> requestBody, string? signatureHeader, string? timestampHeader = null);
    string ComputeSignature(ReadOnlySpan<byte> requestBody, string? timestampHeader = null);
}

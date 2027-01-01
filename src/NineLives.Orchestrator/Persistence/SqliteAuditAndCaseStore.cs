using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Persistence;

public sealed partial class SqliteAuditAndCaseStore : IAuditAndCaseStore, ISessionRevocationStore, IAsyncDisposable, IDisposable
{
    // Terminating chambers still hold an upstream session, so they count as active until it is confirmed gone.
    private const string ActiveStatusSql =
        $"'{nameof(ChamberStatus.Provisioning)}', '{nameof(ChamberStatus.Running)}', " +
        $"'{nameof(ChamberStatus.Quarantined)}', '{nameof(ChamberStatus.Terminating)}'";

    // A launch without an ID may still be running. Existing records carry the provider search
    // hint only on uncertain failures. A successful leftover burn also reconciles such a row.
    private const string ManualEndSql = $"""
        c.status = 'Failed' AND coalesce(json_extract(c.payload_json, '$.containerId'), '') = ''
        AND coalesce(json_extract(c.payload_json, '$.needsProviderCheck'),
            instr(coalesce(json_extract(c.payload_json, '$.burnReason'), ''), '{DetonationChamber.SearchHint}' || c.chamber_id) > 0)
        AND NOT EXISTS (SELECT 1 FROM audit_ledger a WHERE a.resource_id = c.chamber_id
            AND a.action IN ('chamber.end_confirmed', 'chamber.burn') AND a.outcome = 'Success')
        """;

    // Tampering with old entries is found within this time; new entries are verified on every check.
    private static readonly TimeSpan FullVerificationInterval = TimeSpan.FromMinutes(15);
    private const int VerificationBatchSize = 1000;
    private const int MaxNoteInQueue = 240;

    /// <summary>The same as <see cref="CaseActivity.IsAboutChamber"/>. Why somebody has quarantined a chamber must not hide a note.</summary>
    private static string IsNotAboutChamber(string entry) =>
        $"json_extract({entry}, '$.summary') NOT GLOB '* an isolated *' AND json_extract({entry}, '$.summary') <> '{CaseActivity.ChamberNotStarted}'";

    // Somebody has deleted a single case, whose earlier versions can still be in the free space
    private const long CleanRequested = 2;
    private const int ExportBatchSize = 1000;
    private const int MaxExportTailBytes = 16 * 1024 * 1024;

    private readonly StorageOptions _options;
    private readonly IAuditHashChain _hashChain;
    private readonly ILogger<SqliteAuditAndCaseStore> _logger;
    // As Linux calls them, also the one of Azure Files
    private static readonly string[] NetworkDrives = ["cifs", "smb", "smb2", "smb3", "nfs", "nfs4", "fuse.sshfs", "fuse.glusterfs", "ceph", "9p"];

    private readonly string _effectiveConnectionString;
    private readonly bool _overwritesDeleted;
    private readonly bool _isMemoryDatabase;

    /// <summary>For a command that only adds an entry or checks a file, and must not rewrite anything.</summary>
    public bool LeavesFreeSpace { get; init; }

    private readonly SemaphoreSlim _initLock = new(1, 1);
    private readonly SemaphoreSlim _auditWriteLock = new(1, 1);
    private readonly SemaphoreSlim _verificationLock = new(1, 1);
    private readonly SemaphoreSlim _caseUpdateLock = new(1, 1);
    private readonly SemaphoreSlim _probeLock = new(1, 1);

    // Read on every authenticated request, so revocations are served from memory and written through to SQLite.
    private readonly ConcurrentDictionary<string, DateTimeOffset> _revokedSessions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _endedPeople = new(StringComparer.OrdinalIgnoreCase);
    private volatile AuditVerificationResult? _lastVerification;
    private readonly Lock _storageHealthGate = new();
    private StorageHealth? _lastStorageHealth;
    private long _storageHealthVersion;
    private volatile VerifiedChain? _verifiedChain;

    // The newest entry that this process has written or checked. A ledger that was replaced as a whole can have a valid
    // chain, but not this entry. The reason stays until the next start, because looking again proves nothing.
    private volatile AuditChainPosition? _knownEntry;
    private volatile string? _replaced;

    // When the newest case was created. Guarded by _auditWriteLock.
    private DateTimeOffset _newestCase;

    private SqliteConnection? _keeperConnection;
    private volatile bool _initialized;

    // The last entry the JSONL export holds, valid once the file has been read. Guarded by _exportLock.
    private readonly SemaphoreSlim _exportLock = new(1, 1);
    private long? _exportedThrough;
    private bool _exportFileRead;

    // Set before anybody can add an entry, and never changed
    private long _ledgerEndAtStart;

    // Both guarded by _exportGate
    private readonly Lock _exportGate = new();
    private long _exportTarget;
    private Task _exporting = Task.CompletedTask;

    public SqliteAuditAndCaseStore(
        IOptions<StorageOptions> options,
        IAuditHashChain hashChain,
        ILogger<SqliteAuditAndCaseStore> logger,
        IOptions<NineLivesSecurityOptions>? security = null,
        TimeProvider? clock = null)
    {
        _security = security?.Value ?? new();
        _clock = clock ?? TimeProvider.System;
        _options = options.Value;
        _overwritesDeleted = _options.DeleteClosedCasesAfterDays > 0;
        _hashChain = hashChain;
        _logger = logger;

        var rawConnectionString = string.IsNullOrWhiteSpace(_options.SqliteConnectionString)
            ? "Data Source=:memory:"
            : _options.SqliteConnectionString;

        var builder = new SqliteConnectionStringBuilder(rawConnectionString);
        var isBareMemory = string.Equals(builder.DataSource, ":memory:", StringComparison.OrdinalIgnoreCase);
        _isMemoryDatabase = isBareMemory || builder.Mode == SqliteOpenMode.Memory;

        if (isBareMemory)
        {
            // Give each bare ":memory:" store an isolated named shared-cache in-memory DB
            // so separate connections opened per operation share the same schema and data
            // while remaining isolated across parallel test instances.
            builder.DataSource = $"ninelives_mem_{Guid.NewGuid():N}";
            builder.Mode = SqliteOpenMode.Memory;
            builder.Cache = SqliteCacheMode.Shared;
        }
        else if (_isMemoryDatabase && builder.Cache != SqliteCacheMode.Shared)
        {
            builder.Cache = SqliteCacheMode.Shared;
        }
        else if (!_isMemoryDatabase && builder.Cache == SqliteCacheMode.Shared)
        {
            // Shared-cache mode takes table-level locks that ignore busy_timeout and defeat WAL's concurrent readers.
            builder.Cache = SqliteCacheMode.Default;
        }

        _effectiveConnectionString = builder.ToString();
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        if (_initialized)
        {
            return;
        }

        await _initLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_initialized)
            {
                return;
            }

            if (!_isMemoryDatabase)
            {
                WarnAboutNetworkDrive(EnsureParentDirectoryExists(_effectiveConnectionString));
            }
            else if (_keeperConnection is null)
            {
                _keeperConnection = new SqliteConnection(_effectiveConnectionString);
                await _keeperConnection.OpenAsync(ct).ConfigureAwait(false);
            }

            await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                PRAGMA foreign_keys=ON;

                CREATE TABLE IF NOT EXISTS session_defaults (id INTEGER PRIMARY KEY, upgraded INTEGER NOT NULL);
                INSERT OR IGNORE INTO session_defaults VALUES (1, EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_ledger'));

                CREATE TABLE IF NOT EXISTS audit_ledger (
                    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id TEXT NOT NULL UNIQUE,
                    timestamp_utc TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    auth_method TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_chamber_end ON audit_ledger(resource_id)
                    WHERE action IN ('chamber.end_confirmed', 'chamber.burn') AND outcome = 'Success';

                CREATE INDEX IF NOT EXISTS idx_emergency_sign_in ON audit_ledger(sequence_id)
                    WHERE action = 'session.emergency';
                CREATE INDEX IF NOT EXISTS idx_emergency_ack ON audit_ledger(resource_id)
                    WHERE action = 'session.emergency.acknowledged';

                CREATE INDEX IF NOT EXISTS idx_audit_ledger_timestamp
                    ON audit_ledger (timestamp_utc);

                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    created_at_utc TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL,
                    sentinel_incident_id TEXT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_cases_updated_at
                    ON cases (updated_at_utc DESC);

                CREATE INDEX IF NOT EXISTS idx_cases_created_at
                    ON cases (created_at_utc, case_id);

                CREATE INDEX IF NOT EXISTS idx_cases_sentinel_incident
                    ON cases (sentinel_incident_id);

                CREATE INDEX IF NOT EXISTS idx_cases_created_by
                    ON cases (json_extract(payload_json, '$.createdBy'), json_extract(payload_json, '$.source'), created_at_utc);

                CREATE INDEX IF NOT EXISTS idx_cases_external_id
                    ON cases (json_extract(payload_json, '$.externalId')) WHERE json_extract(payload_json, '$.externalId') IS NOT NULL;

                CREATE INDEX IF NOT EXISTS idx_cases_status_updated
                    ON cases (json_extract(payload_json, '$.status'), updated_at_utc DESC);

                CREATE TABLE IF NOT EXISTS chambers (
                    chamber_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    expires_at_utc TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_chambers_status_expires
                    ON chambers (status, expires_at_utc);

                CREATE INDEX IF NOT EXISTS idx_chambers_case_id
                    ON chambers (case_id);

                CREATE TABLE IF NOT EXISTS audit_shipping (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    last_sequence_id INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS revoked_sessions (
                    session_id TEXT PRIMARY KEY,
                    expires_at_unix INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS idp_sessions (
                    session_id TEXT PRIMARY KEY,
                    index_hash TEXT NOT NULL,
                    expires_at_unix INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS ix_idp_sessions_index ON idp_sessions (index_hash);

                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    session_json TEXT NOT NULL,
                    expires_at_unix INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS role_cleanup (chamber_id TEXT PRIMARY KEY);
                CREATE TRIGGER IF NOT EXISTS clear_role_cleanup AFTER UPDATE OF status ON chambers
                WHEN NEW.status NOT IN ('Running','Provisioning')
                BEGIN DELETE FROM role_cleanup WHERE chamber_id = NEW.chamber_id; END;

                CREATE TABLE IF NOT EXISTS ended_people (
                    person TEXT PRIMARY KEY COLLATE NOCASE,
                    ended_at_utc TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_cases_campaign_key
                    ON cases (CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') END)
                    WHERE CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') IS NOT NULL ELSE 0 END;
                """;

            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await CaseIndex.EnsureCreatedAsync(connection, _logger, ct).ConfigureAwait(false);
            await CaseIndex.EnsureRemovedEmailsIndexCreatedAsync(connection, _logger, ct).ConfigureAwait(false);
            await CaseIndex.EnsureUncheckedIcsIndexCreatedAsync(connection, _logger, ct).ConfigureAwait(false);
            await BackfillCampaignKeysAsync(connection, ct).ConfigureAwait(false);
            await LoadRevokedSessionsAsync(connection, ct).ConfigureAwait(false);
            await LoadSessionPolicyAsync(connection, ct).ConfigureAwait(false);
            await LoadNewestTimeAsync(connection, ct).ConfigureAwait(false);
            await CleanFreeSpaceAsync(connection, ct).ConfigureAwait(false);
            if (_keeperConnection is null)
            {
                // The pool closes connections that nobody uses. This one shows as long as the service runs that the database is
                // in use, so that a restore does not replace it.
                _keeperConnection = new SqliteConnection(new SqliteConnectionStringBuilder(_effectiveConnectionString) { Pooling = false }.ToString());
                await _keeperConnection.OpenAsync(ct).ConfigureAwait(false);
                await using var read = _keeperConnection.CreateCommand();
                read.CommandText = "SELECT COUNT(*) FROM sqlite_master;";
                await read.ExecuteScalarAsync(ct).ConfigureAwait(false);
            }

            cmd.CommandText = "SELECT coalesce(max(sequence_id), 0) FROM audit_ledger;";
            _ledgerEndAtStart = (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0L);
            _initialized = true;
        }
        finally
        {
            _initLock.Release();
        }

        await TryExportAsync(_ledgerEndAtStart, ct).ConfigureAwait(false);
    }

    public async Task<AuditEntry> AppendAuditAsync(
        string actor,
        string actorRole,
        string authMethod,
        string sourceIp,
        string action,
        string resourceType,
        string resourceId,
        string outcome,
        string detailsJson,
        CancellationToken ct = default) =>
        // By the time an action is audited it has already happened. Honouring the request token here would let a
        // caller keep an action out of the ledger simply by disconnecting.
        (await AppendAuditAsync((_, _) => Task.FromResult<EntryText?>(
            new EntryText(new AuditActor(actor, actorRole, authMethod, sourceIp), action, resourceType, resourceId, outcome, detailsJson))).ConfigureAwait(false))!;

    public async Task<AuditEntry> AppendAuditAsync(LedgerEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return (await AppendAuditAsync((_, _) => Task.FromResult<EntryText?>(EntryText.From(entry))).ConfigureAwait(false))!;
    }

    private sealed record EntryText(AuditActor Actor, string Action, string ResourceType, string ResourceId, string Outcome, string DetailsJson)
    {
        public static EntryText From(LedgerEntry entry) => new(
            entry.Actor, entry.Action, entry.ResourceType, entry.ResourceId, entry.Outcome, JsonSerializer.Serialize(entry.Details, OrchestratorJsonContext.Default.DictionaryStringString));
    }

    /// <summary>
    /// Writes an entry together with the change that it is about, so that there is never one without the other.
    /// </summary>
    /// <param name="change">Returns the entry, or null when nothing was changed and there is nothing to record.</param>
    private async Task<AuditEntry?> AppendAuditAsync(Func<SqliteConnection, SqliteTransaction, Task<EntryText?>> change)
    {
        var ct = CancellationToken.None;
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await _auditWriteLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
            if (await change(connection, transaction).ConfigureAwait(false) is not var ((actor, actorRole, authMethod, sourceIp), action, resourceType, resourceId, outcome, detailsJson))
            {
                return null;
            }

            long lastSequenceId = 0;
            string previousHash = _hashChain.GenesisHash;

            await using (var selectCmd = connection.CreateCommand())
            {
                selectCmd.Transaction = transaction;
                selectCmd.CommandText = """
                    SELECT sequence_id, entry_hash
                    FROM audit_ledger
                    ORDER BY sequence_id DESC
                    LIMIT 1;
                    """;

                await using var reader = await selectCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
                if (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    lastSequenceId = reader.GetInt64(0);
                    previousHash = reader.GetString(1);
                }
            }

            await CompareWithKnownEntryAsync(connection, transaction, _knownEntry).ConfigureAwait(false);

            // Never reuses the number of a removed entry. That would close the gap that proves it was removed, and
            // Sentinel would take the new entry for one it already has.
            await using (var counterCmd = connection.CreateCommand())
            {
                counterCmd.Transaction = transaction;
                counterCmd.CommandText = "SELECT seq FROM sqlite_sequence WHERE name = 'audit_ledger';";
                lastSequenceId = Math.Max(lastSequenceId, await counterCmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as long? ?? 0);
            }

            var nextSequenceId = lastSequenceId + 1;
            var entryId = $"aud_{Guid.NewGuid():N}";
            var timestampUtc = DateTimeOffset.UtcNow;
            // A reaper can find the missing provider ID later. Record that resolution with the same transaction as its burn.
            if (action == "chamber.burn" && resourceType == "DetonationChamber" && outcome == "Success")
            {
                await RecordChamberEndAsync(connection, transaction, resourceId, new(actor, timestampUtc, null)).ConfigureAwait(false);
            }
            var safeDetailsJson = string.IsNullOrWhiteSpace(detailsJson) ? "{}" : detailsJson;

            var entryHash = _hashChain.ComputeEntryHash(
                nextSequenceId,
                entryId,
                timestampUtc,
                actor,
                actorRole,
                authMethod,
                sourceIp,
                action,
                resourceType,
                resourceId,
                outcome,
                safeDetailsJson,
                previousHash);

            await using (var insertCmd = connection.CreateCommand())
            {
                insertCmd.Transaction = transaction;
                insertCmd.CommandText = """
                    INSERT INTO audit_ledger (
                        sequence_id,
                        entry_id,
                        timestamp_utc,
                        actor,
                        actor_role,
                        auth_method,
                        source_ip,
                        action,
                        resource_type,
                        resource_id,
                        outcome,
                        details_json,
                        previous_hash,
                        entry_hash
                    ) VALUES (
                        $sequence_id,
                        $entry_id,
                        $timestamp_utc,
                        $actor,
                        $actor_role,
                        $auth_method,
                        $source_ip,
                        $action,
                        $resource_type,
                        $resource_id,
                        $outcome,
                        $details_json,
                        $previous_hash,
                        $entry_hash
                    );
                    """;

                insertCmd.Parameters.AddWithValue("$sequence_id", nextSequenceId);
                insertCmd.Parameters.AddWithValue("$entry_id", entryId);
                insertCmd.Parameters.AddWithValue("$timestamp_utc", timestampUtc.ToString("O", CultureInfo.InvariantCulture));
                insertCmd.Parameters.AddWithValue("$actor", actor);
                insertCmd.Parameters.AddWithValue("$actor_role", actorRole);
                insertCmd.Parameters.AddWithValue("$auth_method", authMethod);
                insertCmd.Parameters.AddWithValue("$source_ip", sourceIp);
                insertCmd.Parameters.AddWithValue("$action", action);
                insertCmd.Parameters.AddWithValue("$resource_type", resourceType);
                insertCmd.Parameters.AddWithValue("$resource_id", resourceId);
                insertCmd.Parameters.AddWithValue("$outcome", outcome);
                insertCmd.Parameters.AddWithValue("$details_json", safeDetailsJson);
                insertCmd.Parameters.AddWithValue("$previous_hash", previousHash);
                insertCmd.Parameters.AddWithValue("$entry_hash", entryHash);

                await insertCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            // Whoever can write to the file can leave a trigger there that swallows the entries of one person
            await using (var storedCmd = connection.CreateCommand())
            {
                storedCmd.Transaction = transaction;
                storedCmd.CommandText = "SELECT entry_hash FROM audit_ledger WHERE sequence_id = $sequence_id AND entry_id = $entry_id;";
                storedCmd.Parameters.AddWithValue("$sequence_id", nextSequenceId);
                storedCmd.Parameters.AddWithValue("$entry_id", entryId);
                if (await storedCmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string != entryHash)
                {
                    throw new LedgerException($"The database did not keep the entry of the audit ledger for {action}. Look for a trigger that NineLives did not create.");
                }
            }

            await transaction.CommitAsync(ct).ConfigureAwait(false);
            _knownEntry = new AuditChainPosition(nextSequenceId, entryHash);
            ClearCachedStorageProblem();

            var entry = new AuditEntry(
                nextSequenceId,
                entryId,
                timestampUtc,
                actor,
                actorRole,
                authMethod,
                sourceIp,
                action,
                resourceType,
                resourceId,
                outcome,
                safeDetailsJson,
                previousHash,
                entryHash);

            RequestExport(entry.SequenceId);

            return entry;
        }
        finally
        {
            _auditWriteLock.Release();
        }
    }

    private async Task CompareWithKnownEntryAsync(SqliteConnection connection, SqliteTransaction transaction, AuditChainPosition? known)
    {
        if (known is null || _replaced is not null)
        {
            return;
        }

        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT entry_hash FROM audit_ledger WHERE sequence_id = $sequence_id;";
        command.Parameters.AddWithValue("$sequence_id", known.SequenceId);
        if (await command.ExecuteScalarAsync(CancellationToken.None).ConfigureAwait(false) as string != known.EntryHash)
        {
            _replaced = $"The ledger was changed while NineLives was running: entry {known.SequenceId} is not the one that it had written, which has the hash {known.EntryHash}.";
            _logger.LogCritical("{Reason}", _replaced);
        }
    }

    public async Task<(IReadOnlyList<AuditEntry> Entries, long TotalMatching)> SearchAuditAsync(AuditQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var filters = new List<string>();
        var parameters = new List<SqliteParameter>();
        if (!string.IsNullOrWhiteSpace(query.Outcome))
        {
            filters.Add("outcome = $outcome COLLATE NOCASE");
            parameters.Add(new SqliteParameter("$outcome", query.Outcome.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(query.Actor))
        {
            filters.Add("actor = $actor COLLATE NOCASE");
            parameters.Add(new SqliteParameter("$actor", query.Actor.Trim()));
        }

        if (query.From is { } from)
        {
            filters.Add("timestamp_utc >= $from");
            parameters.Add(new SqliteParameter("$from", from.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)));
        }

        if (query.Before is { } before)
        {
            filters.Add("timestamp_utc < $before");
            parameters.Add(new SqliteParameter("$before", before.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)));
        }

        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            // The details name what an entry is about, for example the case of a chamber. The time is as the console shows it.
            // In the details, a "&" is written as "\u0026", and so are letters that are not English, in capitals and small.
            // Each column by itself is several times faster than one text of all of them, but only words with a space can be in two.
            const int maxLength = 2000;
            string[] columns = ["replace(substr(timestamp_utc, 1, 19), 'T', ' ')", "actor", "actor_role", "source_ip", "action", "resource_type || ':' || resource_id", "outcome", "details_json"];
            string[] typed = [query.Search.Trim(), query.RefangedSearch?.Trim() ?? string.Empty];
            var plain = typed.Where(t => t.Length > 0).SelectMany(t => CaseIndex.FormsOf(Cut(t))).Distinct(StringComparer.Ordinal).ToList();
            var escaped = plain.Select(t => JsonEncodedText.Encode(t).ToString().ToLowerInvariant()).Distinct(StringComparer.Ordinal).Except(plain).ToList();
            var tests = plain.SelectMany((t, n) => (t.Contains(' ', StringComparison.Ordinal) ? [string.Join(" || ' ' || ", columns)] : columns).Select(c => $"{c} LIKE $plain{n} ESCAPE '\\'")).Concat(escaped.Select((_, n) => $"details_json LIKE $escaped{n} ESCAPE '\\'"));
            filters.Add($"({string.Join(" OR ", tests)})");
            parameters.AddRange(plain.Select((term, n) => new SqliteParameter($"$plain{n}", Pattern(term))).Concat(escaped.Select((term, n) => new SqliteParameter($"$escaped{n}", Pattern(term)))));
            // Half of an emoji cannot be written as JSON
            static string Cut(string text) => text.Length <= maxLength ? text : text[..(char.IsHighSurrogate(text[maxLength - 1]) ? maxLength - 1 : maxLength)];
            static string Pattern(string text) => $"%{text.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal)}%";
        }

        if (query.ExcludeCaseReads)
        {
            filters.Add("action <> 'case.read'");
        }

        if (query.CaseId is { } caseId)
        {
            filters.Add("(resource_id = $case_id OR (instr(details_json, $case_id) > 0 AND json_extract(details_json, '$.caseId') = $case_id))");
            parameters.Add(new SqliteParameter("$case_id", caseId));
        }

        var where = filters.Count > 0 ? $"WHERE {string.Join(" AND ", filters)}" : string.Empty;
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.Parameters.AddRange(parameters);
        var limit = query.IsExport ? AuditQuery.MaxExport : Math.Clamp(query.Limit, 1, 1000);
        long total;
        if (filters.Count == 0)
        {
            cmd.CommandText = "SELECT COUNT(*) FROM audit_ledger;";
            total = (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0L);
        }
        else
        {
            // The whole ledger is read once, and not a second time to count
            var matching = new List<long>();
            cmd.CommandText = $"SELECT sequence_id FROM audit_ledger {where} ORDER BY sequence_id DESC;";
            await using var found = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await found.ReadAsync(ct).ConfigureAwait(false))
            {
                matching.Add(found.GetInt64(0));
            }

            total = matching.Count;
            cmd.Parameters.Clear();
            cmd.Parameters.AddWithValue("$matching", $"[{string.Join(',', matching.Take(limit).Select(id => id.ToString(CultureInfo.InvariantCulture)))}]");
            where = "WHERE sequence_id IN (SELECT value FROM json_each($matching))";
        }

        cmd.CommandText = $"""
            SELECT sequence_id, entry_id, timestamp_utc, actor, actor_role, auth_method,
                   source_ip, action, resource_type, resource_id, outcome, details_json,
                   previous_hash, entry_hash
            FROM audit_ledger {where}
            ORDER BY sequence_id DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", limit);
        var entries = new List<AuditEntry>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            entries.Add(ReadAuditEntry(reader));
        }

        return (entries, total);
    }

    public async Task<IReadOnlyList<AuditEntry>> GetAuditEntriesAsync(
        int limit = 100,
        long? afterSequenceId = null,
        CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var clampedLimit = Math.Clamp(limit, 1, 5000);
        var entries = new List<AuditEntry>();

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();

        if (afterSequenceId.HasValue)
        {
            cmd.CommandText = """
                SELECT sequence_id, entry_id, timestamp_utc, actor, actor_role, auth_method,
                       source_ip, action, resource_type, resource_id, outcome, details_json,
                       previous_hash, entry_hash
                FROM audit_ledger
                WHERE sequence_id > $after_sequence_id
                ORDER BY sequence_id ASC
                LIMIT $limit;
                """;
            cmd.Parameters.AddWithValue("$after_sequence_id", afterSequenceId.Value);
        }
        else
        {
            cmd.CommandText = """
                SELECT sequence_id, entry_id, timestamp_utc, actor, actor_role, auth_method,
                       source_ip, action, resource_type, resource_id, outcome, details_json,
                       previous_hash, entry_hash
                FROM audit_ledger
                ORDER BY sequence_id DESC
                LIMIT $limit;
                """;
        }

        cmd.Parameters.AddWithValue("$limit", clampedLimit);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            entries.Add(ReadAuditEntry(reader));
        }

        return entries;
    }

    public Task<AuditVerificationResult> VerifyAuditChainAsync(CancellationToken ct = default) => VerifyAsync(resumeFrom: null, ct);

    /// <summary>Reads the ledger in batches, so memory use does not depend on its size.</summary>
    private async Task<AuditVerificationResult> VerifyAsync(VerifiedChain? resumeFrom, CancellationToken ct)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

        // Taken before the transaction starts, which would not contain an entry that is written in the meantime
        var known = _knownEntry;

        // One read transaction, so the entries and the counter below describe the same moment.
        await using var snapshot = connection.BeginTransaction(deferred: true);
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = snapshot;
        cmd.CommandText = """
            SELECT sequence_id, entry_id, timestamp_utc, actor, actor_role, auth_method,
                   source_ip, action, resource_type, resource_id, outcome, details_json,
                   previous_hash, entry_hash
            FROM audit_ledger
            WHERE sequence_id > $after
            ORDER BY sequence_id ASC;
            """;
        cmd.Parameters.AddWithValue("$after", resumeFrom?.Position.SequenceId ?? 0);

        var startedAt = DateTimeOffset.UtcNow;
        var position = resumeFrom?.Position;
        var result = _hashChain.VerifyChain([], position);
        var batch = new List<AuditEntry>(VerificationBatchSize);
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            var more = true;
            while (more && result.IsValid)
            {
                batch.Clear();
                while (batch.Count < VerificationBatchSize && (more = await reader.ReadAsync(ct).ConfigureAwait(false)))
                {
                    batch.Add(ReadAuditEntry(reader));
                }

                if (batch.Count > 0)
                {
                    result = _hashChain.VerifyChain(batch, position);
                    position = new AuditChainPosition(batch[^1].SequenceId, batch[^1].EntryHash);
                }
            }
        }

        if (result.IsValid)
        {
            // SQLite remembers the highest sequence ID ever issued. A chain that was cut short is otherwise still valid.
            await using var counter = connection.CreateCommand();
            counter.Transaction = snapshot;
            counter.CommandText = "SELECT seq FROM sqlite_sequence WHERE name = 'audit_ledger';";
            var issued = await counter.ExecuteScalarAsync(ct).ConfigureAwait(false) as long? ?? 0;
            if (issued > result.TotalEntries)
            {
                result = result with
                {
                    IsValid = false,
                    FirstBrokenSequenceId = result.TotalEntries + 1,
                    FailureReason = $"Entries are missing from the end: {issued} were written, but the ledger stops at {result.TotalEntries}."
                };
            }
        }

        if (result.IsValid)
        {
            // Neither belongs to the chain, so its hashes say nothing about them
            await using var foreign = connection.CreateCommand();
            foreign.Transaction = snapshot;
            foreign.CommandText = """
                SELECT 'There is an entry with the number ' || sequence_id || ', but the first one is 1.' FROM audit_ledger WHERE sequence_id < 1
                UNION ALL
                SELECT 'The database has a trigger that can change the ledger, which NineLives did not create: ' || name FROM sqlite_master
                WHERE type = 'trigger' AND (tbl_name = 'audit_ledger' COLLATE NOCASE OR sql LIKE '%audit_ledger%' OR sql LIKE '%sqlite_sequence%')
                LIMIT 1;
                """;
            if (await foreign.ExecuteScalarAsync(ct).ConfigureAwait(false) is string reason)
            {
                result = result with { IsValid = false, FailureReason = reason };
            }
        }

        if (result.IsValid)
        {
            await CompareWithKnownEntryAsync(connection, snapshot, known).ConfigureAwait(false);
            result = _replaced is { } reason ? result with { IsValid = false, FailureReason = reason } : result;
        }

        if (result.IsValid && position is not null && !(_knownEntry?.SequenceId > position.SequenceId))
        {
            _knownEntry = position;
        }

        _verifiedChain = result.IsValid && position is not null ? new VerifiedChain(position, resumeFrom?.FullyVerifiedAtUtc ?? startedAt) : null;
        _lastVerification = result;
        return result;
    }

    private sealed record VerifiedChain(AuditChainPosition Position, DateTimeOffset FullyVerifiedAtUtc);

    public async Task<AuditVerificationResult> GetRecentAuditVerificationAsync(TimeSpan maxAge, CancellationToken ct = default)
    {
        if (IsRecent(_lastVerification, maxAge) is { } cached)
        {
            return cached;
        }

        await _verificationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsRecent(_lastVerification, maxAge) is { } shared)
            {
                return shared;
            }

            var resumeFrom = _verifiedChain is { } verified && DateTimeOffset.UtcNow - verified.FullyVerifiedAtUtc < FullVerificationInterval
                ? verified
                : null;
            return await VerifyAsync(resumeFrom, ct).ConfigureAwait(false);
        }
        finally
        {
            _verificationLock.Release();
        }

        static AuditVerificationResult? IsRecent(AuditVerificationResult? result, TimeSpan maxAge) =>
            result is not null && DateTimeOffset.UtcNow - result.VerifiedAtUtc < maxAge ? result : null;
    }

    /// <summary>Records a live write failure immediately so /readyz does not wait for the cached storage probe to expire.</summary>
    public void NoteStorageProblem(string problem)
    {
        if (string.IsNullOrWhiteSpace(problem))
        {
            return;
        }

        var (free, size) = MeasureStorage();
        var health = new StorageHealth(problem, free, size, DateTimeOffset.UtcNow);
        lock (_storageHealthGate)
        {
            _storageHealthVersion++;
            _lastStorageHealth = health;
        }
    }

    private void ClearCachedStorageProblem()
    {
        lock (_storageHealthGate)
        {
            if (_lastStorageHealth?.Problem is not null)
            {
                _storageHealthVersion++;
                _lastStorageHealth = null;
            }
        }
    }

    public async Task<StorageHealth> GetStorageHealthAsync(TimeSpan maxAge, CancellationToken ct = default)
    {
        StorageHealth? Known()
        {
            lock (_storageHealthGate)
            {
                return _lastStorageHealth is { } known && DateTimeOffset.UtcNow - known.CheckedAtUtc < maxAge ? known : null;
            }
        }

        if (Known() is { } recent)
        {
            return recent;
        }

        // Anybody can ask, also many at once
        await _probeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            long versionBefore;
            lock (_storageHealthGate)
            {
                if (_lastStorageHealth is { } cached && DateTimeOffset.UtcNow - cached.CheckedAtUtc < maxAge)
                {
                    return cached;
                }

                versionBefore = _storageHealthVersion;
            }

            var probed = await ProbeStorageAsync(ct).ConfigureAwait(false);
            lock (_storageHealthGate)
            {
                if (_storageHealthVersion == versionBefore)
                {
                    _lastStorageHealth = probed;
                    return probed;
                }

                return _lastStorageHealth ?? probed;
            }
        }
        finally
        {
            _probeLock.Release();
        }
    }

    private async Task<StorageHealth> ProbeStorageAsync(CancellationToken ct)
    {
        const int patienceSeconds = 1;
        var now = DateTimeOffset.UtcNow;
        string? problem = null;
        try
        {
            await EnsureInitializedAsync(ct).ConfigureAwait(false);
            await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();

            // Whoever writes just now shows that it works
            cmd.CommandTimeout = patienceSeconds;
            cmd.CommandText = $"PRAGMA busy_timeout={patienceSeconds * 1000};";
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS write_probe (id INTEGER PRIMARY KEY CHECK (id = 1), written_at_utc TEXT NOT NULL);
                INSERT INTO write_probe VALUES (1, $now) ON CONFLICT (id) DO UPDATE SET written_at_utc = excluded.written_at_utc;
                """;
            cmd.Parameters.AddWithValue("$now", now.ToString("O", CultureInfo.InvariantCulture));
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (SqliteException ex)
        {
            problem = StorageHealth.Describe(ex.SqliteErrorCode);
        }

        var (free, size) = MeasureStorage();
        return new StorageHealth(problem, free, size, now);
    }

    private (long? Free, long? Database) MeasureStorage()
    {
        if (_isMemoryDatabase)
        {
            return (null, null);
        }

        try
        {
            var file = new FileInfo(new SqliteConnectionStringBuilder(_effectiveConnectionString).DataSource);
            var log = new FileInfo(file.FullName + "-wal");
            return (new DriveInfo(file.DirectoryName ?? "/").AvailableFreeSpace, file.Length + (log.Exists ? log.Length : 0));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return (null, null);
        }
    }

    public async Task<IReadOnlyList<CaseWorkload>> GetWorkloadAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            SELECT json_extract(payload_json, '$.assignedTo') COLLATE NOCASE AS person, COUNT(*), SUM(json_extract(payload_json, '$.status') = '{nameof(CaseStatus.Open)}'), SUM(created_at_utc < $yesterday), MIN(created_at_utc)
            FROM cases WHERE json_extract(payload_json, '$.status') IN ('{nameof(CaseStatus.Open)}', '{nameof(CaseStatus.InProgress)}')
            GROUP BY person ORDER BY COUNT(*) DESC, person;
            """;
        cmd.Parameters.AddWithValue("$yesterday", DateTimeOffset.UtcNow.AddDays(-1).ToString("O", CultureInfo.InvariantCulture));
        var people = new List<CaseWorkload>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            people.Add(new CaseWorkload(reader.IsDBNull(0) ? null : reader.GetString(0), reader.GetInt32(1), reader.GetInt32(2), reader.GetInt32(3), ReadTime(reader, 4)!.Value));
        }

        return people;
    }

    public async Task<IReadOnlyList<CaseSource>> GetCaseSourcesAsync(IReadOnlyList<string> names, DateTimeOffset now, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(names);
        const int severalCases = 5;
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();

        // A weekend is shorter than three days. Asked for each kind, the index answers it and no case is read.
        cmd.CommandText = """
            WITH newest AS (
                SELECT column1 AS kind, (SELECT MAX(created_at_utc) FROM cases WHERE json_extract(payload_json, '$.createdBy') = $name AND json_extract(payload_json, '$.source') = column1) AS at
                FROM (VALUES ('Manual'), ('MicrosoftSentinel'), ('SampleUpload')))
            SELECT kind, at,
                   (SELECT COUNT(*) FROM cases WHERE json_extract(payload_json, '$.createdBy') = $name AND json_extract(payload_json, '$.source') = kind AND created_at_utc >= $week),
                   at < $quiet AND (SELECT COUNT(*) FROM cases WHERE json_extract(payload_json, '$.createdBy') = $name AND json_extract(payload_json, '$.source') = kind
                                    AND created_at_utc >= strftime('%Y-%m-%dT%H:%M:%S', at, '-14 days')) >= $several
            FROM newest WHERE at IS NOT NULL ORDER BY kind;
            """;
        cmd.Parameters.AddWithValue("$week", now.AddDays(-7).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$quiet", now.AddDays(-3).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$several", severalCases);
        var name = cmd.Parameters.Add("$name", SqliteType.Text);
        var sources = new List<CaseSource>();
        foreach (var source in names)
        {
            name.Value = source;
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            var before = sources.Count;
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                sources.Add(new CaseSource(source, reader.GetString(0), reader.GetInt32(2), ReadTime(reader, 1), reader.GetBoolean(3)));
            }

            if (sources.Count == before)
            {
                sources.Add(new CaseSource(source, null, 0, null, false));
            }
        }

        return sources;
    }

    public async Task<StoreStatistics> GetStatisticsAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            SELECT
                (SELECT COUNT(*) FROM cases),
                (SELECT COUNT(*) FROM chambers),
                (SELECT COUNT(*) FROM chambers WHERE status IN ({ActiveStatusSql})),
                (SELECT COUNT(*) FROM chambers WHERE status = '{nameof(ChamberStatus.Quarantined)}'),
                (SELECT COUNT(*) FROM chambers WHERE status = '{nameof(ChamberStatus.Terminating)}'),
                (SELECT COUNT(*) FROM cases WHERE json_extract(payload_json, '$.status') IN ('{nameof(CaseStatus.Open)}', '{nameof(CaseStatus.InProgress)}')),
                (SELECT COUNT(*) FROM cases WHERE json_extract(payload_json, '$.status') IN ('{nameof(CaseStatus.Open)}', '{nameof(CaseStatus.InProgress)}')
                    AND json_extract(payload_json, '$.assignedTo') IS NULL);
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        await reader.ReadAsync(ct).ConfigureAwait(false);
        return new StoreStatistics(
            TotalCases: reader.GetInt64(0),
            TotalChambers: reader.GetInt64(1),
            ActiveChambers: reader.GetInt64(2),
            QuarantinedChambers: reader.GetInt64(3),
            TerminatingChambers: reader.GetInt64(4),
            ActiveCases: reader.GetInt64(5),
            UnassignedCases: reader.GetInt64(6));
    }

    public async Task<AuditBacklog?> GetAuditBacklogAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        // The integrity check is cached. Read the cursor, head and oldest pending entry in one SQLite snapshot.
        cmd.CommandText = """
            WITH shipping AS (SELECT (SELECT last_sequence_id FROM audit_shipping WHERE id = 1) AS position)
            SELECT position, COALESCE((SELECT MAX(sequence_id) FROM audit_ledger), 0),
                   (SELECT COUNT(*) FROM audit_ledger WHERE sequence_id > COALESCE(position, 0)),
                   (SELECT timestamp_utc FROM audit_ledger WHERE sequence_id > COALESCE(position, 0) ORDER BY sequence_id LIMIT 1)
            FROM shipping;
            """;
        try
        {
            var measured = DateTimeOffset.UtcNow;
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await reader.ReadAsync(ct).ConfigureAwait(false);
            var position = reader.GetValue(0) as long?;
            var head = reader.GetInt64(1);
            var waiting = reader.GetInt64(2);
            if ((!reader.IsDBNull(0) && position is null) || position < 0 || head - (position ?? 0) != waiting)
            {
                return null;
            }

            return new AuditBacklog(head, position, waiting, ReadTime(reader, 3), measured);
        }
        catch (Exception ex) when (ex is SqliteException or FormatException)
        {
            _logger.LogWarning(ex, "Cannot read the local audit shipping backlog.");
            return null;
        }
    }

    public async Task<long> GetAuditShippingPositionAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT last_sequence_id, COALESCE((SELECT MAX(sequence_id) FROM audit_ledger), 0)
            FROM audit_shipping WHERE id = 1;
            """;
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return 0;
        }

        // An unreadable cursor is not permission to replay the entire ledger.
        return reader.GetValue(0) is long position && position >= 0 && position <= reader.GetInt64(1)
            ? position : throw new InvalidDataException("The audit shipping cursor cannot be reconciled with the ledger.");
    }

    public async Task SetAuditShippingPositionAsync(long sequenceId, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO audit_shipping (id, last_sequence_id) VALUES (1, $sequence_id)
            ON CONFLICT(id) DO UPDATE SET last_sequence_id = excluded.last_sequence_id;
            """;
        cmd.Parameters.AddWithValue("$sequence_id", sequenceId);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        ClearCachedStorageProblem();
    }

    public async Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset expiresAtUtc, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);

        // Sign-out must complete even if the browser navigates away before the response arrives.
        ct = CancellationToken.None;
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO revoked_sessions (session_id, expires_at_unix)
            VALUES ($session_id, $expires_at_unix)
            ON CONFLICT(session_id) DO UPDATE SET expires_at_unix = excluded.expires_at_unix;

            DELETE FROM revoked_sessions WHERE expires_at_unix <= $now_unix;
            """;
        cmd.Parameters.AddWithValue("$session_id", sessionId);
        cmd.Parameters.AddWithValue("$expires_at_unix", expiresAtUtc.ToUnixTimeSeconds() + 1);
        cmd.Parameters.AddWithValue("$now_unix", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

        // Only after the durable write: if it fails, the session still works and the user can sign out again.
        var isNew = _revokedSessions.TryAdd(sessionId, expiresAtUtc);

        // Expired tokens are rejected on their own expiry, so their revocations no longer matter.
        var now = DateTimeOffset.UtcNow;
        foreach (var (id, expiry) in _revokedSessions)
        {
            if (expiry <= now)
            {
                _revokedSessions.TryRemove(id, out _);
            }
        }

        return isNew;
    }

    public async Task RememberIdpSessionAsync(string sessionIndex, string sessionId, DateTimeOffset expiresAtUtc, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO idp_sessions (session_id, index_hash, expires_at_unix)
            VALUES ($session_id, $index_hash, $expires_at_unix)
            ON CONFLICT(session_id) DO UPDATE SET index_hash = excluded.index_hash, expires_at_unix = excluded.expires_at_unix;

            DELETE FROM idp_sessions WHERE expires_at_unix <= $now_unix;
            """;
        cmd.Parameters.AddWithValue("$session_id", sessionId);
        cmd.Parameters.AddWithValue("$index_hash", HashOfIndex(sessionIndex));
        cmd.Parameters.AddWithValue("$expires_at_unix", expiresAtUtc.ToUnixTimeSeconds() + 1);
        cmd.Parameters.AddWithValue("$now_unix", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<(string SessionId, DateTimeOffset ExpiresAtUtc)>> FindIdpSessionsAsync(string sessionIndex, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT session_id, expires_at_unix FROM idp_sessions WHERE index_hash = $index_hash AND expires_at_unix > $now_unix;";
        cmd.Parameters.AddWithValue("$index_hash", HashOfIndex(sessionIndex));
        cmd.Parameters.AddWithValue("$now_unix", DateTimeOffset.UtcNow.ToUnixTimeSeconds());

        var sessions = new List<(string, DateTimeOffset)>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var id = reader.GetString(0);
            if (!IsSessionRevoked(id))
            {
                sessions.Add((id, DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(1))));
            }
        }

        return sessions;
    }

    public async Task RememberSessionAsync(AuthenticatedPrincipal principal, string sourceIp, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        var session = new SignedInSession(principal.SessionId, principal.Email, principal.DisplayName, principal.Roles,
            principal.AuthMethod, sourceIp, principal.IssuedAtUtc, principal.ExpiresAtUtc);
        await SaveSessionAsync(WithActivity(session, principal.IssuedAtUtc), ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<SignedInSession>> GetSessionsAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        var now = _clock.GetUtcNow();
        return [.. _sessions.Values.Where(s => IsActive(s, now)).OrderByDescending(s => s.SignedInAtUtc)];
    }

    // Whoever knows an index can end the session, so a copy of the database must not give them away
    private static string HashOfIndex(string sessionIndex) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sessionIndex)));

    public bool IsSessionRevoked(string sessionId) => _revokedSessions.ContainsKey(sessionId);

    public async Task RecordSessionsEndedAsync(string person, DateTimeOffset endedAtUtc, CancellationToken ct = default, bool endOwned = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(person);
        ct = CancellationToken.None;
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var normalized = person.Trim();
        var utc = endedAtUtc.ToUniversalTime();
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO ended_people (person, ended_at_utc) VALUES ($person, $ended_at_utc)
            ON CONFLICT(person) DO UPDATE SET ended_at_utc = CASE WHEN excluded.ended_at_utc > ended_people.ended_at_utc THEN excluded.ended_at_utc ELSE ended_people.ended_at_utc END;
            """;
        cmd.Parameters.AddWithValue("$person", normalized);
        cmd.Parameters.AddWithValue("$ended_at_utc", utc.ToString("O", CultureInfo.InvariantCulture));
        // Commit the cutoff and work for the reaper together. Never wait for a provider at sign-in.
        using var transaction = connection.BeginTransaction();
        cmd.Transaction = transaction;
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (endOwned)
        {
            // SQLite NOCASE folds ASCII only. Match the identity comparison used at sign-in.
            connection.CreateCollation("NL_PERSON", StringComparer.OrdinalIgnoreCase.Compare);
            cmd.CommandText = """
                INSERT OR IGNORE INTO role_cleanup(chamber_id)
                SELECT chamber_id FROM chambers WHERE status IN ('Running','Provisioning')
                    AND json_extract(payload_json, '$.createdBy') = $person COLLATE NL_PERSON;
                """;
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        transaction.Commit();

        _endedPeople.AddOrUpdate(normalized, utc, (_, existing) => utc > existing ? utc : existing);
    }

    public async Task<EmergencyUse?> PendingEmergencyUseAsync(CancellationToken ct)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT e.entry_id, e.actor, e.timestamp_utc, count(*) OVER ()
            FROM audit_ledger e WHERE e.action = 'session.emergency'
                AND NOT EXISTS (SELECT 1 FROM audit_ledger a WHERE a.action = 'session.emergency.acknowledged'
                    AND a.resource_id = e.entry_id)
            ORDER BY e.sequence_id LIMIT 1;
            """;
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false)
            ? new EmergencyUse(reader.GetString(0), reader.GetString(1), reader.GetDateTimeOffset(2), reader.GetInt32(3))
            : null;
    }

    public async Task<HashSet<string>> WorkspacesToEndAsync(CancellationToken ct)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT chamber_id FROM role_cleanup;";
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        while (await reader.ReadAsync(ct).ConfigureAwait(false)) ids.Add(reader.GetString(0));
        return ids;
    }

    public async Task<bool> IsRoleCleanupPendingAsync(string chamberId, CancellationToken ct)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM role_cleanup WHERE chamber_id = $id;";
        cmd.Parameters.AddWithValue("$id", chamberId);
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is not null;
    }

    public DateTimeOffset? GetSessionsEndedBefore(string person) =>
        !string.IsNullOrWhiteSpace(person) && _endedPeople.TryGetValue(person.Trim(), out var endedAt) ? endedAt : null;

    private async Task LoadRevokedSessionsAsync(SqliteConnection connection, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT session_id, expires_at_unix FROM revoked_sessions WHERE expires_at_unix > $now_unix;";
        cmd.Parameters.AddWithValue("$now_unix", DateTimeOffset.UtcNow.ToUnixTimeSeconds());

        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                _revokedSessions[reader.GetString(0)] = DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(1));
            }
        }

        await using var ended = connection.CreateCommand();
        ended.CommandText = "SELECT person, ended_at_utc FROM ended_people;";
        await using var endedReader = await ended.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await endedReader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (DateTimeOffset.TryParse(endedReader.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at))
            {
                _endedPeople.AddOrUpdate(endedReader.GetString(0), at, (_, existing) => at > existing ? at : existing);
            }
        }
    }

    public async Task SaveCaseAsync(InvestigationCase investigationCase, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await WriteCaseAsync(connection, transaction: null, investigationCase, ct).ConfigureAwait(false);
        ClearCachedStorageProblem();
    }

    public async Task<IReadOnlyList<string>> FindCasesWithBlockAsync(string indicator, DateTimeOffset now, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        var canonical = SentLink.Of(indicator);
        // For URLs, match candidate cases by scheme+host+path prefix (up to '?' or '#') so two cases whose raw URLs
        // differed only by stripped personal-token query params or fragments both qualify before C# verifies exact
        // SentLink.Of equality in FindOtherCaseWithBlockAsync.
        var isUrl = canonical.Contains("://", StringComparison.Ordinal);
        var urlPrefix = isUrl && canonical.IndexOf('?') is >= 0 and var q ? canonical[..q] : canonical;
        command.CommandText = isUrl
            ? $"""
                SELECT DISTINCT c.case_id FROM case_values v JOIN cases c ON c.case_id = v.case_id
                WHERE (v.value = lower($prefix)
                       OR (v.value >= lower($prefix) || '?' AND v.value < lower($prefix) || '@')
                       OR (v.value >= lower($prefix) || '#' AND v.value < lower($prefix) || '$'))
                  AND v.kind = {CaseIndex.Indicator}
                  AND EXISTS (SELECT 1 FROM {ActiveBlockSql("c", "$now")}
                              AND substr(lower(json_extract(b.value, '$.value')) || '#', 1, length($prefix) + 1) IN (lower($prefix) || '#', lower($prefix) || '?'));
                """
            : $"""
                SELECT DISTINCT c.case_id FROM case_values v JOIN cases c ON c.case_id = v.case_id
                WHERE v.value = lower($prefix) AND v.kind = {CaseIndex.Indicator}
                  AND EXISTS (SELECT 1 FROM {ActiveBlockSql("c", "$now")} AND lower(json_extract(b.value, '$.value')) = lower($prefix));
                """;
        command.Parameters.AddWithValue("$prefix", urlPrefix);
        command.Parameters.AddWithValue("$now", now.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        var cases = new List<string>();
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            cases.Add(reader.GetString(0));
        }

        return cases;
    }

    public async Task<IReadOnlyList<RemovedEmailRecord>> FindRemovedEmailsInOtherCasesAsync(
        string excludeCaseId,
        IReadOnlyList<EmailCopyReference> copies,
        CancellationToken ct = default)
    {
        var validCopies = copies
            .Where(c => c is not null && !string.IsNullOrWhiteSpace(c.NetworkMessageId) && !string.IsNullOrWhiteSpace(c.Recipient))
            .ToList();
        if (validCopies.Count == 0)
        {
            return [];
        }

        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        // Exact PK point lookup when recipient is ASCII (SQLite lower() matches OrdinalIgnoreCase); for non-ASCII recipients,
        // scan by leading PK column network_message_id and match recipient with full Unicode OrdinalIgnoreCase in C#.
        command.CommandText = """
            SELECT DISTINCT r.case_id, r.network_message_id, r.recipient, r.removed_by, r.removed_at_utc
            FROM json_each($pairs) p
            JOIN case_removed_emails r
              ON r.network_message_id = lower(json_extract(p.value, '$.n'))
             AND (json_extract(p.value, '$.a') = 0 OR r.recipient = lower(json_extract(p.value, '$.r')))
            WHERE r.case_id <> $exclude_case_id;
            """;

        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartArray();
            foreach (var copy in validCopies)
            {
                writer.WriteStartObject();
                writer.WriteString("n", copy.NetworkMessageId);
                writer.WriteString("r", copy.Recipient);
                writer.WriteNumber("a", copy.Recipient.All(char.IsAscii) ? 1 : 0);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
        }

        command.Parameters.AddWithValue("$pairs", Encoding.UTF8.GetString(buffer.ToArray()));
        command.Parameters.AddWithValue("$exclude_case_id", excludeCaseId);

        var matches = new List<RemovedEmailRecord>();
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var networkMessageId = reader.GetString(1);
            var recipient = reader.GetString(2);
            if (!validCopies.Any(c =>
                    string.Equals(c.NetworkMessageId, networkMessageId, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(c.Recipient, recipient, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (DateTimeOffset.TryParse(
                    reader.GetString(4),
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var removedAtUtc))
            {
                matches.Add(new RemovedEmailRecord(
                    CaseId: reader.GetString(0),
                    NetworkMessageId: networkMessageId,
                    Recipient: recipient,
                    RemovedBy: reader.GetString(3),
                    RemovedAtUtc: removedAtUtc));
            }
        }

        return matches;
    }

    /// <summary>The blocks of a case that still have an effect in Defender, called "b".</summary>
    private static string ActiveBlockSql(string cases, string now) => $"""
        json_each({cases}.payload_json, '$.defenderBlocks') b
        WHERE json_extract(b.value, '$.succeeded') AND json_extract(b.value, '$.removedAtUtc') IS NULL AND julianday(json_extract(b.value, '$.expiresAtUtc')) > julianday({now})
        """;

    /// <summary>The emails that a case can still have put back. Exchange keeps them for 30 days at most.</summary>
    private static string RemovedEmailSql(string cases) => $"""
        json_each({cases}.payload_json, '$.emailCopies.copies') e
        WHERE json_extract(e.value, '$.removedAtUtc') IS NOT NULL AND json_extract(e.value, '$.returnedAtUtc') IS NULL AND julianday(json_extract(e.value, '$.removedAtUtc')) > julianday('now', '-30 days')
        """;

    public async Task<bool> DeleteCaseAsync(string caseId, string reason, AuditActor actor)
    {
        await _caseUpdateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            string? obstacle = null;
            var isDeleted = await AppendAuditAsync(async (connection, transaction) =>
                {
                    await using var command = connection.CreateCommand();
                    command.Transaction = transaction;
                    command.Parameters.AddWithValue("$case_id", caseId);
                    command.CommandText = $"""
                        SELECT EXISTS (SELECT 1 FROM chambers c WHERE c.case_id = cases.case_id AND c.status IN ({ActiveStatusSql})),
                               EXISTS (SELECT 1 FROM {ActiveBlockSql("cases", "'now'")}),
                               EXISTS (SELECT 1 FROM {RemovedEmailSql("cases")}),
                               EXISTS (SELECT 1 FROM chambers c WHERE c.case_id = cases.case_id AND {ManualEndSql})
                        FROM cases WHERE case_id = $case_id;
                        """;
                    await using (var reader = await command.ExecuteReaderAsync(CancellationToken.None).ConfigureAwait(false))
                    {
                        if (!await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false))
                        {
                            return null;
                        }

                        // Nobody could undo these any more without the case
                        obstacle = reader.GetBoolean(0) ? "A chamber of this case is still running. Burn it first."
                            : reader.GetBoolean(3) ? "A workspace launch needs a provider check. Review Unconfirmed workspaces in Detonation chambers first."
                            : reader.GetBoolean(1) ? "Defender still blocks indicators of this case. Remove the blocks first, or wait until they expire."
                            : reader.GetBoolean(2) ? "Emails were removed from mailboxes, and only this case knows how to put them back. That is possible for 30 days."
                            : null;
                    }

                    if (obstacle is not null)
                    {
                        return null;
                    }

                    var deleted = await ReadCaseAsync(connection, transaction, caseId, CancellationToken.None).ConfigureAwait(false);

                    // Zeros over the content instead of only forgetting where it is
                    command.CommandText = "PRAGMA secure_delete=ON; DELETE FROM cases WHERE case_id = $case_id; DELETE FROM chambers WHERE case_id = $case_id RETURNING chamber_id;";
                    var chambers = new List<string>();
                    await using (var reader = await command.ExecuteReaderAsync(CancellationToken.None).ConfigureAwait(false))
                    {
                        do
                        {
                            while (await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false))
                            {
                                // The pragma answers, too
                                if (reader.GetName(0) == "chamber_id")
                                {
                                    chambers.Add(reader.GetString(0));
                                }
                            }
                        }
                        while (await reader.NextResultAsync(CancellationToken.None).ConfigureAwait(false));
                    }

                    return EntryText.From(new LedgerEntry(actor, "case.delete", "InvestigationCase", caseId, "Success", new()
                    {
                        ["reason"] = reason,
                        ["chambers"] = string.Join(", ", chambers),
                        ["source"] = deleted?.Source ?? string.Empty,
                        ["status"] = deleted?.Resolution is { } resolution ? $"Closed as {resolution.Classification}" : deleted?.Status.ToString() ?? string.Empty,
                        ["createdAtUtc"] = deleted?.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture) ?? string.Empty
                    }));
                }).ConfigureAwait(false) is not null;
            if (obstacle is not null)
            {
                throw new InvalidOperationException(obstacle);
            }

            if (isDeleted && !_isMemoryDatabase)
            {
                await CheckpointTruncateAsync(requestClean: true).ConfigureAwait(false);
            }

            return isDeleted;
        }
        finally
        {
            _caseUpdateLock.Release();
        }
    }

    public async Task<int> DeleteClosedCasesAsync(DateTimeOffset unchangedSince, int limit, CancellationToken ct = default)
    {
        // The write is not cancelled half-way
        ct.ThrowIfCancellationRequested();
        await _caseUpdateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var count = 0;
            await AppendAuditAsync(async (connection, transaction) =>
                {
                    async Task<List<string>> RunAsync(string sql)
                    {
                        await using var command = connection.CreateCommand();
                        command.Transaction = transaction;
                        command.CommandText = sql;
                        command.Parameters.AddWithValue("$before", unchangedSince.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
                        command.Parameters.AddWithValue("$limit", limit);
                        await using var reader = await command.ExecuteReaderAsync(CancellationToken.None).ConfigureAwait(false);
                        var ids = new List<string>();
                        while (await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false))
                        {
                            ids.Add(reader.GetString(0));
                        }

                        return ids;
                    }

                    var cases = await RunAsync($"""
                        DELETE FROM cases WHERE case_id IN (
                            SELECT case_id FROM cases
                            WHERE updated_at_utc < $before AND json_extract(payload_json, '$.status') = '{nameof(CaseStatus.Closed)}'
                              AND NOT EXISTS (SELECT 1 FROM chambers c WHERE c.case_id = cases.case_id AND (c.status IN ({ActiveStatusSql}) OR ({ManualEndSql})))
                              AND NOT EXISTS (SELECT 1 FROM {ActiveBlockSql("cases", "'now'")})
                              AND NOT EXISTS (SELECT 1 FROM {RemovedEmailSql("cases")})
                            ORDER BY updated_at_utc LIMIT $limit)
                        RETURNING case_id;
                        """).ConfigureAwait(false);

                    // Also those that were launched without a case
                    var chambers = await RunAsync($"""
                        DELETE FROM chambers WHERE chamber_id IN (
                            SELECT chamber_id FROM chambers c
                            WHERE created_at_utc < $before AND status NOT IN ({ActiveStatusSql}) AND NOT ({ManualEndSql})
                              AND NOT EXISTS (SELECT 1 FROM cases WHERE cases.case_id = c.case_id)
                            LIMIT $limit)
                        RETURNING chamber_id;
                        """).ConfigureAwait(false);
                    count = cases.Count + chambers.Count;
                    return count == 0 ? null : EntryText.From(new LedgerEntry(
                        AuditActor.System("case-retention"), "case.delete", "InvestigationCase", "closed-cases", "Success",
                        new Dictionary<string, string>
                        {
                            ["unchangedSince"] = unchangedSince.ToString("O", CultureInfo.InvariantCulture),
                            ["caseCount"] = cases.Count.ToString(CultureInfo.InvariantCulture),
                            ["cases"] = string.Join(", ", cases),
                            ["chamberCount"] = chambers.Count.ToString(CultureInfo.InvariantCulture),
                            ["chambers"] = string.Join(", ", chambers)
                        }));
                }).ConfigureAwait(false);
            if (count > 0 && !_isMemoryDatabase)
            {
                // What was deleted is also in the file next to the database until that is emptied
                await CheckpointTruncateAsync(requestClean: false).ConfigureAwait(false);
            }

            return count;
        }
        finally
        {
            _caseUpdateLock.Release();
        }
    }

    public async Task<InvestigationCase?> UpdateCaseAsync(
        string caseId,
        Func<InvestigationCase, InvestigationCase> change,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(change);
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        // One writer at a time in this process; the immediate transaction covers any other process on the same file.
        await _caseUpdateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var transaction = connection.BeginTransaction(deferred: false);

            if (await ReadCaseAsync(connection, transaction, caseId, ct).ConfigureAwait(false) is not { } current)
            {
                return null;
            }

            var updated = change(current) with { UpdatedAtUtc = NextTime() };
            updated = await WriteCaseAsync(connection, transaction, updated, ct).ConfigureAwait(false);
            await transaction.CommitAsync(ct).ConfigureAwait(false);
            ClearCachedStorageProblem();
            return updated;
        }
        finally
        {
            _caseUpdateLock.Release();
        }
    }

    public Task<InvestigationCase?> UpdateCaseAsync(
        string caseId,
        Func<InvestigationCase, InvestigationCase> change,
        Func<InvestigationCase, LedgerEntry?> describe,
        CancellationToken ct = default) =>
        UpdateCaseCoreAsync(caseId, change, describe, secureOverwrite: false, ct);

    public Task<InvestigationCase?> UpdateCaseSecurelyAsync(
        string caseId,
        Func<InvestigationCase, InvestigationCase> change,
        Func<InvestigationCase, LedgerEntry?> describe,
        CancellationToken ct = default) =>
        UpdateCaseCoreAsync(caseId, change, describe, secureOverwrite: true, ct);

    private async Task<InvestigationCase?> UpdateCaseCoreAsync(
        string caseId,
        Func<InvestigationCase, InvestigationCase> change,
        Func<InvestigationCase, LedgerEntry?> describe,
        bool secureOverwrite,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(describe);

        await _caseUpdateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            InvestigationCase? result = null;
            var written = await AppendAuditAsync(async (connection, transaction) =>
            {
                result = await ReadCaseAsync(connection, transaction, caseId, CancellationToken.None).ConfigureAwait(false);
                if (result is null)
                {
                    return null;
                }

                var updated = change(result) with { UpdatedAtUtc = NextTime() };
                if (describe(updated) is not { } entry)
                {
                    return null;
                }

                if (secureOverwrite)
                {
                    await using var secure = connection.CreateCommand();
                    secure.Transaction = transaction;
                    secure.CommandText = "PRAGMA secure_delete=ON;";
                    await secure.ExecuteNonQueryAsync(CancellationToken.None).ConfigureAwait(false);
                }

                result = await WriteCaseAsync(connection, transaction, updated, CancellationToken.None).ConfigureAwait(false);
                return EntryText.From(entry);
            }).ConfigureAwait(false) is not null;

            if (written && secureOverwrite && !_isMemoryDatabase)
            {
                await CheckpointTruncateAsync(requestClean: true).ConfigureAwait(false);
            }

            return result;
        }
        finally
        {
            _caseUpdateLock.Release();
        }
    }

    private async Task CheckpointTruncateAsync(bool requestClean)
    {
        await using var connection = await OpenConnectionAsync(CancellationToken.None).ConfigureAwait(false);
        if (requestClean && !_overwritesDeleted)
        {
            await using var mark = connection.CreateCommand();
            mark.CommandText = "PRAGMA user_version = 2;";
            await mark.ExecuteNonQueryAsync(CancellationToken.None).ConfigureAwait(false);
        }

        const int maxAttempts = 4;
        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            await using var checkpoint = connection.CreateCommand();
            checkpoint.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            await using var reader = await checkpoint.ExecuteReaderAsync(CancellationToken.None).ConfigureAwait(false);
            var busy = await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false) ? reader.GetInt32(0) : 0;
            if (busy == 0)
            {
                return;
            }

            if (attempt < maxAttempts)
            {
                await Task.Delay(100, CancellationToken.None).ConfigureAwait(false);
            }
        }

        _logger.LogWarning("WAL truncation is pending after deletion or personal-data redaction because another reader is active; freed pages will be truncated on the next checkpoint or restart.");
    }

    public async Task<long> CountUncheckedCalendarInvitesAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        return await CountUncheckedCalendarInvitesAsync(connection, ct).ConfigureAwait(false);
    }

    private static async Task<long> CountUncheckedCalendarInvitesAsync(SqliteConnection connection, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM case_unchecked_ics;";
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
    }

    public async Task<InvestigationCase> CreateCaseAsync(InvestigationCase investigationCase, LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        ArgumentNullException.ThrowIfNull(entry);
        ct.ThrowIfCancellationRequested();
        await AppendAuditAsync(async (connection, transaction) =>
        {
            // Here and not only before the checks: the same alert can arrive twice within a second
            if (investigationCase.ExternalId is { } externalId && await FindByExternalIdAsync(connection, transaction, investigationCase.CreatedBy, externalId, investigationCase.Source == InvestigationCase.UploadSource ? investigationCase.ArtifactAnalyses[0].Sha256 : null, CancellationToken.None).ConfigureAwait(false) is { } earlier)
            {
                investigationCase = earlier;
                return null;
            }

            var now = NextTime();
            investigationCase = investigationCase with
            {
                CreatedAtUtc = now,
                UpdatedAtUtc = now,
                TriagedAtUtc = investigationCase.TriagedAtUtc is null ? null : now
            };
            investigationCase = await WriteCaseAsync(connection, transaction, investigationCase, CancellationToken.None).ConfigureAwait(false);
            return EntryText.From(entry);
        }).ConfigureAwait(false);
        return investigationCase;
    }

    public async Task<InvestigationCase?> FindByExternalIdAsync(string createdBy, string externalId, string? fileSha256, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        return await FindByExternalIdAsync(connection, null, createdBy, externalId, fileSha256, ct).ConfigureAwait(false);
    }

    private static async Task<InvestigationCase?> FindByExternalIdAsync(SqliteConnection connection, SqliteTransaction? transaction, string createdBy, string externalId, string? fileSha256, CancellationToken ct)
    {
        await using var select = connection.CreateCommand();
        select.Transaction = transaction;
        select.CommandText = """
            SELECT payload_json FROM cases
            WHERE json_extract(payload_json, '$.externalId') IS NOT NULL AND json_extract(payload_json, '$.externalId') = $external_id AND json_extract(payload_json, '$.createdBy') = $created_by
              AND iif($sha256 IS NULL, json_extract(payload_json, '$.source') <> $upload, EXISTS (SELECT 1 FROM json_each(payload_json, '$.artifactAnalyses') a WHERE json_extract(a.value, '$.sha256') = $sha256))
            ORDER BY created_at_utc LIMIT 1;
            """;
        select.Parameters.AddWithValue("$external_id", externalId);
        select.Parameters.AddWithValue("$created_by", createdBy);
        select.Parameters.AddWithValue("$sha256", (object?)fileSha256 ?? DBNull.Value);
        select.Parameters.AddWithValue("$upload", InvestigationCase.UploadSource);
        return await select.ExecuteScalarAsync(ct).ConfigureAwait(false) is string payloadJson
            ? JsonSerializer.Deserialize(payloadJson, NineLivesJsonContext.Default.InvestigationCase)
            : null;
    }

    /// <summary>
    /// When the clock was set back a little while NineLives was stopped, new changes still get later times than the ones that a
    /// script has read already. With one that was wrong by more, the times would stay wrong for as long, so that is left alone.
    /// </summary>
    private async Task LoadNewestTimeAsync(SqliteConnection connection, CancellationToken ct)
    {
        var tolerance = TimeSpan.FromHours(1);
        await using var select = connection.CreateCommand();
        select.CommandText = "SELECT max(updated_at_utc) FROM cases;";
        if (await select.ExecuteScalarAsync(ct).ConfigureAwait(false) is string text &&
            DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var newest) && newest < DateTimeOffset.UtcNow + tolerance)
        {
            _newestCase = newest;
        }
    }

    /// <summary>
    /// Only inside a transaction that writes. Nobody else writes then, so whoever reads the cases in the order of their creation
    /// or of their last change never finds a new time in front of an old one, and no time twice.
    /// </summary>
    private DateTimeOffset NextTime()
    {
        var now = DateTimeOffset.UtcNow;
        return _newestCase = now > _newestCase ? now : _newestCase.AddTicks(1);
    }

    private static async Task<InvestigationCase?> ReadCaseAsync(SqliteConnection connection, SqliteTransaction? transaction, string caseId, CancellationToken ct)
    {
        await using var select = connection.CreateCommand();
        select.Transaction = transaction;
        select.CommandText = "SELECT payload_json FROM cases WHERE case_id = $case_id LIMIT 1;";
        select.Parameters.AddWithValue("$case_id", caseId);
        return await select.ExecuteScalarAsync(ct).ConfigureAwait(false) is string payloadJson
            ? JsonSerializer.Deserialize(payloadJson, NineLivesJsonContext.Default.InvestigationCase)
            : null;
    }

    private static async Task<InvestigationCase> WriteCaseAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        InvestigationCase investigationCase,
        CancellationToken ct)
    {
        var campaignKey = Workflow.SameEmail.CampaignKeyOf(investigationCase);
        if (!string.Equals(investigationCase.CampaignKey, campaignKey, StringComparison.Ordinal))
        {
            investigationCase = investigationCase with { CampaignKey = campaignKey };
        }

        var payloadJson = JsonSerializer.Serialize(investigationCase, NineLivesJsonContext.Default.InvestigationCase);

        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = """
            INSERT INTO cases (
                case_id,
                created_at_utc,
                updated_at_utc,
                sentinel_incident_id,
                verdict,
                risk_score,
                payload_json
            ) VALUES (
                $case_id,
                $created_at_utc,
                $updated_at_utc,
                $sentinel_incident_id,
                $verdict,
                $risk_score,
                $payload_json
            )
            ON CONFLICT(case_id) DO UPDATE SET
                updated_at_utc = excluded.updated_at_utc,
                sentinel_incident_id = excluded.sentinel_incident_id,
                verdict = excluded.verdict,
                risk_score = excluded.risk_score,
                payload_json = excluded.payload_json;
            """;

        cmd.Parameters.AddWithValue("$case_id", investigationCase.CaseId);
        cmd.Parameters.AddWithValue("$created_at_utc", investigationCase.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$updated_at_utc", investigationCase.UpdatedAtUtc.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$sentinel_incident_id", (object?)investigationCase.SentinelIncidentId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$verdict", investigationCase.Verdict.ToString());
        cmd.Parameters.AddWithValue("$risk_score", investigationCase.RiskScore);
        cmd.Parameters.AddWithValue("$payload_json", payloadJson);

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return investigationCase;
    }

    public async Task<InvestigationCase?> GetCaseAsync(string caseId, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        return await ReadCaseAsync(connection, transaction: null, caseId, ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<InvestigationCase>> FindRecentCasesByIncidentAsync(string incidentId, DateTimeOffset sinceUtc, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT payload_json
            FROM cases
            WHERE sentinel_incident_id = $incident_id AND created_at_utc >= $since_utc
            ORDER BY created_at_utc DESC
            LIMIT 50;
            """;
        cmd.Parameters.AddWithValue("$incident_id", incidentId);
        cmd.Parameters.AddWithValue("$since_utc", sinceUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        var cases = new List<InvestigationCase>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (JsonSerializer.Deserialize(reader.GetString(0), NineLivesJsonContext.Default.InvestigationCase) is { } found)
            {
                cases.Add(found);
            }
        }

        return cases;
    }

    public async Task<(IReadOnlyList<InvestigationCase> Cases, int Total)> FindCasesByCampaignKeyAsync(string campaignKey, int limit = 200, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(campaignKey))
        {
            return ([], 0);
        }

        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

        int total;
        await using (var countCmd = connection.CreateCommand())
        {
            countCmd.CommandText = "SELECT COUNT(*) FROM cases WHERE CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') END = $campaign_key;";
            countCmd.Parameters.AddWithValue("$campaign_key", campaignKey);
            total = Convert.ToInt32(await countCmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }

        if (total == 0)
        {
            return ([], 0);
        }

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT payload_json FROM cases
            WHERE CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') END = $campaign_key
            ORDER BY CASE WHEN json_extract(payload_json, '$.reporterAnswer') IS NULL THEN 0 ELSE 1 END, created_at_utc DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$campaign_key", campaignKey);
        cmd.Parameters.AddWithValue("$limit", Math.Clamp(limit, 1, CaseQuery.MaxPage + 1));

        var results = new List<InvestigationCase>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (JsonSerializer.Deserialize(reader.GetString(0), NineLivesJsonContext.Default.InvestigationCase) is { } found)
            {
                results.Add(found);
            }
        }

        return (results, total);
    }

    public async Task<(IReadOnlyList<InvestigationCase> Cases, int Total, int SameTitleTotal)> FindOpenCampaignCasesAsync(
        string campaignKey,
        string excludeCaseId,
        string title,
        string? assignedTo,
        string severity,
        string? latestHandoverNote,
        int limit = 200,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(campaignKey))
        {
            return ([], 0, 0);
        }

        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);

        // Mirror SameEmail.CanBeClosedWith exactly so assigned, handed-over, or API-key-noted campaign reports
        // neither starve unassigned closable batches nor skew moreIdentical / others counts.
        const string latestHandoverExpr = $"""
            coalesce((SELECT json_extract(value, '$.comment') FROM json_each(payload_json, '$.activity')
                      WHERE json_extract(value, '$.comment') IS NOT NULL
                        AND json_extract(value, '$.summary') = '{CaseActivity.HandoverNoteSummary}'
                      ORDER BY key DESC LIMIT 1), '')
            """;

        const string initialReportOnlyExpr = """
            (coalesce(json_array_length(payload_json, '$.activity'), 0) = 0
             OR (json_array_length(payload_json, '$.activity') = 1
                 AND json_extract(payload_json, '$.reporter') IS NOT NULL
                 AND json_extract(payload_json, '$.activity[0].summary') GLOB 'Reported by *'
                 AND json_extract(payload_json, '$.activity[0].comment') IS NULL))
            """;

        var whereClosableOpen = $"""
            case_id <> $exclude_id
            AND CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') END = $campaign_key
            AND json_extract(payload_json, '$.status') = 'Open'
            AND json_extract(payload_json, '$.reporter.message') IS NULL
            AND json_extract(payload_json, '$.firstLookUtc') IS NULL
            AND json_extract(payload_json, '$.reporterAnswer') IS NULL
            AND json_extract(payload_json, '$.exposure') IS NULL
            AND json_extract(payload_json, '$.emailCopies') IS NULL
            AND json_extract(payload_json, '$.defenderBlocks') IS NULL
            AND coalesce(json_array_length(payload_json, '$.chambers'), 0) = 0
            AND coalesce(json_extract(payload_json, '$.reopenCount'), 0) = 0
            AND NOT EXISTS (
                SELECT 1 FROM json_each(payload_json, '$.activity')
                WHERE NOT (
                    (key = 0 AND json_extract(payload_json, '$.reporter') IS NOT NULL
                         AND json_extract(value, '$.summary') GLOB 'Reported by *'
                         AND json_extract(value, '$.comment') IS NULL)
                    OR json_extract(value, '$.summary') GLOB 'Assigned to *'
                    OR json_extract(value, '$.summary') IN ('Cleared the assignee', '{CaseActivity.HandoverNoteSummary}')
                )
            )
            AND (
                (json_extract(payload_json, '$.assignedTo') IS NULL AND {initialReportOnlyExpr})
                OR (
                    lower(coalesce(json_extract(payload_json, '$.assignedTo'), '')) = lower($assigned_to)
                    AND coalesce(json_extract(payload_json, '$.severity'), '') = $severity
                    AND {latestHandoverExpr} = $handover_note
                )
            )
            """;

        void AddParameters(SqliteCommand command)
        {
            command.Parameters.AddWithValue("$campaign_key", campaignKey);
            command.Parameters.AddWithValue("$exclude_id", excludeCaseId);
            command.Parameters.AddWithValue("$assigned_to", assignedTo ?? string.Empty);
            command.Parameters.AddWithValue("$severity", severity ?? string.Empty);
            command.Parameters.AddWithValue("$handover_note", latestHandoverNote ?? string.Empty);
        }

        int total;
        int sameTitleTotal;
        await using (var countCmd = connection.CreateCommand())
        {
            countCmd.CommandText = $"""
                SELECT COUNT(*), coalesce(SUM(CASE WHEN json_extract(payload_json, '$.title') = $title THEN 1 ELSE 0 END), 0)
                FROM cases WHERE {whereClosableOpen};
                """;
            AddParameters(countCmd);
            countCmd.Parameters.AddWithValue("$title", title);
            await using var countReader = await countCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await countReader.ReadAsync(ct).ConfigureAwait(false);
            total = countReader.GetInt32(0);
            sameTitleTotal = countReader.GetInt32(1);
        }

        if (total == 0)
        {
            return ([], 0, 0);
        }

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            SELECT payload_json FROM cases
            WHERE {whereClosableOpen}
            ORDER BY created_at_utc DESC
            LIMIT $limit;
            """;
        AddParameters(cmd);
        cmd.Parameters.AddWithValue("$limit", Math.Clamp(limit, 1, CaseQuery.MaxPage + 1));

        var results = new List<InvestigationCase>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (JsonSerializer.Deserialize(reader.GetString(0), NineLivesJsonContext.Default.InvestigationCase) is { } found)
            {
                results.Add(found);
            }
        }

        return (results, total, sameTitleTotal);
    }

    public async Task<int> CountCampaignSiblingsAsync(string campaignKey, string excludeCaseId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(campaignKey))
        {
            return 0;
        }

        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT COUNT(*) FROM cases
            WHERE case_id <> $exclude_id
              AND CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') END = $campaign_key;
            """;
        cmd.Parameters.AddWithValue("$campaign_key", campaignKey);
        cmd.Parameters.AddWithValue("$exclude_id", excludeCaseId);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
    }

    public async Task<int> CountUnansweredCampaignCasesAsync(string campaignKey, string excludeCaseId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(campaignKey))
        {
            return 0;
        }

        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT COUNT(*) FROM cases
            WHERE case_id <> $exclude_id
              AND CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') END = $campaign_key
              AND json_extract(payload_json, '$.reporterAnswer') IS NULL
              AND (json_extract(payload_json, '$.reporter') IS NOT NULL
                   OR EXISTS (SELECT 1 FROM json_each(payload_json, '$.artifactAnalyses') a WHERE json_extract(a.value, '$.email') IS NOT NULL));
            """;
        cmd.Parameters.AddWithValue("$campaign_key", campaignKey);
        cmd.Parameters.AddWithValue("$exclude_id", excludeCaseId);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
    }

    private async Task BackfillCampaignKeysAsync(SqliteConnection connection, CancellationToken ct)
    {
        // Populate campaignKey in bounded batches for reported-email cases created by an older version before this field existed.
        const int batchSize = 500;
        var afterCaseId = string.Empty;
        while (true)
        {
            var batch = new List<(string CaseId, string PayloadJson)>(batchSize);
            await using (var select = connection.CreateCommand())
            {
                select.CommandText = """
                    SELECT case_id, payload_json FROM cases
                    WHERE case_id > $after_case_id
                      AND CASE WHEN json_valid(payload_json)
                               THEN json_extract(payload_json, '$.campaignKey') IS NULL
                                    AND EXISTS (
                                        SELECT 1 FROM json_each(payload_json, '$.artifactAnalyses') a
                                        WHERE json_extract(a.value, '$.email.fingerprint') IS NOT NULL
                                    )
                               ELSE 0 END
                    ORDER BY case_id
                    LIMIT $limit;
                    """;
                select.Parameters.AddWithValue("$after_case_id", afterCaseId);
                select.Parameters.AddWithValue("$limit", batchSize);
                await using var reader = await select.ExecuteReaderAsync(ct).ConfigureAwait(false);
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    batch.Add((reader.GetString(0), reader.GetString(1)));
                }
            }

            if (batch.Count == 0)
            {
                break;
            }

            afterCaseId = batch[^1].CaseId;
            await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var (caseId, payload) in batch)
            {
                InvestigationCase? existing;
                try
                {
                    existing = JsonSerializer.Deserialize(payload, NineLivesJsonContext.Default.InvestigationCase);
                }
                catch (JsonException ex)
                {
                    _logger.LogWarning(ex, "Could not deserialize case {CaseId} while backfilling campaignKey; skipping.", caseId);
                    continue;
                }

                if (existing is null || Workflow.SameEmail.CampaignKeyOf(existing) is not { } key)
                {
                    continue;
                }

                await using var update = connection.CreateCommand();
                update.Transaction = transaction;
                update.CommandText = "UPDATE cases SET payload_json = $payload WHERE case_id = $case_id;";
                update.Parameters.AddWithValue("$payload", JsonSerializer.Serialize(existing with { CampaignKey = key }, NineLivesJsonContext.Default.InvestigationCase));
                update.Parameters.AddWithValue("$case_id", caseId);
                await update.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await transaction.CommitAsync(ct).ConfigureAwait(false);
            if (batch.Count < batchSize)
            {
                break;
            }
        }
    }

    public async Task<CaseQueueResponse> QueryCasesAsync(CaseQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var filters = new List<string>();
        var parameters = new List<SqliteParameter>();
        string Bind(object value)
        {
            var name = $"$p{parameters.Count}";
            parameters.Add(new SqliteParameter(name, value));
            return name;
        }

        if (query.Statuses is { Count: > 0 } statuses)
        {
            filters.Add($"json_extract(payload_json, '$.status') IN ({string.Join(", ", statuses.Select(s => Bind(s.ToString())))})");
        }

        if (query.Unassigned)
        {
            filters.Add("json_extract(payload_json, '$.assignedTo') IS NULL");
        }
        else if (!string.IsNullOrWhiteSpace(query.AssignedTo))
        {
            filters.Add($"json_extract(payload_json, '$.assignedTo') = {Bind(query.AssignedTo.Trim())} COLLATE NOCASE");
        }

        if (query.Classification is { } classification)
        {
            filters.Add($"json_extract(payload_json, '$.resolution.classification') = {Bind(classification.ToString())}");
        }

        if (query.Title is { Length: > 0 } title)
        {
            var name = Bind(title);
            filters.Add($"case_id IN (SELECT case_id FROM case_values WHERE value = lower({name}) AND kind = {CaseIndex.Text}) AND json_extract(payload_json, '$.title') = {name}");
        }

        const string wordsOfColleague = "(json_extract(payload_json, '$.reporter.message') IS NOT NULL AND json_extract(payload_json, '$.reporter.isConfirmed') AND verdict <> 'Benign')";
        if (query.UntoldFrom is { } lowest)
        {
            static string Rank(string verdict) => $"CASE {verdict} WHEN 'Malicious' THEN {(int)ThreatVerdict.Malicious} WHEN 'Suspicious' THEN {(int)ThreatVerdict.Suspicious} WHEN 'Benign' THEN {(int)ThreatVerdict.Benign} ELSE {(int)ThreatVerdict.Unknown} END";
            filters.Add($"""
                json_extract(payload_json, '$.triagedAtUtc') IS NOT NULL AND
                (json_extract(payload_json, '$.createdBy') LIKE {Bind($"%{Automation.ApiKeyDomain}")} OR json_extract(payload_json, '$.createdBy') = {Bind(Automation.SentinelWebhook)}) AND
                iif(json_extract(payload_json, '$.notifiedAtUtc') IS NULL, {Rank("verdict")} >= {(int)lowest} OR {wordsOfColleague},
                    {Rank("verdict")} >= {(int)lowest} AND {Rank("verdict")} > {Rank("json_extract(payload_json, '$.notifiedVerdict')")})
                """);
        }

        if (query.CreatedFrom is { } createdFrom)
        {
            filters.Add($"created_at_utc >= {Bind(createdFrom.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))}");
        }

        if (query.CreatedAfter is { } createdAfter)
        {
            filters.Add($"created_at_utc > {Bind(createdAfter.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))}");
        }

        if (query.CreatedBefore is { } createdBefore)
        {
            filters.Add($"created_at_utc < {Bind(createdBefore.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))}");
        }

        // The database compares times as texts, and these can have been written with more or fewer digits
        const string firstClosed = "julianday(coalesce(json_extract(payload_json, '$.firstResolution.closedAtUtc'), json_extract(payload_json, '$.resolution.closedAtUtc')))";
        if (query.ClosedFrom is { } closedFrom)
        {
            filters.Add($"{firstClosed} >= julianday({Bind(closedFrom.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))})");
        }

        if (query.ClosedBefore is { } closedBefore)
        {
            filters.Add($"{firstClosed} < julianday({Bind(closedBefore.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))})");
        }

        if (query.ChangedAfter is { } changedAfter)
        {
            var boundTime = Bind(changedAfter.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            if (!string.IsNullOrWhiteSpace(query.ChangedAfterId))
            {
                var boundId = Bind(query.ChangedAfterId);
                filters.Add($"(updated_at_utc > {boundTime} OR (updated_at_utc = {boundTime} AND case_id > {boundId}))");
            }
            else
            {
                filters.Add($"updated_at_utc > {boundTime}");
            }
        }

        if (query.ChangedSince is { } changedSince)
        {
            filters.Add($"updated_at_utc >= {Bind(changedSince.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))}");
        }

        if (query.NeedsCalendarLinkRecheck)
        {
            filters.Add("case_id IN (SELECT case_id FROM case_unchecked_ics)");
        }

        if (string.Equals(query.NeedsFollowUp, "reply", StringComparison.OrdinalIgnoreCase))
        {
            filters.Add("json_extract(payload_json, '$.status') = 'Closed' AND json_extract(payload_json, '$.reporter') IS NOT NULL AND json_extract(payload_json, '$.reporterAnswer') IS NULL");
        }
        else if (string.Equals(query.NeedsFollowUp, "removal", StringComparison.OrdinalIgnoreCase))
        {
            // Half-done, unconfirmed, or failed email removal: any copy with an active removal-specific failure,
            // unconfirmed removal (not returned), confirmed still-in-mailbox copy after removal, or some copies
            // actively removed while other certain copies remain in mailboxes. Excludes return and search failures.
            filters.Add("""
                json_extract(payload_json, '$.emailCopies.copies') IS NOT NULL
                AND (
                    EXISTS (
                        SELECT 1 FROM json_each(payload_json, '$.emailCopies.copies') c
                        WHERE (json_extract(c.value, '$.isRemovalUnconfirmed') = 1 AND json_extract(c.value, '$.returnedAtUtc') IS NULL)
                           OR json_extract(c.value, '$.stillThereAtUtc') IS NOT NULL
                           OR json_extract(c.value, '$.error') GLOB 'Could not be removed*'
                           OR json_extract(c.value, '$.error') GLOB 'Defender did not confirm the removal*'
                           OR json_extract(c.value, '$.error') GLOB 'Defender has not confirmed the removal*'
                    )
                    OR (
                        EXISTS (
                            SELECT 1 FROM json_each(payload_json, '$.emailCopies.copies') c
                            WHERE json_extract(c.value, '$.isCertain') = 1
                              AND json_extract(c.value, '$.isInMailbox') = 1
                              AND json_extract(c.value, '$.removedAtUtc') IS NULL
                        )
                        AND EXISTS (
                            SELECT 1 FROM json_each(payload_json, '$.emailCopies.copies') c
                            WHERE json_extract(c.value, '$.removedAtUtc') IS NOT NULL AND json_extract(c.value, '$.returnedAtUtc') IS NULL
                        )
                    )
                )
                """);
        }

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var (matchedIndicator, matchedFile, isInNote) = ("NULL", "NULL", "0");
        var anywhere = 0;
        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            // Matches the case's own fields, its indicators, emails, notes and the names of its files, so "have we seen this before?" is one search
            const int maxWords = 20;
            var typed = query.Search.Trim();
            var words = CaseIndex.WordsOf(typed).Take(maxWords).ToList();
            var isInOnePlace = true;
            string HasWord(string column, int w) => $"({string.Join(" OR ", words[w].Select((_, i) => $"instr({column}, $word{w}_{i})"))})";
            string Has(string column) => $"({string.Join(isInOnePlace ? " AND " : " OR ", words.Select((_, w) => HasWord(column, w)))})";
            List<SqliteParameter> Forms() => [.. words.SelectMany((word, w) => word.Select((form, i) => new SqliteParameter($"$word{w}_{i}", form))), new SqliteParameter("$typed", typed)];
            async Task<List<string>> FindAsync(string sql)
            {
                await using var search = connection.CreateCommand();
                search.CommandText = sql;
                search.Parameters.AddRange(Forms());
                var ids = new List<string>();
                await using var reader = await search.ExecuteReaderAsync(ct).ConfigureAwait(false);
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    ids.Add(reader.GetString(0));
                }

                return ids;
            }

            var found = await FindAsync($"""
                SELECT DISTINCT case_id FROM case_values
                WHERE (kind IN ({CaseIndex.Indicator}, {CaseIndex.Text}, {CaseIndex.Sender}, {CaseIndex.Subject}, {CaseIndex.Recipients}, {CaseIndex.Person}) AND {Has("value")})
                   OR (kind = {CaseIndex.Note} AND {Has("shown")})
                   OR (kind = {CaseIndex.File} AND {Has("lower(shown)")})
                   OR (kind = {CaseIndex.IncidentNumber} AND value = $typed);
                """).ConfigureAwait(false);
            if (found.Count == 0 && CaseIndex.EachWordOf(typed) is { Count: > 1 } each)
            {
                // Nobody remembers a title word by word. Then every word has to be somewhere in the case.
                (words, isInOnePlace) = ([.. each.Take(maxWords)], false);
                found = await FindAsync($"""
                    SELECT case_id FROM (
                        SELECT case_id, CASE kind WHEN {CaseIndex.Note} THEN shown WHEN {CaseIndex.File} THEN lower(shown) ELSE value END AS text FROM case_values)
                    GROUP BY case_id HAVING {string.Join(" AND ", words.Select((_, w) => $"max({HasWord("text", w)})"))} AND $typed <> '';
                    """).ConfigureAwait(false);
            }

            parameters.AddRange(Forms());
            anywhere = found.Count;
            filters.Add($"case_id IN (SELECT value FROM json_each({Bind(JsonSerializer.Serialize(found, OrchestratorJsonContext.Default.ListString))}))");
            matchedIndicator = $"""
                (SELECT iif(shown = '', value, shown) FROM case_values v
                 WHERE v.case_id = cases.case_id AND kind IN ({CaseIndex.Indicator}, {CaseIndex.Sender}, {CaseIndex.Recipients}) AND {Has("value")} ORDER BY kind, length(value) LIMIT 1)
                """;
            matchedFile = $"""
                (SELECT shown FROM case_values v
                 WHERE v.case_id = cases.case_id AND kind = {CaseIndex.File} AND {Has("lower(shown)")} ORDER BY length(shown) LIMIT 1)
                """;
            isInNote = $"EXISTS (SELECT 1 FROM case_values v WHERE v.case_id = cases.case_id AND kind = {CaseIndex.Note} AND {Has("shown")})";
        }

        var where = filters.Count > 0 ? $"WHERE {string.Join(" AND ", filters)}" : string.Empty;

        var verdictCounts = Enum.GetNames<ThreatVerdict>().ToDictionary(v => v, _ => 0L);
        await using (var count = connection.CreateCommand())
        {
            count.CommandText = $"SELECT verdict, COUNT(*) FROM cases {where} GROUP BY verdict;";
            count.Parameters.AddRange(parameters);
            await using var reader = await count.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                verdictCounts[reader.GetString(0)] = reader.GetInt64(1);
            }

            count.Parameters.Clear();
        }

        if (query.Verdict is { } verdict)
        {
            where += $"{(filters.Count > 0 ? " AND" : "WHERE")} verdict = {Bind(verdict.ToString())}";
        }

        var cases = new List<CaseSummary>();
        // Confirmed colleagues who affirmatively report clicking, opening/downloading/running, entering credentials,
        // or paying/wiring receive a 75-point priority floor (and other unanswered colleague notes a 60-point floor),
        // capped at 3 active cases per reporter (clickers first, then newest) so low-risk flood reports cannot
        // monopolize the urgency floor. Computing the quota once in C# uses the full 7-language ReporterInteraction
        // matcher (including for pre-v1.2.15 rows) and avoids compiling nested SQL expression trees on every queue poll.
        var urgencyRiskSql = "risk_score";
        if (query.MostUrgentFirst)
        {
            var (clickerFloorIds, noteFloorIds) = await LoadUrgentReporterFloorIdsAsync(connection, ct).ConfigureAwait(false);
            if (clickerFloorIds.Count > 0 && noteFloorIds.Count > 0)
            {
                var clickerParam = Bind(SerializeStringArray(clickerFloorIds));
                var noteParam = Bind(SerializeStringArray(noteFloorIds));
                urgencyRiskSql = $"max(risk_score, iif(cases.case_id IN (SELECT value FROM json_each({clickerParam})), 75, iif(cases.case_id IN (SELECT value FROM json_each({noteParam})), 60, 0)))";
            }
            else if (clickerFloorIds.Count > 0)
            {
                var clickerParam = Bind(SerializeStringArray(clickerFloorIds));
                urgencyRiskSql = $"max(risk_score, iif(cases.case_id IN (SELECT value FROM json_each({clickerParam})), 75, 0))";
            }
            else if (noteFloorIds.Count > 0)
            {
                var noteParam = Bind(SerializeStringArray(noteFloorIds));
                urgencyRiskSql = $"max(risk_score, iif(cases.case_id IN (SELECT value FROM json_each({noteParam})), 60, 0))";
            }
        }

        await using (var select = connection.CreateCommand())
        {
            // The case ID settles ties, so a page boundary never repeats or skips a case.
            var order = query.OldestFirst ? "created_at_utc, case_id" : query.OldestChangeFirst ? "updated_at_utc, case_id" : query.MostUrgentFirst
                ? $"""
                  json_extract(payload_json, '$.assignedTo') IS NOT NULL,
                  iif(json_extract(payload_json, '$.isSeverityChosen'), CASE json_extract(payload_json, '$.severity') WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END,
                      iif(json_extract(payload_json, '$.source') = 'MicrosoftSentinel' AND json_extract(payload_json, '$.severity') = 'High', 0, 1)),
                  {urgencyRiskSql} DESC,
                  json_extract(payload_json, '$.reporter.message') IS NULL OR json_extract(payload_json, '$.reporterAnswer') IS NOT NULL,
                  CASE json_extract(payload_json, '$.severity') WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 WHEN 'Low' THEN 2 ELSE 3 END,
                  created_at_utc, case_id
                  """
                : "updated_at_utc DESC, case_id";
            if (query.UntoldFrom is not null)
            {
                order = $"{wordsOfColleague} DESC, {order}";
            }

            if (query.ChangedSince is { } shift && !query.OldestFirst && !query.OldestChangeFirst && !query.MostUrgentFirst)
            {
                // What the shift before has written for this one, and not the reports that came in this morning
                order = $"EXISTS (SELECT 1 FROM json_each(payload_json, '$.activity') a WHERE json_extract(a.value, '$.comment') <> '' AND {IsNotAboutChamber("a.value")} AND julianday(json_extract(a.value, '$.atUtc')) >= julianday({Bind(shift.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))})) DESC, {order}";
            }

            if (!string.IsNullOrWhiteSpace(query.Search) && !query.OldestFirst && !query.OldestChangeFirst)
            {
                // "files.example" is also a part of "other-files.example", which is another site
                order = $"EXISTS (SELECT 1 FROM case_values v WHERE v.case_id = cases.case_id AND kind = {CaseIndex.Indicator} AND value = {Bind(query.Search.Trim().ToLowerInvariant())}) DESC, {order}";
            }

            // Colleagues who wait for an answer are different people, and anybody can send a report with their subject
            const int waitingShown = 3;
            var groupCampaigns = query.GroupCampaigns && !query.IsExport && !query.OnePerEmail;
            var campaignBucketSql = $"""
                CASE
                    WHEN json_extract(payload_json, '$.campaignKey') IS NOT NULL
                     AND json_extract(payload_json, '$.status') = '{nameof(CaseStatus.Open)}'
                     AND json_extract(payload_json, '$.firstLookUtc') IS NULL
                     AND coalesce(json_extract(payload_json, '$.reopenCount'), 0) = 0
                     AND json_extract(payload_json, '$.reporter.message') IS NULL
                     AND json_extract(payload_json, '$.reporterAnswer') IS NULL
                     AND coalesce(json_array_length(payload_json, '$.chambers'), 0) = 0
                     AND json_extract(payload_json, '$.exposure') IS NULL
                     AND json_extract(payload_json, '$.emailCopies') IS NULL
                     AND json_extract(payload_json, '$.defenderBlocks') IS NULL
                     AND NOT EXISTS (
                         SELECT 1 FROM json_each(payload_json, '$.activity')
                         WHERE NOT (
                             (key = 0 AND json_extract(payload_json, '$.reporter') IS NOT NULL
                                  AND json_extract(value, '$.summary') GLOB 'Reported by *'
                                  AND json_extract(value, '$.comment') IS NULL)
                             OR json_extract(value, '$.summary') GLOB 'Assigned to *'
                             OR json_extract(value, '$.summary') IN ('Cleared the assignee', '{CaseActivity.HandoverNoteSummary}')
                         )
                     )
                    THEN json_array(
                        json_extract(payload_json, '$.campaignKey'),
                        coalesce(json_extract(payload_json, '$.severity'), ''),
                        lower(coalesce(json_extract(payload_json, '$.assignedTo'), '')),
                        coalesce((SELECT json_extract(value, '$.comment') FROM json_each(payload_json, '$.activity')
                                  WHERE json_extract(value, '$.comment') IS NOT NULL
                                    AND json_extract(value, '$.summary') = '{CaseActivity.HandoverNoteSummary}'
                                  ORDER BY key DESC LIMIT 1), '')
                    )
                    ELSE 'c:' || case_id
                END
                """;

            long? groupedTotal = null;
            if (groupCampaigns)
            {
                await using var groupCount = connection.CreateCommand();
                groupCount.CommandText = $"SELECT COUNT(DISTINCT ({campaignBucketSql})) FROM cases {where};";
                groupCount.Parameters.AddRange(parameters);
                groupedTotal = Convert.ToInt64(await groupCount.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
                groupCount.Parameters.Clear();
            }

            var rows = !query.OnePerEmail ? $"cases {where}" : $"""
                cases WHERE case_id IN (SELECT case_id FROM (
                    SELECT case_id, waiting, ROW_NUMBER() OVER (PARTITION BY about, waiting ORDER BY place) AS place_of_its_kind FROM (
                        SELECT case_id, iif(json_extract(payload_json, '$.title') LIKE {Bind($"{Workflow.SameEmail.Title}%")}, json_extract(payload_json, '$.title'), case_id) AS about,
                               CASE WHEN json_extract(payload_json, '$.reporter.message') IS NULL OR json_extract(payload_json, '$.reporterAnswer') IS NOT NULL THEN 0 WHEN {wordsOfColleague} THEN 2 ELSE 1 END AS waiting,
                               ROW_NUMBER() OVER (ORDER BY {order}) AS place
                        FROM cases {where}))
                    WHERE place_of_its_kind <= iif(waiting = 2, {waitingShown}, 1))
                """;
            var columnsSql = $"""
                cases.case_id,
                       json_extract(cases.payload_json, '$.title'),
                       json_extract(cases.payload_json, '$.source'),
                       cases.sentinel_incident_id,
                       json_extract(cases.payload_json, '$.sentinelIncidentNumber'),
                       json_extract(cases.payload_json, '$.severity'),
                       json_extract(cases.payload_json, '$.status'),
                       json_extract(cases.payload_json, '$.assignedTo'),
                       json_extract(cases.payload_json, '$.createdBy'),
                       cases.created_at_utc,
                       cases.updated_at_utc,
                       cases.verdict,
                       cases.risk_score,
                       json_array_length(cases.payload_json, '$.extractedIocs'),
                       json_extract(cases.payload_json, '$.resolution.classification'),
                       (SELECT substr(json_extract(value, '$.comment'), 1, {MaxNoteInQueue}) FROM json_each(cases.payload_json, '$.activity')
                        WHERE json_extract(value, '$.comment') IS NOT NULL AND {IsNotAboutChamber("value")} ORDER BY key DESC LIMIT 1),
                       {matchedIndicator},
                       {matchedFile},
                       json_extract(cases.payload_json, '$.resolution.closedAtUtc'),
                       json_extract(cases.payload_json, '$.resolution.closedBy'),
                       json_extract(cases.payload_json, '$.resolution.verdict'),
                       json_extract(cases.payload_json, '$.triagedAtUtc'),
                       json_extract(cases.payload_json, '$.reporter.name'),
                       substr(json_extract(cases.payload_json, '$.reporter.message'), 1, {MaxNoteInQueue}),
                       {isInNote},
                       json_extract(cases.payload_json, '$.reporter.isConfirmed'),
                       json_extract(cases.payload_json, '$.firstLookUtc'),
                       coalesce(json_extract(cases.payload_json, '$.firstResolution.closedAtUtc'), json_extract(cases.payload_json, '$.resolution.closedAtUtc')),
                       coalesce(json_extract(cases.payload_json, '$.firstResolution.closedBy'), json_extract(cases.payload_json, '$.resolution.closedBy')),
                       coalesce(json_extract(cases.payload_json, '$.firstResolution.classification'), json_extract(cases.payload_json, '$.resolution.classification')),
                       json_extract(cases.payload_json, '$.reopenCount'),
                       json_extract(cases.payload_json, '$.isSeverityChosen'),
                       {(query.IsExport ? """
                           (SELECT group_concat(DISTINCT json_extract(r.value, '$.ruleId') || ' ' || json_extract(r.value, '$.ruleName')) FROM json_each(cases.payload_json, '$.artifactAnalyses') a, json_each(a.value, '$.matchedRules') r)
                           """ : "NULL")},
                       coalesce(json_array_length(cases.payload_json, '$.activity'), 0),
                       json_extract(cases.payload_json, '$.reporterAnswer.atUtc'),
                       json_extract(cases.payload_json, '$.externalId')
                """;
            var pageLimit = Bind(query.IsExport ? CaseQuery.MaxExport : Math.Clamp(query.Limit, 1, CaseQuery.MaxPage));
            var pageOffset = Bind(Math.Max(query.Offset, 0));
            select.CommandText = groupCampaigns
                ? $"""
                    WITH ranked AS (
                        SELECT case_id,
                               ({campaignBucketSql}) AS campaign_bucket,
                               coalesce(json_extract(payload_json, '$.reporter.isConfirmed'), 0) AS is_confirmed_reporter,
                               ROW_NUMBER() OVER (ORDER BY {order}) AS place
                        FROM cases {where}
                    ),
                    grouped AS (
                        SELECT case_id,
                               campaign_bucket,
                               place,
                               ROW_NUMBER() OVER (PARTITION BY campaign_bucket ORDER BY is_confirmed_reporter DESC, place) AS place_in_bucket,
                               MIN(place) OVER (PARTITION BY campaign_bucket) AS group_place,
                               COUNT(*) OVER (PARTITION BY campaign_bucket) AS campaign_count
                        FROM ranked
                    )
                    SELECT {columnsSql},
                           grouped.campaign_count,
                           grouped.campaign_bucket,
                           json_extract(cases.payload_json, '$.campaignKey')
                    FROM grouped
                    JOIN cases ON cases.case_id = grouped.case_id
                    WHERE grouped.place_in_bucket = 1
                    ORDER BY grouped.group_place
                    LIMIT {pageLimit} OFFSET {pageOffset};
                    """
                : $"""
                    SELECT {columnsSql},
                           1,
                           NULL,
                           NULL
                    FROM {rows}
                    ORDER BY {order}
                    LIMIT {pageLimit} OFFSET {pageOffset};
                    """;
            select.Parameters.AddRange(parameters);
            var bucketsByCase = new Dictionary<string, string>(StringComparer.Ordinal);
            var campaignKeysByCase = new Dictionary<string, string>(StringComparer.Ordinal);
            await using (var reader = await select.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                while (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    var campaignCount = reader.GetInt32(36);
                    var caseId = reader.GetString(0);
                    if (groupCampaigns && campaignCount > 1 && !reader.IsDBNull(37) && !reader.IsDBNull(38))
                    {
                        bucketsByCase[caseId] = reader.GetString(37);
                        campaignKeysByCase[caseId] = reader.GetString(38);
                    }

                    cases.Add(new CaseSummary(
                        CaseId: caseId,
                        Title: reader.GetString(1),
                        Source: reader.GetString(2),
                        SentinelIncidentId: reader.IsDBNull(3) ? null : reader.GetString(3),
                        SentinelIncidentNumber: reader.IsDBNull(4) ? null : reader.GetInt32(4),
                        Severity: reader.GetString(5),
                        Status: Enum.Parse<CaseStatus>(reader.GetString(6)),
                        AssignedTo: reader.IsDBNull(7) ? null : reader.GetString(7),
                        CreatedBy: reader.GetString(8),
                        CreatedAtUtc: DateTimeOffset.ParseExact(reader.GetString(9), "O", CultureInfo.InvariantCulture),
                        UpdatedAtUtc: DateTimeOffset.ParseExact(reader.GetString(10), "O", CultureInfo.InvariantCulture),
                        Verdict: Enum.Parse<ThreatVerdict>(reader.GetString(11)),
                        RiskScore: reader.GetInt32(12),
                        IndicatorCount: reader.GetInt32(13))
                    {
                        Classification = reader.IsDBNull(14) ? null : Enum.Parse<CaseClassification>(reader.GetString(14)),
                        LastNote = reader.IsDBNull(15) ? null : reader.GetString(15),
                        MatchedIndicator = reader.IsDBNull(16) ? null : reader.GetString(16),
                        MatchedFile = reader.IsDBNull(17) ? null : reader.GetString(17),
                        ClosedAtUtc = reader.IsDBNull(18) ? null : DateTimeOffset.Parse(reader.GetString(18), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal),
                        ClosedBy = reader.IsDBNull(19) ? null : reader.GetString(19),
                        VerdictWhenClosed = reader.IsDBNull(20) ? null : Enum.Parse<ThreatVerdict>(reader.GetString(20)),
                        TriagedAtUtc = reader.IsDBNull(21) ? null : DateTimeOffset.Parse(reader.GetString(21), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal),
                        ReportedBy = reader.IsDBNull(22) ? null : reader.GetString(22),
                        ReporterMessage = reader.IsDBNull(23) ? null : reader.GetString(23),
                        IsMatchedInNote = reader.GetBoolean(24) ? true : null,
                        IsReporterConfirmed = reader.IsDBNull(25) ? null : reader.GetBoolean(25),
                        FirstLookUtc = ReadTime(reader, 26),
                        FirstClosedAtUtc = ReadTime(reader, 27),
                        FirstClosedBy = reader.IsDBNull(28) ? null : reader.GetString(28),
                        FirstClassification = reader.IsDBNull(29) ? null : Enum.Parse<CaseClassification>(reader.GetString(29)),
                        ReopenCount = reader.IsDBNull(30) ? null : reader.GetInt32(30),
                        IsSeverityChosen = reader.IsDBNull(31) ? null : reader.GetBoolean(31),
                        Rules = reader.IsDBNull(32) ? null : reader.GetString(32),
                        ActivityCount = reader.GetInt32(33),
                        ReporterAnsweredAtUtc = ReadTime(reader, 34),
                        ExternalId = reader.IsDBNull(35) ? null : reader.GetString(35),
                        CampaignCount = campaignCount > 1 ? campaignCount : null
                    });
                }
            }

            select.Parameters.Clear();
            if (bucketsByCase.Count > 0)
            {
                cases = await WithCampaignMembersAsync(connection, cases, bucketsByCase, campaignKeysByCase, campaignBucketSql, where, parameters, ct).ConfigureAwait(false);
            }

            cases = query.IsExport ? cases : await WithOpenReportsAsync(connection, cases, ct).ConfigureAwait(false);
            var uncheckedCalendarInvites = query.IsExport ? 0L : await CountUncheckedCalendarInvitesAsync(connection, ct).ConfigureAwait(false);
            var total = query.Verdict is { } selected ? verdictCounts[selected.ToString()] : verdictCounts.Values.Sum();
            return new CaseQueueResponse(cases, total, verdictCounts)
            {
                MatchesElsewhere = Math.Max(0, anywhere - total),
                GroupedTotal = groupedTotal,
                UncheckedCalendarInvites = uncheckedCalendarInvites
            };
        }
    }

    private static async Task<List<CaseSummary>> WithCampaignMembersAsync(
        SqliteConnection connection,
        List<CaseSummary> cases,
        Dictionary<string, string> bucketsByCase,
        Dictionary<string, string> campaignKeysByCase,
        string campaignBucketSql,
        string where,
        List<SqliteParameter> whereParameters,
        CancellationToken ct)
    {
        const int maxMembersPerGroup = 200;
        var buckets = bucketsByCase.Values.Distinct(StringComparer.Ordinal).ToList();
        var campaignKeys = campaignKeysByCase.Values.Distinct(StringComparer.Ordinal).ToList();
        var representatives = bucketsByCase.Keys.ToList();
        var membersByBucket = new Dictionary<string, List<CampaignMember>>(StringComparer.Ordinal);
        var scopedWhere = string.IsNullOrEmpty(where)
            ? "WHERE CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') END IN (SELECT value FROM json_each($campaign_keys))"
            : $"{where} AND CASE WHEN json_valid(payload_json) THEN json_extract(payload_json, '$.campaignKey') END IN (SELECT value FROM json_each($campaign_keys))";
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            WITH scoped AS (
                SELECT ({campaignBucketSql}) AS bucket,
                       case_id,
                       json_extract(payload_json, '$.reporter.name') AS reported_by,
                       json_extract(payload_json, '$.reporter.isConfirmed') AS is_confirmed,
                       json_extract(payload_json, '$.assignedTo') AS assigned_to,
                       coalesce(json_array_length(payload_json, '$.activity'), 0) AS activity_count,
                       created_at_utc,
                       json_extract(payload_json, '$.reporterAnswer.atUtc') AS answered_at_utc
                FROM cases {scopedWhere}
            ),
            ranked AS (
                SELECT bucket, case_id, reported_by, is_confirmed, assigned_to, activity_count, created_at_utc, answered_at_utc,
                       ROW_NUMBER() OVER (
                           PARTITION BY bucket
                           ORDER BY CASE WHEN case_id IN (SELECT value FROM json_each($representatives)) THEN 0 ELSE 1 END,
                                    created_at_utc DESC,
                                    case_id
                       ) AS member_rank
                FROM scoped
                WHERE bucket IN (SELECT value FROM json_each($buckets))
            )
            SELECT bucket, case_id, reported_by, is_confirmed, assigned_to, activity_count, created_at_utc, answered_at_utc
            FROM ranked
            WHERE member_rank <= {maxMembersPerGroup}
            ORDER BY bucket, member_rank;
            """;
        cmd.Parameters.AddRange(whereParameters);
        cmd.Parameters.AddWithValue("$campaign_keys", JsonSerializer.Serialize(campaignKeys, OrchestratorJsonContext.Default.ListString));
        cmd.Parameters.AddWithValue("$buckets", JsonSerializer.Serialize(buckets, OrchestratorJsonContext.Default.ListString));
        cmd.Parameters.AddWithValue("$representatives", JsonSerializer.Serialize(representatives, OrchestratorJsonContext.Default.ListString));
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var bucket = reader.GetString(0);
                if (!membersByBucket.TryGetValue(bucket, out var list))
                {
                    list = [];
                    membersByBucket[bucket] = list;
                }

                list.Add(new CampaignMember(
                    CaseId: reader.GetString(1),
                    ReportedBy: reader.IsDBNull(2) ? null : reader.GetString(2),
                    IsReporterConfirmed: reader.IsDBNull(3) ? null : reader.GetBoolean(3),
                    AssignedTo: reader.IsDBNull(4) ? null : reader.GetString(4),
                    ActivityCount: reader.GetInt32(5),
                    CreatedAtUtc: DateTimeOffset.ParseExact(reader.GetString(6), "O", CultureInfo.InvariantCulture),
                    ReporterAnsweredAtUtc: ReadTime(reader, 7)));
            }
        }

        cmd.Parameters.Clear();
        return [.. cases.Select(c => bucketsByCase.TryGetValue(c.CaseId, out var bucket) && membersByBucket.TryGetValue(bucket, out var members)
            ? c with { GroupedCases = members }
            : c)];
    }

    private static DateTimeOffset? ReadTime(SqliteDataReader reader, int column) =>
        reader.IsDBNull(column) ? null : DateTimeOffset.Parse(reader.GetString(column), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

    /// <summary>Counts the open cases with the same title. The index has the state of each, so none of them has to be read.</summary>
    private static async Task<List<CaseSummary>> WithOpenReportsAsync(SqliteConnection connection, List<CaseSummary> cases, CancellationToken ct)
    {
        var titles = cases.Select(c => c.Title).Where(t => t.StartsWith("Reported email: ", StringComparison.Ordinal)).Distinct(StringComparer.Ordinal).ToList();
        if (titles.Count == 0)
        {
            return cases;
        }

        var counts = new Dictionary<string, (int Count, bool Differs)>(StringComparer.Ordinal);
        await using var count = connection.CreateCommand();
        count.CommandText = $"""
            SELECT t.value, COUNT(*), COUNT(DISTINCT coalesce(json_extract(o.payload_json, '$.campaignKey'), o.case_id))
            FROM json_each($titles) t
            JOIN (SELECT case_id, payload_json FROM cases WHERE json_extract(payload_json, '$.status') IN ('{nameof(CaseStatus.Open)}', '{nameof(CaseStatus.InProgress)}')) o
            JOIN case_values v ON v.case_id = o.case_id AND v.kind = {CaseIndex.Text} AND v.value = lower(t.value)
            GROUP BY t.value;
            """;
        count.Parameters.AddWithValue("$titles", JsonSerializer.Serialize(titles, OrchestratorJsonContext.Default.ListString));
        await using var reader = await count.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            counts[reader.GetString(0)] = (reader.GetInt32(1), reader.GetInt32(2) > 1);
        }

        return [.. cases.Select(c => c.Status != CaseStatus.Closed && counts.TryGetValue(c.Title, out var info) && info.Count > 1
            ? c with { OpenReportCount = info.Count, HasDifferingReport = info.Differs ? true : null }
            : c)];
    }

    public async Task<RelatedCases> FindRelatedCasesAsync(string caseId, IReadOnlyList<string> indicators, IReadOnlyList<StaticArtifactAnalysisResult> files, IReadOnlyList<EmailSummary> emails, IReadOnlyList<string> pages, CancellationToken ct = default)
    {
        const int maxMatches = 100_000;
        const int maxCases = 20;
        const int maxShared = 5;
        const int samePage = 100;
        if (indicators.Count + files.Count + emails.Count + pages.Count == 0)
        {
            return new RelatedCases([], 0);
        }

        // One person sends many emails, and many people send one with the subject "Invoice", so only both together say something
        var matching = $"""
            SELECT case_id, kind, value, shown FROM case_values
            WHERE case_id <> $case_id
              AND ((kind = {CaseIndex.Indicator} AND value IN (SELECT value FROM json_each($indicators)))
                OR (kind = {CaseIndex.File} AND value IN (SELECT value FROM json_each($hashes))))
            UNION ALL
            SELECT s.case_id, s.kind, s.value, s.shown
            FROM json_each($emails) e
            JOIN case_values s ON s.value = {CaseIndex.ValueOf("json_extract(e.value, '$[0]')")} AND s.kind = {CaseIndex.Sender}
            WHERE s.case_id <> $case_id
              AND EXISTS (SELECT 1 FROM case_values t WHERE t.case_id = s.case_id AND t.kind = {CaseIndex.Subject} AND t.value = {CaseIndex.ValueOf("json_extract(e.value, '$[1]')")})
            UNION ALL
            SELECT v.case_id, {samePage}, v.value, v.shown
            FROM json_each($pages) p
            JOIN case_values v ON v.value = p.value OR (v.value >= p.value || '?' AND v.value < p.value || '@') OR (v.value >= p.value || '#' AND v.value < p.value || '$')
            WHERE v.case_id <> $case_id AND v.kind = {CaseIndex.Indicator}
              AND v.value NOT IN (SELECT value FROM json_each($indicators))
            """;
        void AddParameters(SqliteCommand command)
        {
            command.Parameters.AddWithValue("$case_id", caseId);
            command.Parameters.AddWithValue("$indicators", AsJson(indicators));
            command.Parameters.AddWithValue("$hashes", AsJson(files.Select(f => f.Sha256)));
            command.Parameters.AddWithValue("$pages", AsJson(pages));
            command.Parameters.AddWithValue("$emails", $"[{string.Join(',', emails.Select(e => JsonSerializer.Serialize([e.From!, e.Subject!], OrchestratorJsonContext.Default.ListString)).Distinct())}]");
        }

        static string AsJson(IEnumerable<string> values) => JsonSerializer.Serialize(values.Select(v => v.ToLowerInvariant()).Distinct().ToList(), OrchestratorJsonContext.Default.ListString);
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            SELECT v.case_id, v.kind, v.value, v.shown, c.updated_at_utc
            FROM ({matching}) v JOIN cases c ON c.case_id = v.case_id
            ORDER BY CASE v.kind WHEN {CaseIndex.File} THEN 0 WHEN {CaseIndex.Sender} THEN 1 WHEN {CaseIndex.Indicator} THEN 2 ELSE 3 END, c.updated_at_utc DESC LIMIT {maxMatches};
            """;
        AddParameters(cmd);

        var known = indicators.ToHashSet(IndicatorComparer.Instance);
        var knownPages = pages.ToHashSet(IndicatorComparer.Instance);
        var matches = 0;
        var hashesOf = files.ToLookup(f => f.Sha256, StringComparer.OrdinalIgnoreCase);
        var shared = new Dictionary<string, (string UpdatedAt, List<string> Files, List<string> Indicators, List<string> Pages, HashSet<string> Hashes)>(StringComparer.Ordinal);
        var sameEmail = new HashSet<string>(StringComparer.Ordinal);
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                matches++;
                var (id, value, shown) = (reader.GetString(0), reader.GetString(2), reader.GetString(3));
                if (!shared.TryGetValue(id, out var other))
                {
                    shared[id] = other = (reader.GetString(4), [], [], [], new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                }

                var link = shown.Length > 0 ? shown : value;
                if (reader.GetInt32(1) == samePage)
                {
                    if (IndicatorComparer.PageOf(link) is { } page && knownPages.Contains(page))
                    {
                        other.Pages.Add(link);
                    }
                }
                else if (reader.GetInt32(1) == CaseIndex.Sender)
                {
                    sameEmail.Add(id);
                }
                else if (reader.GetInt32(1) == CaseIndex.File)
                {
                    other.Files.Add(shown);
                    other.Hashes.UnionWith(hashesOf[value].SelectMany(f => new[] { f.Sha256, f.Sha1, f.Md5 }));
                }
                else if (!other.Hashes.Contains(value) && known.Contains(shown.Length > 0 ? shown : value))
                {
                    // The table does not tell capitals in the path of a URL apart. The files of a case come first here.
                    other.Indicators.Add(shown.Length > 0 ? shown : value);
                }
            }
        }

        var ranked = shared.Where(s => s.Value.Files.Count + s.Value.Indicators.Count + s.Value.Pages.Count > 0 || sameEmail.Contains(s.Key))
            .OrderByDescending(s => s.Value.Files.Count > 0).ThenByDescending(s => sameEmail.Contains(s.Key)).ThenByDescending(s => s.Value.Files.Count + s.Value.Indicators.Count + s.Value.Pages.Count).ThenByDescending(s => s.Value.UpdatedAt, StringComparer.Ordinal).ToList();
        var cases = new List<RelatedCase>();
        foreach (var (id, other) in ranked.Take(maxCases))
        {
            await using var details = connection.CreateCommand();
            // The index does not say which subject belongs to which sender when a case has several emails
            details.CommandText = """
                SELECT json_extract(payload_json, '$.title'), json_extract(payload_json, '$.status'), json_extract(payload_json, '$.resolution.classification'), verdict, updated_at_utc, json_extract(payload_json, '$.resolution.comment'),
                       EXISTS (SELECT 1 FROM json_each(payload_json, '$.artifactAnalyses') a JOIN json_each($emails) e
                               ON json_extract(a.value, '$.email.from') = json_extract(e.value, '$[0]') COLLATE NOCASE AND json_extract(a.value, '$.email.subject') = json_extract(e.value, '$[1]') COLLATE NOCASE)
                FROM cases WHERE case_id = $related_id;
                """;
            AddParameters(details);
            details.Parameters.AddWithValue("$related_id", id);
            await using var reader = await details.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await reader.ReadAsync(ct).ConfigureAwait(false) && (reader.GetBoolean(6) || other.Files.Count + other.Indicators.Count + other.Pages.Count > 0))
            {
                cases.Add(new RelatedCase(
                    id, reader.GetString(0), Enum.Parse<CaseStatus>(reader.GetString(1)), reader.IsDBNull(2) ? null : Enum.Parse<CaseClassification>(reader.GetString(2)),
                    Enum.Parse<ThreatVerdict>(reader.GetString(3)), DateTimeOffset.ParseExact(reader.GetString(4), "O", CultureInfo.InvariantCulture),
                    [.. other.Files.Take(maxShared)], [.. other.Indicators.OrderBy(i => i.Contains("://", StringComparison.Ordinal) ? 0 : 1).Take(maxShared)], other.Files.Count + other.Indicators.Count,
                    reader.GetBoolean(6), [.. other.Pages.Take(maxShared)], reader.IsDBNull(5) ? null : reader.GetString(5)));
            }
        }

        return new RelatedCases(cases, matches < maxMatches ? ranked.Count : Math.Max(ranked.Count, await CountCasesAsync().ConfigureAwait(false)));

        // A large wave has more matches than are read
        async Task<int> CountCasesAsync()
        {
            await using var count = connection.CreateCommand();
            count.CommandText = $"SELECT COUNT(DISTINCT case_id) FROM ({matching});";
            AddParameters(count);
            return Convert.ToInt32(await count.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }
    }

    public async Task<IReadOnlyList<CaseChange>> GetChangesByOthersAsync(string person, DateTimeOffset sinceUtc, CancellationToken ct = default)
    {
        const int maxCases = 50;
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT case_id, json_extract(payload_json, '$.title'), json_extract(payload_json, '$.assignedTo'), json_extract(payload_json, '$.activity'), json_extract(payload_json, '$.campaignKey'), json_extract(payload_json, '$.status')
            FROM cases
            WHERE updated_at_utc >= $since
              AND (json_extract(payload_json, '$.assignedTo') = $person COLLATE NOCASE
                   OR EXISTS (SELECT 1 FROM json_each(payload_json, '$.activity') a
                              WHERE json_extract(a.value, '$.actor') = $person COLLATE NOCASE OR json_extract(a.value, '$.summary') = 'Assigned to ' || $person COLLATE NOCASE));
            """;
        cmd.Parameters.AddWithValue("$person", person);
        cmd.Parameters.AddWithValue("$since", sinceUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        var rawChanges = new List<(CaseChange Change, string? CampaignKey, bool IsClosed)>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (!reader.IsDBNull(3) && JsonSerializer.Deserialize(reader.GetString(3), NineLivesJsonContext.Default.IReadOnlyListCaseActivity) is { } activity &&
                CaseChange.For(person, reader.GetString(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2), activity) is { } change && change.AtUtc >= sinceUtc)
            {
                var isClosed = !reader.IsDBNull(5) && string.Equals(reader.GetString(5), "Closed", StringComparison.OrdinalIgnoreCase);
                rawChanges.Add((change, reader.IsDBNull(4) ? null : reader.GetString(4), isClosed));
            }
        }

        // Collapse bulk campaign shift-handover updates and bulk campaign link re-checks (same campaignKey, actor,
        // and summary) into a single feed item so a phishing wave or nightly re-check burst never crowds out
        // unrelated colleague changes, while individual notes, closures, and reopens stay separate per case.
        static bool IsCollapsibleCampaignSummary(string summary) =>
            summary == CaseActivity.HandoverNoteSummary ||
            summary.StartsWith("Assigned to ", StringComparison.Ordinal) ||
            summary == "Cleared the assignee" ||
            summary.StartsWith("Re-checked ", StringComparison.Ordinal) ||
            summary.StartsWith("Case verdict raised to ", StringComparison.Ordinal);

        static bool IsAutomatedClosedRecheck(string summary, bool isClosed) =>
            isClosed &&
            (summary.StartsWith("Re-checked ", StringComparison.Ordinal) ||
             summary.StartsWith("Inspected ", StringComparison.Ordinal) ||
             summary.StartsWith("Looked up ", StringComparison.Ordinal) ||
             summary.StartsWith("Case verdict raised to ", StringComparison.Ordinal));

        static int RecheckSeverityRank(string summary) =>
            summary.Contains("Malicious", StringComparison.Ordinal) ? 0
            : summary.Contains("Suspicious", StringComparison.Ordinal) ? 1
            : 2;

        var collapsed = new List<(CaseChange Change, bool IsClosedRecheck)>();
        foreach (var group in rawChanges.GroupBy(item => item.CampaignKey is { Length: > 0 } key && IsCollapsibleCampaignSummary(item.Change.Summary)
            ? (Key: key, Actor: item.Change.Actor.ToLowerInvariant(), Summary: item.Change.Summary, item.IsClosed)
            : (Key: $"c:{item.Change.CaseId}", Actor: item.Change.Actor.ToLowerInvariant(), Summary: item.Change.Summary, item.IsClosed)))
        {
            var ordered = group.OrderByDescending(i => i.Change.AtUtc).ThenBy(i => i.Change.CaseId, StringComparer.Ordinal).ToList();
            var latest = ordered[0];
            var change = ordered.Count > 1
                ? latest.Change with { Summary = $"{latest.Change.Summary} ({ordered.Count} identical reports)" }
                : latest.Change;
            collapsed.Add((change, IsAutomatedClosedRecheck(latest.Change.Summary, latest.IsClosed)));
        }

        // Prioritize active/direct colleague changes ahead of closed-case automated link re-check bursts so a nightly
        // batch re-check of hundreds of old cases cannot evict live shift handovers, reassignments, or active notes —
        // while also reserving up to 10 slots for harmful closed-case re-check alerts so 50+ already-read direct changes
        // can never hide a brand-new Malicious closed-case escalation.
        const int reservedClosedRechecks = 10;
        var directChanges = collapsed
            .Where(item => !item.IsClosedRecheck)
            .OrderByDescending(item => item.Change.AtUtc)
            .ThenBy(item => item.Change.CaseId, StringComparer.Ordinal)
            .Select(item => item.Change)
            .ToList();
        var closedRechecks = collapsed
            .Where(item => item.IsClosedRecheck)
            .OrderBy(item => RecheckSeverityRank(item.Change.Summary))
            .ThenByDescending(item => item.Change.AtUtc)
            .ThenBy(item => item.Change.CaseId, StringComparer.Ordinal)
            .Select(item => item.Change)
            .ToList();

        var recheckCount = Math.Min(closedRechecks.Count, Math.Max(reservedClosedRechecks, maxCases - directChanges.Count));
        var directCount = Math.Min(directChanges.Count, maxCases - recheckCount);
        return [.. directChanges.Take(directCount), .. closedRechecks.Take(recheckCount)];
    }

    public async Task<IReadOnlyList<string>> GetPeopleAsync(CancellationToken ct = default)
    {
        const int maxPeople = 1000;
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            SELECT DISTINCT person COLLATE NOCASE FROM (
                SELECT actor AS person FROM audit_ledger WHERE action IN ('saml.acs.authenticated', 'auth.dev_login')
                UNION ALL
                SELECT json_extract(value, '$.actor') FROM cases, json_each(payload_json, '$.activity') WHERE json_extract(value, '$.actor') LIKE '%@%')
            WHERE person IS NOT NULL ORDER BY 1 LIMIT {maxPeople};
            """;
        var people = new List<string>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            people.Add(reader.GetString(0));
        }

        return people;
    }

    public async Task<UnconfirmedChambers> UnconfirmedChambersAsync(CancellationToken ct)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            SELECT c.payload_json FROM chambers c
            WHERE c.status = 'Terminating' OR ({ManualEndSql})
                OR (c.status = 'Quarantined' AND json_extract(c.payload_json, '$.quarantineWarning') IS NOT NULL
                    AND NOT coalesce(json_extract(c.payload_json, '$.upstreamTerminated'), 0))
            """;
        var items = new List<UnconfirmedChamber>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var chamber = JsonSerializer.Deserialize(reader.GetString(0), NineLivesJsonContext.Default.DetonationChamber)!;
            var since = chamber.Status switch
            {
                ChamberStatus.Terminating => chamber.EndRequestedAtUtc,
                ChamberStatus.Quarantined => chamber.QuarantinedAtUtc,
                _ => chamber.BurnedAtUtc
            };
            items.Add(new UnconfirmedChamber(chamber.ChamberId, chamber.CaseId, chamber.CreatedBy,
                chamber.AllocatedUdpStart > 0 ? "Docker" : "Kasm", chamber.Status.ToString(),
                chamber.CreatedAtUtc, chamber.ExpiresAtUtc, since, chamber.EndFailures));
        }
        return new UnconfirmedChambers(_clock.GetUtcNow(), [.. items.OrderBy(c => c.SinceUtc ?? c.CreatedAtUtc).ThenBy(c => c.ChamberId, StringComparer.Ordinal)]);
    }

    public async Task<bool> ConfirmChamberEndAsync(string chamberId, string reference, AuditActor actor) =>
        await AppendAuditAsync(async (connection, transaction) =>
        {
            var check = new ChamberEndConfirmation(actor.Name, DateTimeOffset.UtcNow, reference);
            var caseId = await RecordChamberEndAsync(connection, transaction, chamberId, check).ConfigureAwait(false);
            if (caseId is null) return null;
            return EntryText.From(new LedgerEntry(actor, "chamber.end_confirmed", "DetonationChamber", chamberId,
                "Success", new() { ["caseId"] = caseId, ["reference"] = reference }));
        }).ConfigureAwait(false) is not null;

    private async Task<string?> RecordChamberEndAsync(SqliteConnection connection, SqliteTransaction transaction,
        string chamberId, ChamberEndConfirmation check)
    {
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = $"SELECT c.payload_json FROM chambers c WHERE c.chamber_id = $id AND {ManualEndSql}";
        cmd.Parameters.AddWithValue("$id", chamberId);
        if (await cmd.ExecuteScalarAsync(CancellationToken.None).ConfigureAwait(false) is not string json) return null;

        var chamber = JsonSerializer.Deserialize(json, NineLivesJsonContext.Default.DetonationChamber)! with { EndConfirmation = check };
        cmd.CommandText = "UPDATE chambers SET payload_json = $payload WHERE chamber_id = $id";
        cmd.Parameters.AddWithValue("$payload", JsonSerializer.Serialize(chamber, NineLivesJsonContext.Default.DetonationChamber));
        await cmd.ExecuteNonQueryAsync(CancellationToken.None).ConfigureAwait(false);

        if (chamber.CaseId != DetonationChamber.WithoutCase &&
            await ReadCaseAsync(connection, transaction, chamber.CaseId, CancellationToken.None).ConfigureAwait(false) is { } current)
        {
            var summary = check.Reference is null
                ? $"Burned a leftover session of an isolated browser ({chamberId})"
                : $"Verified absence of an isolated browser ({chamberId})";
            var updated = current.WithChamber(chamber).WithActivity(check.Actor, summary, check.Reference, check.AtUtc);
            await WriteCaseAsync(connection, transaction, updated with { UpdatedAtUtc = NextTime() }, CancellationToken.None).ConfigureAwait(false);
        }
        return chamber.CaseId;
    }

    public async Task SaveChamberAsync(DetonationChamber chamber, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var payloadJson = JsonSerializer.Serialize(chamber, NineLivesJsonContext.Default.DetonationChamber);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO chambers (
                chamber_id,
                case_id,
                status,
                created_at_utc,
                expires_at_utc,
                payload_json
            ) VALUES (
                $chamber_id,
                $case_id,
                $status,
                $created_at_utc,
                $expires_at_utc,
                $payload_json
            )
            ON CONFLICT(chamber_id) DO UPDATE SET
                case_id = excluded.case_id,
                status = excluded.status,
                expires_at_utc = excluded.expires_at_utc,
                payload_json = excluded.payload_json;
            """;

        cmd.Parameters.AddWithValue("$chamber_id", chamber.ChamberId);
        cmd.Parameters.AddWithValue("$case_id", chamber.CaseId);
        cmd.Parameters.AddWithValue("$status", chamber.Status.ToString());
        cmd.Parameters.AddWithValue("$created_at_utc", chamber.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$expires_at_utc", chamber.ExpiresAtUtc.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$payload_json", payloadJson);

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<DetonationChamber?> GetChamberAsync(string chamberId, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT payload_json FROM chambers WHERE chamber_id = $chamber_id LIMIT 1;";
        cmd.Parameters.AddWithValue("$chamber_id", chamberId);

        var result = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        if (result is not string payloadJson)
        {
            return null;
        }

        return JsonSerializer.Deserialize(payloadJson, NineLivesJsonContext.Default.DetonationChamber);
    }

    public async Task<IReadOnlyList<DetonationChamber>> ListChambersAsync(
        bool activeOnly = false,
        CancellationToken ct = default,
        int? limit = null)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var chambers = new List<DetonationChamber>();

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();

        cmd.CommandText = $"""
            SELECT payload_json
            FROM chambers
            {(activeOnly ? $"WHERE status IN ({ActiveStatusSql})" : string.Empty)}
            ORDER BY status IN ({ActiveStatusSql}) DESC, created_at_utc DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", limit is { } most ? Math.Max(1, most) : -1);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var payloadJson = reader.GetString(0);
            var item = JsonSerializer.Deserialize(payloadJson, NineLivesJsonContext.Default.DetonationChamber);
            if (item is not null)
            {
                chambers.Add(item);
            }
        }

        return chambers;
    }

    private async Task EnsureInitializedAsync(CancellationToken ct)
    {
        if (!_initialized)
        {
            await InitializeAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// SQLite leaves what is deleted or replaced in the file until the place is needed. When cases are deleted for their age,
    /// every connection overwrites it at once, and this removes what earlier changes have left, one time.
    /// </summary>
    private async Task CleanFreeSpaceAsync(SqliteConnection connection, CancellationToken ct)
    {
        const long clean = 1;
        await using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA user_version;";
        var state = await command.ExecuteScalarAsync(ct).ConfigureAwait(false);
        var isRequested = state is CleanRequested;
        if (_isMemoryDatabase || LeavesFreeSpace || (!isRequested && state is clean == _overwritesDeleted))
        {
            return;
        }

        if (!_overwritesDeleted && !isRequested)
        {
            command.CommandText = "PRAGMA user_version = 0;";
            await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return;
        }

        _logger.LogInformation("Rewriting the database once, so that nothing of a case can be read after it was deleted. This can take minutes and needs twice the space of the database for that time.");
        try
        {
            command.CommandTimeout = 0;
            command.CommandText = $"VACUUM; PRAGMA user_version = {(_overwritesDeleted ? clean : 0)}; PRAGMA wal_checkpoint(TRUNCATE);";
            await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (SqliteException ex)
        {
            _logger.LogError(ex, "The database could not be rewritten. Earlier versions of deleted cases can still be in its free space. This is tried again at the next start.");
        }
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var connection = new SqliteConnection(_effectiveConnectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var pragmaCmd = connection.CreateCommand();
        pragmaCmd.CommandText = _overwritesDeleted ? "PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA secure_delete=ON;" : "PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;";
        await pragmaCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return connection;
    }

    private static AuditEntry ReadAuditEntry(SqliteDataReader reader)
    {
        // An unreadable time can only come from tampering. It must fail verification, not stop the check or the shipping.
        _ = DateTimeOffset.TryParse(
            reader.GetString(2),
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out var timestampUtc);

        return new AuditEntry(
            SequenceId: reader.GetInt64(0),
            EntryId: reader.GetString(1),
            TimestampUtc: timestampUtc,
            Actor: reader.GetString(3),
            ActorRole: reader.GetString(4),
            AuthMethod: reader.GetString(5),
            SourceIp: reader.GetString(6),
            Action: reader.GetString(7),
            ResourceType: reader.GetString(8),
            ResourceId: reader.GetString(9),
            Outcome: reader.GetString(10),
            DetailsJson: reader.GetString(11),
            PreviousHash: reader.GetString(12),
            EntryHash: reader.GetString(13));
    }

    /// <summary>
    /// The file is a copy for log collectors, so nobody waits for it. To open it can take seconds where a virus scanner looks
    /// at each file that has changed. Entries that arrive meanwhile are written together.
    /// </summary>
    private void RequestExport(long ledgerEnd)
    {
        if (string.IsNullOrWhiteSpace(_options.AuditLogExportPath))
        {
            return;
        }

        lock (_exportGate)
        {
            _exportTarget = Math.Max(_exportTarget, ledgerEnd);
            if (_exporting.IsCompleted)
            {
                _exporting = Task.Run(ExportRequestedAsync);
            }
        }
    }

    private async Task ExportRequestedAsync()
    {
        while (true)
        {
            long target;
            lock (_exportGate)
            {
                target = _exportTarget;
            }

            try
            {
                await TryExportAsync(target, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "The audit export stopped. The SQLite ledger is complete, and the next entry tries again.");
            }

            lock (_exportGate)
            {
                // Whoever has added another entry since then has seen that this still runs
                if (_exportTarget == target)
                {
                    _exporting = Task.CompletedTask;
                    return;
                }
            }
        }
    }

    /// <summary>Returns when the file has every entry that was added before, or when that takes too long. The next start completes it then.</summary>
    public async Task FlushExportAsync()
    {
        Task running;
        lock (_exportGate)
        {
            running = _exporting;
        }

        try
        {
            await running.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            _logger.LogWarning("The audit export {ExportPath} is not complete yet. The next start completes it.", _options.AuditLogExportPath);
        }
    }

    public string? MissingEntries { get; private set; }

    /// <summary>
    /// Writes the entries the export lacks, up to <paramref name="ledgerEnd"/>. Entries that could not be written
    /// earlier, for example because the disk was full, follow as soon as writing works again.
    /// </summary>
    private async Task TryExportAsync(long ledgerEnd, CancellationToken ct)
    {
        var exportPath = _options.AuditLogExportPath;
        if (string.IsNullOrWhiteSpace(exportPath))
        {
            return;
        }

        await _exportLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var fullPath = Path.GetFullPath(exportPath);
            var dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var endsMidLine = false;
            var isBehind = false;
            if (!_exportFileRead)
            {
                (var last, endsMidLine) = ReadExportTail(fullPath);

                // Without a file there is nothing to complete: it was rotated away, and a collector that has read it
                // must not receive the whole ledger again. The hash of an entry covers all entries before it, so when the last
                // one in the file is the same as in the ledger, everything before it is, too. Otherwise the file belongs to
                // another ledger, for example from before a restore, and only gets the entries from the start on.
                var isSameLedger = last is not null && last.SequenceId <= (_exportedThrough is null ? _ledgerEndAtStart : ledgerEnd)
                    && await GetAuditEntriesAsync(1, last.SequenceId - 1, ct).ConfigureAwait(false) is [var same] && same.SequenceId == last.SequenceId && same.EntryHash == last.EntryHash;
                if (_exportedThrough is null && last is not null && !isSameLedger)
                {
                    MissingEntries = last.SequenceId > _ledgerEndAtStart
                        ? $"The file for log collectors ends with entry {last.SequenceId}, but the ledger had only {_ledgerEndAtStart} when NineLives started. Somebody has removed the newest entries, or put an older database in its place."
                        : $"Entry {last.SequenceId} is another one in the file for log collectors than in the ledger. Somebody has written the ledger anew, or put another database in its place.";
                }

                _exportedThrough = isSameLedger ? last!.SequenceId : _exportedThrough ?? _ledgerEndAtStart;
                isBehind = _exportedThrough < ledgerEnd - 1;
            }

            var exportedThrough = _exportedThrough ?? ledgerEnd;
            if (exportedThrough >= ledgerEnd)
            {
                _exportFileRead = !endsMidLine;
                return;
            }

            // Until the write has succeeded, nobody knows what the file ends with
            _exportFileRead = false;
            await using (var file = new FileStream(fullPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
            {
                if (endsMidLine)
                {
                    file.WriteByte((byte)'\n');
                }

                if (isBehind)
                {
                    _logger.LogWarning(
                        "The audit export {ExportPath} ends at entry {ExportedThrough}. Adding the entries up to {LedgerEnd}.",
                        exportPath,
                        exportedThrough,
                        ledgerEnd);
                }

                while (exportedThrough < ledgerEnd)
                {
                    var batch = await GetAuditEntriesAsync(ExportBatchSize, exportedThrough, ct).ConfigureAwait(false);
                    if (batch.Count == 0)
                    {
                        break;
                    }

                    using var lines = new MemoryStream();
                    foreach (var entry in batch)
                    {
                        JsonSerializer.Serialize(lines, entry, NineLivesJsonContext.Default.AuditEntry);
                        lines.WriteByte((byte)'\n');
                    }

                    // One write for each batch, so that a collector does not read half a line
                    await file.WriteAsync(lines.GetBuffer().AsMemory(0, (int)lines.Length), ct).ConfigureAwait(false);
                    await file.FlushAsync(ct).ConfigureAwait(false);
                    _exportedThrough = exportedThrough = batch[^1].SequenceId;
                }
            }

            _exportFileRead = true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or SqliteException)
        {
            _logger.LogWarning(
                ex,
                "Could not bring the audit export {ExportPath} up to entry {LedgerEnd}. The SQLite ledger is complete, and the next entry tries again.",
                exportPath,
                ledgerEnd);
        }
        finally
        {
            _exportLock.Release();
        }
    }

    /// <summary>Finds the last entry in the export, and whether the file ends in the middle of a line.</summary>
    private static (AuditEntry? Last, bool EndsMidLine) ReadExportTail(string path)
    {
        if (new FileInfo(path) is not { Exists: true, Length: > 0 })
        {
            return (null, false);
        }

        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (!file.CanSeek || file.Length == 0)
        {
            return (null, false);
        }

        for (var size = Math.Min(file.Length, 64 * 1024); ; size = Math.Min(file.Length, size * 8))
        {
            var tail = new byte[size];
            file.Seek(-size, SeekOrigin.End);
            file.ReadExactly(tail);
            var endsMidLine = tail[^1] != (byte)'\n';

            var rest = tail.AsSpan();
            while (!rest.IsEmpty)
            {
                var lineStart = rest.LastIndexOf((byte)'\n') + 1;
                if (ReadEntry(rest[lineStart..]) is { } entry)
                {
                    return (entry, endsMidLine);
                }

                rest = rest[..Math.Max(0, lineStart - 1)];
            }

            if (size == file.Length || size >= MaxExportTailBytes)
            {
                return (null, endsMidLine);
            }
        }
    }

    private static AuditEntry? ReadEntry(ReadOnlySpan<byte> line)
    {
        try
        {
            var start = line.StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8.Preamble.Length : 0;
            return JsonSerializer.Deserialize(line[start..], NineLivesJsonContext.Default.AuditEntry) is { SequenceId: > 0 } entry ? entry : null;
        }
        catch (JsonException)
        {
            // Half a line, or something that is not an entry
            return null;
        }
    }

    /// <summary>SQLite needs memory that all its users share, which a drive of another computer does not have. The database gets damaged there sooner or later.</summary>
    private void WarnAboutNetworkDrive(string? directory)
    {
        try
        {
            if (directory is not null && OperatingSystem.IsLinux() && new DriveInfo(directory).DriveFormat is { } format && NetworkDrives.Contains(format, StringComparer.OrdinalIgnoreCase))
            {
                _logger.LogError("The database is on a network drive ({Format}). SQLite does not work there, and the database can be damaged. Move {Directory} to a local disk, for example a managed disk.", format, directory);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            _logger.LogDebug(ex, "The kind of drive could not be found out.");
        }
    }

    private static string? EnsureParentDirectoryExists(string connectionString)
    {
        var builder = new SqliteConnectionStringBuilder(connectionString);
        var dataSource = builder.DataSource;
        if (string.IsNullOrWhiteSpace(dataSource) ||
            string.Equals(dataSource, ":memory:", StringComparison.OrdinalIgnoreCase) ||
            dataSource.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var fullPath = Path.GetFullPath(dataSource);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        return directory;
    }

    private static async Task<(List<string> ClickerIds, List<string> NoteIds)> LoadUrgentReporterFloorIdsAsync(
        SqliteConnection connection,
        CancellationToken ct)
    {
        const int maxUrgentCasesPerReporter = 3;
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = $"""
            SELECT case_id,
                   lower(coalesce(json_extract(payload_json, '$.reporter.address'), json_extract(payload_json, '$.reporter.name'), case_id)),
                   json_extract(payload_json, '$.reporter.reportedInteraction'),
                   json_extract(payload_json, '$.reporter.message')
            FROM cases
            WHERE json_extract(payload_json, '$.status') IN ('{nameof(CaseStatus.Open)}', '{nameof(CaseStatus.InProgress)}')
              AND json_extract(payload_json, '$.reporter.isConfirmed') = 1
              AND json_extract(payload_json, '$.reporter.message') IS NOT NULL
              AND json_extract(payload_json, '$.reporterAnswer') IS NULL
            ORDER BY created_at_utc DESC, case_id DESC;
            """;

        var byReporter = new Dictionary<string, List<(string CaseId, bool IsClicker)>>(StringComparer.Ordinal);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var caseId = reader.GetString(0);
            var reporterKey = reader.IsDBNull(1) ? caseId : reader.GetString(1);
            var isClicker = !reader.IsDBNull(2)
                ? reader.GetInt64(2) == 1
                : !reader.IsDBNull(3) && ReporterInteraction.WasReported(reader.GetString(3));

            if (!byReporter.TryGetValue(reporterKey, out var list))
            {
                list = [];
                byReporter[reporterKey] = list;
            }

            list.Add((caseId, isClicker));
        }

        var clickerIds = new List<string>();
        var noteIds = new List<string>();
        foreach (var items in byReporter.Values)
        {
            var taken = 0;
            // Prioritize affirmative clicker/interaction reports ahead of ordinary colleague notes within the 3-case cap.
            foreach (var item in items)
            {
                if (!item.IsClicker)
                {
                    continue;
                }

                clickerIds.Add(item.CaseId);
                if (++taken >= maxUrgentCasesPerReporter)
                {
                    break;
                }
            }

            if (taken >= maxUrgentCasesPerReporter)
            {
                continue;
            }

            foreach (var item in items)
            {
                if (item.IsClicker)
                {
                    continue;
                }

                noteIds.Add(item.CaseId);
                if (++taken >= maxUrgentCasesPerReporter)
                {
                    break;
                }
            }
        }

        return (clickerIds, noteIds);
    }

    private static string SerializeStringArray(IReadOnlyList<string> values)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartArray();
            foreach (var value in values)
            {
                writer.WriteStringValue(value);
            }

            writer.WriteEndArray();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    public void Dispose()
    {
        FlushExportAsync().GetAwaiter().GetResult();
        _keeperConnection?.Dispose();
        _initLock.Dispose();
        _activityLock.Dispose();
        _auditWriteLock.Dispose();
        _exportLock.Dispose();
        _verificationLock.Dispose();
        _caseUpdateLock.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        await FlushExportAsync().ConfigureAwait(false);
        if (_keeperConnection is not null)
        {
            await _keeperConnection.DisposeAsync().ConfigureAwait(false);
        }

        _initLock.Dispose();
        _activityLock.Dispose();
        _auditWriteLock.Dispose();
        _exportLock.Dispose();
        _verificationLock.Dispose();
        _caseUpdateLock.Dispose();
    }
}

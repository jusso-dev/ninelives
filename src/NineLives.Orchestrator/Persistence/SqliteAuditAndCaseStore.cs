using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;

namespace NineLives.Orchestrator.Persistence;

public sealed class SqliteAuditAndCaseStore : IAuditAndCaseStore, IAsyncDisposable, IDisposable
{
    private readonly StorageOptions _options;
    private readonly IAuditHashChain _hashChain;
    private readonly ILogger<SqliteAuditAndCaseStore> _logger;
    private readonly string _effectiveConnectionString;
    private readonly bool _isMemoryDatabase;

    private readonly SemaphoreSlim _initLock = new(1, 1);
    private readonly SemaphoreSlim _auditWriteLock = new(1, 1);

    private SqliteConnection? _memoryKeeperConnection;
    private volatile bool _initialized;

    public SqliteAuditAndCaseStore(
        IOptions<StorageOptions> options,
        IAuditHashChain hashChain,
        ILogger<SqliteAuditAndCaseStore> logger)
    {
        _options = options.Value;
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
                EnsureParentDirectoryExists(_effectiveConnectionString);
            }
            else if (_memoryKeeperConnection is null)
            {
                _memoryKeeperConnection = new SqliteConnection(_effectiveConnectionString);
                await _memoryKeeperConnection.OpenAsync(ct).ConfigureAwait(false);
            }

            await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                PRAGMA foreign_keys=ON;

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

                CREATE INDEX IF NOT EXISTS idx_cases_sentinel_incident
                    ON cases (sentinel_incident_id);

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
                """;

            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            _initialized = true;
        }
        finally
        {
            _initLock.Release();
        }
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
        CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await _auditWriteLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(ct).ConfigureAwait(false);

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

            var nextSequenceId = lastSequenceId + 1;
            var entryId = $"aud_{Guid.NewGuid():N}";
            var timestampUtc = DateTimeOffset.UtcNow;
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

            await transaction.CommitAsync(ct).ConfigureAwait(false);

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

            await TryAppendJsonlExportAsync(entry, ct).ConfigureAwait(false);

            return entry;
        }
        finally
        {
            _auditWriteLock.Release();
        }
    }

    public async Task<IReadOnlyList<AuditEntry>> GetAuditEntriesAsync(
        int limit = 100,
        long? afterSequenceId = null,
        CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var clampedLimit = Math.Clamp(limit, 1, 1000);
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

    public async Task<AuditVerificationResult> VerifyAuditChainAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var orderedEntries = new List<AuditEntry>();

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT sequence_id, entry_id, timestamp_utc, actor, actor_role, auth_method,
                   source_ip, action, resource_type, resource_id, outcome, details_json,
                   previous_hash, entry_hash
            FROM audit_ledger
            ORDER BY sequence_id ASC;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            orderedEntries.Add(ReadAuditEntry(reader));
        }

        return _hashChain.VerifyChain(orderedEntries);
    }

    public async Task SaveCaseAsync(InvestigationCase investigationCase, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var payloadJson = JsonSerializer.Serialize(investigationCase, NineLivesJsonContext.Default.InvestigationCase);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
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
    }

    public async Task<InvestigationCase?> GetCaseAsync(string caseId, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT payload_json FROM cases WHERE case_id = $case_id LIMIT 1;";
        cmd.Parameters.AddWithValue("$case_id", caseId);

        var result = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        if (result is not string payloadJson)
        {
            return null;
        }

        return JsonSerializer.Deserialize(payloadJson, NineLivesJsonContext.Default.InvestigationCase);
    }

    public async Task<IReadOnlyList<InvestigationCase>> ListCasesAsync(int limit = 50, CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var clampedLimit = Math.Clamp(limit, 1, 500);
        var cases = new List<InvestigationCase>();

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT payload_json
            FROM cases
            ORDER BY updated_at_utc DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", clampedLimit);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var payloadJson = reader.GetString(0);
            var item = JsonSerializer.Deserialize(payloadJson, NineLivesJsonContext.Default.InvestigationCase);
            if (item is not null)
            {
                cases.Add(item);
            }
        }

        return cases;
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
        CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var chambers = new List<DetonationChamber>();

        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();

        if (activeOnly)
        {
            cmd.CommandText = """
                SELECT payload_json
                FROM chambers
                WHERE status IN ($provisioning, $running, $quarantined)
                ORDER BY created_at_utc DESC;
                """;
            cmd.Parameters.AddWithValue("$provisioning", nameof(ChamberStatus.Provisioning));
            cmd.Parameters.AddWithValue("$running", nameof(ChamberStatus.Running));
            cmd.Parameters.AddWithValue("$quarantined", nameof(ChamberStatus.Quarantined));
        }
        else
        {
            cmd.CommandText = """
                SELECT payload_json
                FROM chambers
                ORDER BY created_at_utc DESC;
                """;
        }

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

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var connection = new SqliteConnection(_effectiveConnectionString);
        await connection.OpenAsync(ct).ConfigureAwait(false);
        await using var pragmaCmd = connection.CreateCommand();
        pragmaCmd.CommandText = "PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;";
        await pragmaCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return connection;
    }

    private static AuditEntry ReadAuditEntry(SqliteDataReader reader)
    {
        var timestampUtc = DateTimeOffset.Parse(
            reader.GetString(2),
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind);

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

    private async Task TryAppendJsonlExportAsync(AuditEntry entry, CancellationToken ct)
    {
        var exportPath = _options.AuditLogExportPath;
        if (string.IsNullOrWhiteSpace(exportPath))
        {
            return;
        }

        try
        {
            var fullPath = Path.GetFullPath(exportPath);
            var dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var line = JsonSerializer.Serialize(entry, NineLivesJsonContext.Default.AuditEntry) + Environment.NewLine;
            await File.AppendAllTextAsync(fullPath, line, Encoding.UTF8, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            _logger.LogWarning(
                ex,
                "Failed to append audit entry {EntryId} to JSONL export path {ExportPath}; SQLite ledger remains intact.",
                entry.EntryId,
                exportPath);
        }
    }

    private static void EnsureParentDirectoryExists(string connectionString)
    {
        var builder = new SqliteConnectionStringBuilder(connectionString);
        var dataSource = builder.DataSource;
        if (string.IsNullOrWhiteSpace(dataSource) ||
            string.Equals(dataSource, ":memory:", StringComparison.OrdinalIgnoreCase) ||
            dataSource.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var fullPath = Path.GetFullPath(dataSource);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }

    public void Dispose()
    {
        _memoryKeeperConnection?.Dispose();
        _initLock.Dispose();
        _auditWriteLock.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        if (_memoryKeeperConnection is not null)
        {
            await _memoryKeeperConnection.DisposeAsync().ConfigureAwait(false);
        }

        _initLock.Dispose();
        _auditWriteLock.Dispose();
    }
}

using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Persistence;

namespace NineLives.Api;

/// <summary>
/// Backs <c>--backup &lt;file&gt;</c> and <c>--restore &lt;file&gt;</c>. The image has no shell or sqlite3, and copying a live
/// database file can miss recent writes, so the application copies its own database and proves that the copy is sound.
/// </summary>
internal static class DatabaseMaintenance
{
    private const int ChangedLedger = 2;

    /// <summary>
    /// Safe while NineLives is running. Answers 0, or 2 when the copy is complete but somebody has changed the ledger: the
    /// cases of today need a backup then more than ever. With "-", the backup goes to the standard output, so nothing of it
    /// stays in the volume of the container.
    /// </summary>
    public static async Task<int> BackupAsync(string target, Stream? output = null)
    {
        if (target != "-")
        {
            return await BackUpToFileAsync(target, target);
        }

        // Beside the database, because the container has no other place that is large enough. Two can run at the same time.
        var live = new SqliteConnectionStringBuilder(LiveConnectionString()).DataSource;
        DeleteInterruptedStreams(live);
        var file = $"{live}{StreamSuffix}{Guid.NewGuid():N}";
        try
        {
            var result = await BackUpToFileAsync(file, "the standard output");
            if (result is 0 or ChangedLedger)
            {
                output ??= Console.OpenStandardOutput();
                await using var content = File.OpenRead(file);
                await content.CopyToAsync(output);
                await output.FlushAsync();
            }

            return result;
        }
        catch (IOException ex)
        {
            return Fail(ex.Message);
        }
        finally
        {
            DeleteDatabase(file);
        }
    }

    private const string StreamSuffix = ".streaming-";

    /// <summary>What is left when the computer stopped in the middle of a backup.</summary>
    private static void DeleteInterruptedStreams(string live)
    {
        var folder = Path.GetDirectoryName(Path.GetFullPath(live))!;
        foreach (var file in Directory.Exists(folder) ? Directory.GetFiles(folder, $"{Path.GetFileName(live)}{StreamSuffix}*") : [])
        {
            if (File.GetLastWriteTimeUtc(file) < DateTime.UtcNow.AddDays(-1))
            {
                File.Delete(file);
            }
        }
    }

    private static async Task<int> BackUpToFileAsync(string target, string name)
    {
        if (File.Exists(target))
        {
            return Fail($"{target} already exists.");
        }

        try
        {
            await CopyAsync(LiveConnectionString(), ConnectionString(target));
            var (problem, isLedger) = await FindProblemAsync(target);
            if (problem is not null && !isLedger)
            {
                DeleteDatabase(target);
                return Fail($"The backup is not usable, so it was deleted: {problem}");
            }

            var newest = await DescribeNewestEntryAsync(ConnectionString(target));
            // Whoever has the file has all cases, so the ledger says that there is one. A running service adds the entry to
            // its file for log collectors with the next one.
            try
            {
                await RecordAsync("platform.backup", new() { ["file"] = name, ["newestEntry"] = newest });
            }
            catch (Exception ex) when (ex is SqliteException or LedgerException && !isLedger)
            {
                DeleteDatabase(target);
                return Fail($"The backup could not be recorded in the ledger, so it was deleted again: {ex.Message}");
            }
            catch (LedgerException)
            {
                // A ledger that is broken at its end takes no more entries
            }

            if (isLedger)
            {
                Fail($"The backup was written to {name} and is complete, but somebody has changed the ledger: {problem!.TrimEnd('.')}. Keep it as evidence, and keep the older ones. It cannot be restored.");
                return ChangedLedger;
            }

            return Succeed($"Backup written to {name} and verified (newest ledger entry: {newest}).");
        }
        catch (SqliteException ex)
        {
            return Fail(ex.Message);
        }
    }

    /// <summary>
    /// NineLives must be stopped. The replaced database is kept beside the restored one. With "-", the backup comes from the
    /// standard input, so no copy of it has to get into the volume of the container, and none stays there.
    /// </summary>
    public static async Task<int> RestoreAsync(string source, Stream? input = null)
    {
        var isStream = source == "-";
        var name = isStream ? "the backup from the standard input" : source;
        if (!isStream && !File.Exists(source))
        {
            return Fail($"{source} does not exist.");
        }

        // Work on a copy: the backup may be read-only, and it must stay as it is if anything goes wrong.
        var live = LiveConnectionString();
        var livePath = new SqliteConnectionStringBuilder(live).DataSource;
        var candidate = $"{livePath}.restoring";
        try
        {
            var details = new Dictionary<string, string> { ["file"] = isStream ? "the standard input" : source };
            DeleteDatabase(candidate);
            if (isStream)
            {
                await using var file = File.Create(candidate);
                await (input ?? Console.OpenStandardInput()).CopyToAsync(file);
                if (file.Length == 0)
                {
                    return Fail("Nothing came from the standard input, so nothing was changed. End the command with '< backup.db', and give 'docker compose run' the option -T.");
                }
            }
            else
            {
                File.Copy(source, candidate);
            }

            if (await FindProblemAsync(candidate) is { Problem: { } problem })
            {
                return Fail(
                    $"The backup is not usable, so nothing was changed: {problem} " +
                    "What to do: (1) inspect the copy read-only with 'sqlite3 -readonly backup.db \"PRAGMA integrity_check;\"' and read its ledger tip with 'sqlite3 -readonly backup.db \"SELECT sequence_id, entry_hash FROM audit_ledger ORDER BY sequence_id DESC LIMIT 1;\"'; " +
                    "(2) compare that tip against Microsoft Sentinel or verify your off-box audit export file with 'python3 scripts/verify-ledger.py audit.jsonl'; " +
                    "(3) treat an unexplained case/ledger mismatch as suspected tampering and preserve a forensic copy before restoring; " +
                    "(4) restore from an earlier verified backup created with '--backup'. " +
                    "See docs-site/getting-started/operations.md#when-restore-refuses-a-backup.");
            }

            string? previous = null;
            var asideSuffix = $".before-restore-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}";
            if (File.Exists(livePath))
            {
                previous = $"{livePath}{asideSuffix}";
                details["replacedNewestEntry"] = await DescribeNewestEntryAsync(live);
                details["replacedKeptAs"] = previous;
                if (await SetAsideAsync(live, livePath, previous) is { } refusal)
                {
                    return Fail(refusal);
                }

                Console.Error.WriteLine($"The previous database was kept as {previous}.");
            }

            details["restoredNewestEntry"] = await DescribeNewestEntryAsync(ConnectionString(candidate));
            await CopyAsync(ConnectionString(candidate), live);
            await ClearRestoredSessionsAsync(live);

            // From here on the backup is in use, so each step has to happen whatever becomes of the others
            if (previous is not null)
            {
                await CompareAsync(live, previous, details);
            }

            if (previous is null || !await KeepEndedSessionsAsync(live, previous))
            {
                Console.Error.WriteLine($"{(previous is null ? "There was no database here before, so nobody knows which sessions were ended since the backup." : "The sessions that were ended since the backup could not be read.")} Whoever was signed out since then may still be signed in: set a new SECURITY_SESSION_ENCRYPTION_KEY_BASE64, after which everybody has to sign in again.");
            }

            // The file for log collectors has entries that the ledger lacks now. With those that follow, its numbers would
            // start again in the middle, which looks like a changed ledger.
            var export = Configuration()["Storage:AuditLogExportPath"] ?? new StorageOptions().AuditLogExportPath;
            if (!string.IsNullOrWhiteSpace(export) && File.Exists(export))
            {
                try
                {
                    File.Move(export, $"{export}{asideSuffix}");
                    Console.Error.WriteLine($"{export} was kept as {export}{asideSuffix}, and a new one begins.");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Console.Error.WriteLine($"{export} could not be set aside: {ex.Message} It has entries that the ledger lacks now, and its numbers start again in the middle. Move it away before you start NineLives.");
                    export = string.Empty;
                }
            }

            // The entries after the backup are gone, and the chain of the older ones is valid. Only this says what happened.
            await RecordAsync("platform.restore", details, export);
            return Succeed($"Restored {name} (newest ledger entry in backup: {details["restoredNewestEntry"]}). Start NineLives to use it.");
        }
        catch (Exception ex) when (ex is SqliteException or LedgerException or IOException or UnauthorizedAccessException)
        {
            return Fail(ex.Message);
        }
        finally
        {
            // It has every case
            DeleteDatabase(candidate);
        }
    }

    /// <summary>
    /// Says what the backup brings back. A case that was deleted because a person has asked for it must not come back unnoticed,
    /// and two ledgers that differ where both have entries cannot both be the original.
    /// </summary>
    private static async Task CompareAsync(string live, string previous, Dictionary<string, string> details)
    {
        try
        {
            await using var connection = new SqliteConnection(live);
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "ATTACH DATABASE $previous AS previous;";
            command.Parameters.AddWithValue("$previous", previous);
            await command.ExecuteNonQueryAsync();

            command.CommandText = "SELECT min(new.sequence_id) FROM main.audit_ledger new JOIN previous.audit_ledger old ON old.sequence_id = new.sequence_id WHERE old.entry_hash <> new.entry_hash;";
            if (await command.ExecuteScalarAsync() is long first)
            {
                details["differsFromTheReplacedLedgerAt"] = first.ToString(System.Globalization.CultureInfo.InvariantCulture);
                command.CommandText = "SELECT EXISTS (SELECT 1 FROM main.audit_ledger WHERE action = 'platform.restore' AND sequence_id >= $first) OR EXISTS (SELECT 1 FROM previous.audit_ledger WHERE action = 'platform.restore' AND sequence_id >= $first);";
                command.Parameters.AddWithValue("$first", first);
                Console.Error.WriteLine($"The ledger of the backup is not the beginning of the one that it replaces: they differ from entry {first} on. {(await command.ExecuteScalarAsync() is 1L
                    ? "One of them has a restore in this part (platform.restore), which explains it if you know of that restore."
                    : "No restore explains that, so one of them was changed. Keep both files as evidence.")}");
            }

            // What the backup has and somebody has deleted or redacted later. After an earlier restore, numbers were used twice,
            // so only the hash says whether the ledger of the backup knows of an entry. Automatic deletion has many cases in one entry.
            command.CommandText = "SELECT action, resource_id, details_json FROM previous.audit_ledger WHERE action IN ('case.delete', 'case.personal_data.redacted') AND entry_hash NOT IN (SELECT entry_hash FROM main.audit_ledger) ORDER BY sequence_id;";
            var deletedEntries = new List<(string Resource, string Details)>();
            var redactedResources = new HashSet<string>(StringComparer.Ordinal);
            await using (var reader = await command.ExecuteReaderAsync())
            {
                while (await reader.ReadAsync())
                {
                    var action = reader.GetString(0);
                    var resourceId = reader.GetString(1);
                    if (action == "case.delete")
                    {
                        deletedEntries.Add((resourceId, reader.GetString(2)));
                    }
                    else
                    {
                        redactedResources.Add(resourceId);
                    }
                }
            }

            command.CommandText = "SELECT case_id FROM main.cases ORDER BY case_id;";
            var deletedBack = new List<string>();
            var redactedBack = new List<string>();
            await using (var reader = await command.ExecuteReaderAsync())
            {
                while (await reader.ReadAsync())
                {
                    var id = reader.GetString(0);
                    if (deletedEntries.Any(e => e.Resource == id || e.Details.Contains(id, StringComparison.Ordinal)))
                    {
                        deletedBack.Add(id);
                    }
                    else if (redactedResources.Contains(id))
                    {
                        redactedBack.Add(id);
                    }
                }
            }

            if (deletedBack.Count > 0)
            {
                details["deletedCasesThatAreBack"] = string.Join(", ", deletedBack);
                Console.Error.WriteLine($"{(deletedBack.Count == 1 ? "A case was" : $"{deletedBack.Count} cases were")} deleted after this backup and {(deletedBack.Count == 1 ? "is" : "are")} back now: {string.Join(", ", deletedBack)}. Delete {(deletedBack.Count == 1 ? "it" : "them")} again if a person has asked for that. The ledger entry platform.restore has the list.");
            }

            if (redactedBack.Count > 0)
            {
                details["redactedCasesThatAreBack"] = string.Join(", ", redactedBack);
                Console.Error.WriteLine($"Personal details were removed from {(redactedBack.Count == 1 ? "a case" : $"{redactedBack.Count} cases")} after this backup and may be back now: {string.Join(", ", redactedBack)}. Run Remove Personal Details again on {(redactedBack.Count == 1 ? "it" : "each one")}. The ledger entry platform.restore has the list.");
            }
        }
        catch (SqliteException)
        {
            // A damaged database is a common reason to restore
            Console.Error.WriteLine("The previous database cannot be read, so nobody can say which deleted or redacted cases are back now.");
        }
    }

    /// <summary>
    /// The tokens in the browsers do not know about the restore. Somebody who has left and whose sessions were ended since the
    /// backup must not be signed in again, and those who signed in since then must stay on the list.
    /// </summary>
    private static async Task<bool> KeepEndedSessionsAsync(string live, string previous)
    {
        try
        {
            await using var connection = new SqliteConnection(live);
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "ATTACH DATABASE $previous AS previous;";
            command.Parameters.AddWithValue("$previous", previous);
            await command.ExecuteNonQueryAsync();
            command.CommandText = "SELECT name FROM previous.sqlite_master WHERE type = 'table' AND name IN ('revoked_sessions', 'idp_sessions', 'sessions', 'ended_people');";
            var tables = new List<string>();
            await using (var reader = await command.ExecuteReaderAsync())
            {
                while (await reader.ReadAsync())
                {
                    tables.Add(reader.GetString(0));
                }
            }

            foreach (var table in tables)
            {
                if (table == "ended_people")
                {
                    // Older backups predate ended_people; ensure the table exists and never roll ended_at_utc backward.
                    // WHERE true disambiguates ON CONFLICT from a JOIN/SELECT clause in SQLite's parser.
                    command.CommandText = """
                        CREATE TABLE IF NOT EXISTS main.ended_people (person TEXT PRIMARY KEY COLLATE NOCASE, ended_at_utc TEXT NOT NULL);
                        INSERT INTO main.ended_people (person, ended_at_utc)
                        SELECT person, ended_at_utc FROM previous.ended_people WHERE true
                        ON CONFLICT(person) DO UPDATE SET ended_at_utc = CASE WHEN excluded.ended_at_utc > main.ended_people.ended_at_utc THEN excluded.ended_at_utc ELSE main.ended_people.ended_at_utc END;
                        """;
                    await command.ExecuteNonQueryAsync();
                    continue;
                }

                command.CommandText = $"INSERT OR REPLACE INTO main.{table} SELECT * FROM previous.{table};";
                await command.ExecuteNonQueryAsync();
            }

            return tables.Contains("revoked_sessions");
        }
        catch (SqliteException)
        {
            // A damaged database is a common reason to restore
            return false;
        }
    }

    /// <summary>Keeps the current database under another name. Returns why that is not possible, or null.</summary>
    private static async Task<string?> SetAsideAsync(string live, string livePath, string previous)
    {
        const int busy = 5, locked = 6, corrupt = 11, notADatabase = 26;
        try
        {
            await using (var connection = new SqliteConnection(live))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();

                // Needs exclusive access, so it fails while NineLives has the database open. Without this check the
                // restore would replace the data under a running service.
                command.CommandText = "PRAGMA journal_mode=DELETE;";
                command.CommandTimeout = 1;
                await command.ExecuteNonQueryAsync();
            }

            await CopyAsync(live, ConnectionString(previous));
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is busy or locked)
        {
            return "NineLives is still running, so nothing was changed. Stop it and try again.";
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is corrupt or notADatabase)
        {
            // Damage is a common reason to restore. The database cannot be copied, but its files can be kept. Any other
            // failure, such as a full disk, ends the restore with the current database still in place.
            DeleteDatabase(previous);
            foreach (var suffix in FileSuffixes.Where(suffix => File.Exists(livePath + suffix)))
            {
                File.Move(livePath + suffix, previous + suffix);
            }
        }

        return null;
    }

    private static readonly string[] FileSuffixes = ["", "-wal", "-shm"];

    /// <summary>A leftover -wal file would be applied to the next database of the same name.</summary>
    private static void DeleteDatabase(string path)
    {
        // To delete a file in a folder that does not exist is an error, unlike to delete a file that does not exist
        if (!Directory.Exists(Path.GetDirectoryName(Path.GetFullPath(path))))
        {
            return;
        }

        foreach (var suffix in FileSuffixes)
        {
            File.Delete(path + suffix);
        }
    }

    private static async Task CopyAsync(string from, string to)
    {
        await using var source = new SqliteConnection(from);
        await using var destination = new SqliteConnection(to);
        await source.OpenAsync();
        await destination.OpenAsync();
        source.BackupDatabase(destination);

        // One self-contained file instead of a database that depends on a -wal file beside it. NineLives turns WAL on again.
        await using var command = destination.CreateCommand();
        command.CommandText = "PRAGMA journal_mode=DELETE;";
        await command.ExecuteNonQueryAsync();
    }

    /// <summary>What is wrong with a copy, and whether it is only that somebody has changed the ledger.</summary>
    private static async Task<(string? Problem, bool IsLedger)> FindProblemAsync(string path)
    {
        await using (var connection = new SqliteConnection(ConnectionString(path)))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA integrity_check;";
            if (await command.ExecuteScalarAsync() is not "ok")
            {
                return ("SQLite reports that the file is damaged.", false);
            }

            command.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('audit_ledger', 'cases', 'chambers');";
            if (await command.ExecuteScalarAsync() is not 3L)
            {
                return ("this is not a NineLives database.", false);
            }
        }

        await using var store = OpenStore(ConnectionString(path));
        var chain = await store.VerifyAuditChainAsync();
        if (!chain.IsValid)
        {
            return (chain.FailureReason ?? "it cannot be verified.", true);
        }

        if (await FindCaseLedgerMismatchAsync(path) is { } mismatch)
        {
            return (mismatch, false);
        }

        return (null, false);
    }

    /// <summary>
    /// Drops any session rows stored inside the backup itself so an attacker who edits a backup file cannot plant bogus
    /// active sessions; <see cref="KeepEndedSessionsAsync"/> immediately merges the host's real live sessions back in.
    /// </summary>
    private static async Task ClearRestoredSessionsAsync(string live)
    {
        try
        {
            await using var connection = new SqliteConnection(live);
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sessions';";
            if (await command.ExecuteScalarAsync() is 1L)
            {
                command.CommandText = "DELETE FROM main.sessions;";
                await command.ExecuteNonQueryAsync();
            }
        }
        catch (SqliteException)
        {
            // Older backups predating the sessions table have nothing to clear
        }
    }

    /// <summary>
    /// Cross-checks the <c>cases</c> table against its own columns and against <c>audit_ledger</c> to catch backup edits
    /// such as altered verdicts/classifications or tail-truncated audit ledgers with a rewritten <c>sqlite_sequence</c>,
    /// while ignoring unaudited internal metadata syncs (such as Teams notification suppression or chamber opens).
    /// </summary>
    private static async Task<string?> FindCaseLedgerMismatchAsync(string path)
    {
        await using var connection = new SqliteConnection(ConnectionString(path));
        await connection.OpenAsync();

        DateTimeOffset? newestLedgerAt = null;
        await using (var cmd = connection.CreateCommand())
        {
            // Scan all timestamps rather than only ORDER BY sequence_id DESC so supported backward clock corrections
            // do not cause an earlier-sequence entry with a later timestamp to fail backup/restore verification.
            cmd.CommandText = "SELECT timestamp_utc FROM audit_ledger;";
            await using var tsReader = await cmd.ExecuteReaderAsync();
            while (await tsReader.ReadAsync())
            {
                if (DateTimeOffset.TryParse(tsReader.GetString(0), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed) &&
                    (newestLedgerAt is null || parsed > newestLedgerAt.Value))
                {
                    newestLedgerAt = parsed;
                }
            }
        }

        // Load audited status, classification, and verdict/riskScore state per case_id in ledger sequence order.
        var ledgerStatus = new Dictionary<string, (string Status, string? Classification, string? CloseVerdict, int? CloseRiskScore)>(StringComparer.Ordinal);
        var ledgerVerdict = new Dictionary<string, (string Verdict, int? RiskScore)>(StringComparer.Ordinal);
        var hasLaterEvidenceAfterClose = new Dictionary<string, bool>(StringComparer.Ordinal);
        await using (var cmd = connection.CreateCommand())
        {
            cmd.CommandText = """
                SELECT action, resource_id, details_json
                FROM audit_ledger
                WHERE action IN ('case.create', 'case.update', 'case.links.rechecked', 'sample.analyze', 'phishing.inspect', 'phishing.inspect.blocked_ssrf', 'cyberbro.enrich', 'sentinel.incident.ingest')
                ORDER BY sequence_id ASC;
                """;
            await using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                var action = reader.GetString(0);
                var resourceId = reader.GetString(1);
                var detailsRaw = reader.GetString(2);

                Dictionary<string, string>? details;
                try
                {
                    details = JsonSerializer.Deserialize<Dictionary<string, string>>(detailsRaw, NineLivesJsonContext.Default.DictionaryStringString);
                }
                catch (JsonException)
                {
                    continue;
                }

                if (details is null)
                {
                    continue;
                }

                var targetCaseId = action is "sample.analyze" or "cyberbro.enrich"
                    ? details.GetValueOrDefault("caseId") ?? string.Empty
                    : resourceId;
                if (string.IsNullOrWhiteSpace(targetCaseId) || targetCaseId == "standalone")
                {
                    continue;
                }

                static int? ParseRisk(Dictionary<string, string> d) =>
                    d.TryGetValue("riskScore", out var rsStr) && int.TryParse(rsStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedRs) ? parsedRs : null;

                if (action is "case.create" or "sentinel.incident.ingest")
                {
                    ledgerStatus.TryAdd(targetCaseId, (nameof(CaseStatus.Open), null, null, null));
                    if (details.TryGetValue("verdict", out var cv) && !string.IsNullOrWhiteSpace(cv))
                    {
                        ledgerVerdict[targetCaseId] = (cv, ParseRisk(details));
                    }
                }
                else if (action == "sample.analyze")
                {
                    var isNewCase = ledgerStatus.TryAdd(targetCaseId, (nameof(CaseStatus.Open), null, null, null));
                    if (isNewCase && details.TryGetValue("verdict", out var sv) && !string.IsNullOrWhiteSpace(sv))
                    {
                        ledgerVerdict[targetCaseId] = (sv, ParseRisk(details));
                    }
                    else
                    {
                        // Attaching another sample to an existing case recomputes composite verdict.
                        ledgerVerdict.Remove(targetCaseId);
                        hasLaterEvidenceAfterClose[targetCaseId] = true;
                    }
                }
                else if (action == "case.update")
                {
                    if (details.TryGetValue("status", out var st) && !string.IsNullOrWhiteSpace(st))
                    {
                        details.TryGetValue("classification", out var cls);
                        details.TryGetValue("verdict", out var v);
                        var rs = ParseRisk(details);
                        ledgerStatus[targetCaseId] = (st, cls, v, rs);
                        if (st == nameof(CaseStatus.Closed))
                        {
                            hasLaterEvidenceAfterClose[targetCaseId] = false;
                            if (!string.IsNullOrWhiteSpace(v))
                            {
                                ledgerVerdict[targetCaseId] = (v, rs);
                            }
                        }
                    }
                }
                else if (action == "case.links.rechecked")
                {
                    hasLaterEvidenceAfterClose[targetCaseId] = true;
                    if (details.TryGetValue("verdict", out var rv) && !string.IsNullOrWhiteSpace(rv))
                    {
                        ledgerVerdict[targetCaseId] = (rv, ParseRisk(details));
                    }
                }
                else if (action is "phishing.inspect" or "phishing.inspect.blocked_ssrf" or "cyberbro.enrich")
                {
                    // Standalone check (including blocked SSRF checks attached via POST /api/v1/inspect/url) recomputes composite verdict.
                    ledgerVerdict.Remove(targetCaseId);
                    hasLaterEvidenceAfterClose[targetCaseId] = true;
                }
            }
        }

        await using var caseCmd = connection.CreateCommand();
        caseCmd.CommandText = "SELECT case_id, created_at_utc, verdict, risk_score, payload_json FROM cases;";
        await using var caseReader = await caseCmd.ExecuteReaderAsync();
        while (await caseReader.ReadAsync())
        {
            var caseId = caseReader.GetString(0);
            var createdRaw = caseReader.GetString(1);
            var colVerdict = caseReader.GetString(2);
            var colRisk = caseReader.GetInt32(3);
            var payloadJson = caseReader.GetString(4);

            InvestigationCase? item;
            try
            {
                item = JsonSerializer.Deserialize(payloadJson, NineLivesJsonContext.Default.InvestigationCase);
            }
            catch (JsonException)
            {
                return $"Case {caseId} contains unreadable JSON.";
            }

            if (item is null || !string.Equals(item.CaseId, caseId, StringComparison.Ordinal))
            {
                return $"Case {caseId} does not match its stored payload.";
            }

            if (!string.Equals(colVerdict, item.Verdict.ToString(), StringComparison.Ordinal) || colRisk != item.RiskScore)
            {
                return $"Case {caseId} has verdict/risk columns ({colVerdict}/{colRisk}) that do not match its payload ({item.Verdict}/{item.RiskScore}), indicating the backup was edited outside NineLives.";
            }

            if (newestLedgerAt is { } maxLedger)
            {
                // Compare only audited case timestamps (never raw updated_at_utc, chamber opens, or Defender
                // RecordAsync fallback activity which intentionally persists without a ledger entry if the audited
                // transaction fails so an active block/removal is never lost).
                var tolerance = maxLedger.AddSeconds(5);
                var latestAuditedActivity = item.Activity?
                    .Where(a => !IsUnauditedOrFallbackActivity(a))
                    .Select(a => (DateTimeOffset?)a.AtUtc)
                    .DefaultIfEmpty()
                    .Max();
                var latestPriorClose = item.PriorResolutions?
                    .Select(r => (DateTimeOffset?)r.ClosedAtUtc)
                    .DefaultIfEmpty()
                    .Max();
                if ((DateTimeOffset.TryParse(createdRaw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var crt) && crt > tolerance) ||
                    item.CreatedAtUtc > tolerance ||
                    (item.Resolution is { } res && res.ClosedAtUtc > tolerance) ||
                    (latestPriorClose is { } priorAt && priorAt > tolerance) ||
                    (latestAuditedActivity is { } actAt && actAt > tolerance))
                {
                    return $"Case {caseId} has audited activity newer than the newest audit ledger entry ({maxLedger:O}), indicating the audit ledger in the backup was shortened or out of sync.";
                }
            }

            if (ledgerStatus.TryGetValue(caseId, out var expected))
            {
                if (!string.Equals(item.Status.ToString(), expected.Status, StringComparison.Ordinal))
                {
                    return $"Case {caseId} status '{item.Status}' contradicts the audit ledger ('{expected.Status}').";
                }

                if (expected.Status == nameof(CaseStatus.Closed) && !string.IsNullOrWhiteSpace(expected.Classification))
                {
                    if (item.Resolution is null || !string.Equals(item.Resolution.Classification.ToString(), expected.Classification, StringComparison.Ordinal))
                    {
                        return $"Case {caseId} closing classification '{item.Resolution?.Classification.ToString() ?? "none"}' contradicts the audit ledger ('{expected.Classification}').";
                    }

                    if (!string.IsNullOrWhiteSpace(expected.CloseVerdict) && item.Resolution.Verdict is { } resVerdict &&
                        !string.Equals(resVerdict.ToString(), expected.CloseVerdict, StringComparison.Ordinal))
                    {
                        return $"Case {caseId} verdict-when-closed '{resVerdict}' contradicts the audit ledger ('{expected.CloseVerdict}').";
                    }

                    if (expected.CloseRiskScore is { } closeRisk && item.Resolution.RiskScore is { } resRisk && resRisk != closeRisk)
                    {
                        return $"Case {caseId} risk-when-closed '{resRisk}' contradicts the audit ledger ('{closeRisk}').";
                    }
                }
            }

            if (ledgerVerdict.TryGetValue(caseId, out var evCheck) && !hasLaterEvidenceAfterClose.GetValueOrDefault(caseId))
            {
                if (!string.Equals(item.Verdict.ToString(), evCheck.Verdict, StringComparison.Ordinal))
                {
                    return $"Case {caseId} verdict '{item.Verdict}' contradicts the audit ledger ('{evCheck.Verdict}').";
                }

                if (evCheck.RiskScore is { } expectedRisk && item.RiskScore != expectedRisk)
                {
                    return $"Case {caseId} risk score '{item.RiskScore}' contradicts the audit ledger ('{expectedRisk}').";
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Chamber lifecycle activities and Defender <c>RecordAsync</c> fallback activities can genuinely be written
    /// without a matching ledger entry, so they must not cause a valid database backup to fail verification.
    /// </summary>
    private static bool IsUnauditedOrFallbackActivity(CaseActivity activity) =>
        activity.IsAboutChamber ||
        activity.Summary is "Searched Defender XDR" or "Searched mailboxes for copies of the email" ||
        activity.Summary.StartsWith("Skipped storing Defender ", StringComparison.Ordinal) ||
        activity.Summary.StartsWith("Had ", StringComparison.Ordinal) ||
        activity.Summary.StartsWith("Asked Defender to ", StringComparison.Ordinal) ||
        activity.Summary.StartsWith("Defender refused to ", StringComparison.Ordinal) ||
        activity.Summary.StartsWith("Blocked ", StringComparison.Ordinal) ||
        activity.Summary.StartsWith("Removed ", StringComparison.Ordinal);

    private static SqliteAuditAndCaseStore OpenStore(string connectionString, string exportPath = "") => new(
        Options.Create(new StorageOptions { SqliteConnectionString = connectionString, AuditLogExportPath = exportPath }),
        new AuditHashChain(),
        NullLogger<SqliteAuditAndCaseStore>.Instance)
    { LeavesFreeSpace = true };

    private static async Task RecordAsync(string action, Dictionary<string, string> details, string exportPath = "")
    {
        // A running service can be busy with a large case or with deleting old ones
        const int patienceSeconds = 60;
        var connection = new SqliteConnectionStringBuilder(LiveConnectionString()) { DefaultTimeout = patienceSeconds }.ToString();
        await using var store = OpenStore(connection, exportPath);
        await store.AppendAuditAsync(new LedgerEntry(new AuditActor("system:maintenance", "System", "CommandLine", "127.0.0.1"), action, "Database", "ninelives", "Success", details));
    }

    /// <summary>Its number and hash, with which an auditor can tell what a file contains.</summary>
    private static async Task<string> DescribeNewestEntryAsync(string connectionString)
    {
        try
        {
            await using var connection = new SqliteConnection(connectionString);
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT sequence_id || ' ' || entry_hash FROM audit_ledger ORDER BY sequence_id DESC LIMIT 1;";
            return await command.ExecuteScalarAsync() as string ?? "none";
        }
        catch (SqliteException)
        {
            // A damaged database is a common reason to restore
            return "unknown";
        }
    }

    private static IConfigurationRoot Configuration() => new ConfigurationBuilder()
        .SetBasePath(AppContext.BaseDirectory)
        .AddJsonFile("appsettings.json", optional: true)
        .AddEnvironmentVariables()
        .Build();

    private static string LiveConnectionString()
    {
        var configured = Configuration()["Storage:SqliteConnectionString"] ?? new StorageOptions().SqliteConnectionString;
        return ConnectionString(new SqliteConnectionStringBuilder(configured).DataSource);
    }

    private static string ConnectionString(string path) =>
        new SqliteConnectionStringBuilder { DataSource = path, Pooling = false, DefaultTimeout = 5 }.ToString();

    private static int Succeed(string message)
    {
        // The standard output can be the backup itself
        Console.Error.WriteLine(message);
        return 0;
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}

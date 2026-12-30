using System.Globalization;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;

namespace NineLives.Orchestrator.Persistence;

/// <summary>
/// What can be searched for in the cases, in a table of its own. Without it, every search reads every case in full, which
/// takes seconds after a year. Triggers keep it up to date, so a version of NineLives that does not know the table does, too.
/// </summary>
internal static class CaseIndex
{
    public const int Indicator = 0;
    public const int File = 1;
    public const int Text = 2;
    public const int IncidentNumber = 3;
    public const int Sender = 4;
    public const int Subject = 5;
    public const int Recipients = 6;
    public const int Note = 7;
    public const int Person = 8;

    // Few enough that the changes stay small and nothing is sorted in a temporary file, for which containers have little room
    private const int CasesAtOnce = 200;

    // "new" is the row of a trigger, or one of the cases when the table is filled for the first time.
    // "shown" is empty when it is the same as the value.
    private const string Rows = """
        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT DISTINCT new.case_id, 0, lower(json_extract(i.value, '$.value')), iif(lower(json_extract(i.value, '$.value')) = json_extract(i.value, '$.value'), '', json_extract(i.value, '$.value'))
        FROM {source}json_each(new.payload_json, '$.extractedIocs') i WHERE json_extract(i.value, '$.value') IS NOT NULL;

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT DISTINCT new.case_id, 1, lower(json_extract(a.value, '$.sha256')), coalesce(json_extract(a.value, '$.fileName'), '')
        FROM {source}json_each(new.payload_json, '$.artifactAnalyses') a WHERE json_extract(a.value, '$.sha256') IS NOT NULL;

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT DISTINCT new.case_id, 2, lower(t.value), iif(lower(t.value) = t.value, '', t.value)
        FROM {source}json_each(json_array(new.case_id, new.sentinel_incident_id, json_extract(new.payload_json, '$.title'), json_extract(new.payload_json, '$.source'), json_extract(new.payload_json, '$.createdBy'), json_extract(new.payload_json, '$.assignedTo'), json_extract(new.payload_json, '$.externalId'))) t
        WHERE t.value IS NOT NULL;

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT new.case_id, 3, CAST(n.value AS TEXT), ''
        FROM {source}json_each(json_array(json_extract(new.payload_json, '$.sentinelIncidentNumber'))) n WHERE n.value IS NOT NULL;

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT DISTINCT new.case_id, 4 + e.key, lower(iif(length(e.value) > 700, substr(e.value, 1, 350) || ' … ' || substr(e.value, -350), e.value)),
            iif(lower(e.value) = e.value AND length(e.value) <= 700, '', iif(length(e.value) > 700, substr(e.value, 1, 350) || ' … ' || substr(e.value, -350), e.value))
        FROM {source}json_each(new.payload_json, '$.artifactAnalyses') a, json_each(json_array(json_extract(a.value, '$.email.from'), json_extract(a.value, '$.email.subject'), json_extract(a.value, '$.email.recipients'))) e WHERE e.value <> '';

        INSERT OR IGNORE INTO case_values (case_id, kind, value, shown)
        SELECT DISTINCT new.case_id, 4, lower(iif(length(rt.value) > 700, substr(rt.value, 1, 350) || ' … ' || substr(rt.value, -350), rt.value)),
            iif(lower(rt.value) = rt.value AND length(rt.value) <= 700, '', iif(length(rt.value) > 700, substr(rt.value, 1, 350) || ' … ' || substr(rt.value, -350), rt.value))
        FROM {source}json_each(new.payload_json, '$.artifactAnalyses') a, json_each(json_array(json_extract(a.value, '$.email.replyTo'))) rt WHERE rt.value <> '';

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT new.case_id, 8, lower(p.value), iif(lower(p.value) = p.value, '', p.value)
        FROM {source}json_each(new.payload_json, '$.exposure.sightings') s, json_each(json_array(json_extract(s.value, '$.user'), json_extract(s.value, '$.device'))) p WHERE p.value <> ''
        UNION
        SELECT new.case_id, 8, lower(json_extract(c.value, '$.recipient')), iif(lower(json_extract(c.value, '$.recipient')) = json_extract(c.value, '$.recipient'), '', json_extract(c.value, '$.recipient'))
        FROM {source}json_each(new.payload_json, '$.emailCopies.copies') c WHERE json_extract(c.value, '$.recipient') <> ''
        UNION
        SELECT new.case_id, 8, lower(r.value), iif(lower(r.value) = r.value, '', r.value)
        FROM {source}json_each(json_array(json_extract(new.payload_json, '$.reporter.name'), json_extract(new.payload_json, '$.reporter.address'))) r WHERE r.value <> '';
        """;

    // What people have written: notes, conclusions, messages with a report, email body/reply-to text, and pasted input.
    // A case that has several reports has the later messages in its activity only.
    private const string Notes = """
        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT DISTINCT new.case_id, 7, '', lower(coalesce(json_extract(a.value, '$.comment'), json_extract(a.value, '$.summary')))
        FROM {source}json_each(new.payload_json, '$.activity') a
        WHERE json_extract(a.value, '$.comment') <> '' OR instr(json_extract(a.value, '$.summary'), 'Reported by ') > 0;

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT new.case_id, 7, 'field ' || n.key, lower(n.value)
        FROM {source}json_each(json_array(json_extract(new.payload_json, '$.resolution.comment'), json_extract(new.payload_json, '$.reporter.message'))) n WHERE n.value <> '';

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT DISTINCT new.case_id, 7, 'email ' || a.key, lower(f.value)
        FROM {source}json_each(new.payload_json, '$.artifactAnalyses') a,
             json_each(json_array(json_extract(a.value, '$.email.text'))) f
        WHERE f.value <> '';

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT new.case_id, 7, 'raw', lower(substr(r.value, 1, 32768))
        FROM {source}json_each(json_array(json_extract(new.payload_json, '$.rawInput'))) r
        WHERE r.value <> '' AND r.value NOT LIKE 'file:%';
        """;

    /// <summary>How the rows above write a sender or a subject, for a search that needs all of it.</summary>
    public static string ValueOf(string text) => $"lower(iif(length({text}) > 700, substr({text}, 1, 350) || ' … ' || substr({text}, -350), {text}))";

    /// <summary>
    /// How the database can have written what somebody types. It only knows the small letters of English, so a title such as
    /// "Rechnung Übersicht" is there as "rechnung Übersicht". Each word of a text with such letters is searched for by itself,
    /// because any of them can have a capital.
    /// </summary>
    public static IReadOnlyList<IReadOnlyList<string>> WordsOf(string typed) =>
        typed.All(char.IsAscii) ? [[typed.ToLowerInvariant()]] : EachWordOf(typed);

    /// <summary>For words that are in different places, such as the name of a person and a part of the subject.</summary>
    public static IReadOnlyList<IReadOnlyList<string>> EachWordOf(string typed) => [.. typed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(FormsOf)];

    /// <summary>The ways to write one word.</summary>
    public static IReadOnlyList<string> FormsOf(string typed)
    {
        string With(Func<char, int, char> form) => string.Concat(typed.Select((ch, i) => char.IsAscii(ch) ? char.ToLowerInvariant(ch) : form(ch, i)));
        return [.. new[]
        {
            typed.ToLowerInvariant(), With((ch, _) => ch), With((ch, _) => char.ToUpperInvariant(ch)),
            With((ch, i) => i == 0 ? char.ToUpperInvariant(ch) : char.ToLowerInvariant(ch)),
            With((ch, i) => i == 0 || !char.IsLetter(typed[i - 1]) ? char.ToUpperInvariant(ch) : char.ToLowerInvariant(ch))
        }.Distinct(StringComparer.Ordinal)];
    }

    private static readonly string[] Fields = ["extractedIocs", "artifactAnalyses", "title", "source", "createdBy", "assignedTo", "sentinelIncidentNumber", "exposure", "emailCopies", "reporter", "rawInput"];

    // Almost every change adds to the activity, and must not write all indicators again
    private static readonly string[] FieldsWithNotes = ["activity", "resolution", "reporter"];

    // Confirmed, still-removed email copies, indexed in their own table so cross-case duplicate-removal checks stay O(log N)
    // and never leak internal Defender IDs into full-text case searches.
    private const string RemovedEmailRows = """
        INSERT OR REPLACE INTO case_removed_emails (network_message_id, recipient, case_id, removed_by, removed_at_utc)
        SELECT lower(json_extract(e.value, '$.networkMessageId')),
               lower(json_extract(e.value, '$.recipient')),
               new.case_id,
               coalesce(json_extract(e.value, '$.removedBy'), ''),
               json_extract(e.value, '$.removedAtUtc')
        FROM {source}json_each(new.payload_json, '$.emailCopies.copies') e
        WHERE json_extract(e.value, '$.removedAtUtc') IS NOT NULL
          AND json_extract(e.value, '$.returnedAtUtc') IS NULL
          AND coalesce(json_extract(e.value, '$.isRemovalUnconfirmed'), 0) = 0
          AND json_extract(e.value, '$.stillThereAtUtc') IS NULL
          AND json_extract(e.value, '$.networkMessageId') IS NOT NULL
          AND json_extract(e.value, '$.recipient') IS NOT NULL;
        """;

    /// <summary>Creates and fills the table when the database is from a version that did not have it.</summary>
    public static async Task EnsureCreatedAsync(SqliteConnection connection, ILogger logger, CancellationToken ct)
    {
        // The triggers come last, so without them the table is not complete, and other versions may have changed cases since.
        // Those of a version that put something else into the table do not count either.
        var notes = Notes.Replace("{source}", string.Empty, StringComparison.Ordinal);
        var added = $"{Rows.Replace("{source}", string.Empty, StringComparison.Ordinal)}\n{notes}";
        await using (var check = connection.CreateCommand())
        {
            check.CommandText = "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'case_values_added' AND instr(sql, $added) > 0);";
            check.Parameters.AddWithValue("$added", added);
            if (Convert.ToInt64(await check.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) == 1)
            {
                return;
            }
        }

        await RunAsync(connection, """
            BEGIN IMMEDIATE;
            DROP TRIGGER IF EXISTS case_values_added;
            DROP TRIGGER IF EXISTS case_values_changed;
            DROP TRIGGER IF EXISTS case_values_noted;
            DROP TRIGGER IF EXISTS case_values_removed;
            DROP TABLE IF EXISTS case_values;
            CREATE TABLE case_values (
                case_id TEXT NOT NULL,
                kind INTEGER NOT NULL,
                value TEXT NOT NULL,
                shown TEXT NOT NULL,
                PRIMARY KEY (case_id, kind, value, shown)
            ) WITHOUT ROWID;
            CREATE INDEX idx_case_values_value ON case_values (value);
            COMMIT;
            """, ct).ConfigureAwait(false);

        var cases = new List<string>();
        await using (var list = connection.CreateCommand())
        {
            list.CommandText = "SELECT case_id FROM cases ORDER BY case_id;";
            await using var reader = await list.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                cases.Add(reader.GetString(0));
            }
        }

        if (cases.Count > 0)
        {
            logger.LogInformation("Preparing {CaseCount} cases for faster searches. This happens once and can take minutes.", cases.Count);
        }

        // The values are added all over the table, which goes much faster in memory. Nothing is lost when the computer stops
        // here, because an unfinished table is made anew.
        await RunAsync(connection, "PRAGMA cache_size=-131072; PRAGMA synchronous=NORMAL;", ct).ConfigureAwait(false);
        foreach (var part in cases.Chunk(CasesAtOnce))
        {
            await FillAsync(connection, part, logger, ct).ConfigureAwait(false);
        }

        await RunAsync(connection, "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA cache_size=-2000; PRAGMA synchronous=FULL;", ct).ConfigureAwait(false);

        static string IsChanged(string[] fields) => string.Join(" OR ", fields.Select(f => $"json_extract(old.payload_json, '$.{f}') IS NOT json_extract(new.payload_json, '$.{f}')"));
        await RunAsync(connection, $"""
            BEGIN IMMEDIATE;
            CREATE TRIGGER case_values_changed AFTER UPDATE ON cases
            WHEN old.sentinel_incident_id IS NOT new.sentinel_incident_id OR {IsChanged(Fields)}
            BEGIN DELETE FROM case_values WHERE case_id = old.case_id; {added} END;
            CREATE TRIGGER case_values_noted AFTER UPDATE ON cases
            WHEN {IsChanged(FieldsWithNotes)}
            BEGIN DELETE FROM case_values WHERE case_id = old.case_id AND kind = {Note}; {notes} END;
            CREATE TRIGGER case_values_removed AFTER DELETE ON cases BEGIN DELETE FROM case_values WHERE case_id = old.case_id; END;
            CREATE TRIGGER case_values_added AFTER INSERT ON cases BEGIN {added} END;
            COMMIT;
            """, ct).ConfigureAwait(false);
    }

    /// <summary>A case that is damaged cannot be searched. It must not keep the others, or the service, from working.</summary>
    private static async Task FillAsync(SqliteConnection connection, string[] cases, ILogger logger, CancellationToken ct)
    {
        const int damaged = 11;
        const int error = 1;
        try
        {
            await using var transaction = connection.BeginTransaction(deferred: false);
            await using var cmd = connection.CreateCommand();
            cmd.Transaction = transaction;
            cmd.CommandText = $"{Rows}\n{Notes}".Replace("{source}", "(SELECT * FROM cases WHERE case_id BETWEEN $first AND $last) AS new, ", StringComparison.Ordinal);
            cmd.Parameters.AddWithValue("$first", cases[0]);
            cmd.Parameters.AddWithValue("$last", cases[^1]);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await transaction.CommitAsync(ct).ConfigureAwait(false);
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is damaged or error)
        {
            if (cases.Length == 1)
            {
                logger.LogError(ex, "Case {CaseId} is damaged in the database, so a search does not find it. Restore a backup.", cases[0]);
                return;
            }

            foreach (var half in cases.Chunk((cases.Length + 1) / 2))
            {
                await FillAsync(connection, half, logger, ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Creates and fills the removed-email index used to refuse duplicate removals across cases of one campaign.</summary>
    public static async Task EnsureRemovedEmailsIndexCreatedAsync(SqliteConnection connection, ILogger logger, CancellationToken ct)
    {
        var added = RemovedEmailRows.Replace("{source}", string.Empty, StringComparison.Ordinal);
        await using (var check = connection.CreateCommand())
        {
            check.CommandText = "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'case_removed_emails_added' AND instr(sql, $added) > 0);";
            check.Parameters.AddWithValue("$added", added);
            if (Convert.ToInt64(await check.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) == 1)
            {
                return;
            }
        }

        await RunAsync(connection, """
            BEGIN IMMEDIATE;
            DROP TRIGGER IF EXISTS case_removed_emails_added;
            DROP TRIGGER IF EXISTS case_removed_emails_changed;
            DROP TRIGGER IF EXISTS case_removed_emails_removed;
            DROP TABLE IF EXISTS case_removed_emails;
            CREATE TABLE case_removed_emails (
                network_message_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                case_id TEXT NOT NULL,
                removed_by TEXT NOT NULL,
                removed_at_utc TEXT NOT NULL,
                PRIMARY KEY (network_message_id, recipient, case_id)
            ) WITHOUT ROWID;
            CREATE INDEX idx_case_removed_emails_case ON case_removed_emails (case_id);
            COMMIT;
            """, ct).ConfigureAwait(false);

        var cases = new List<string>();
        await using (var list = connection.CreateCommand())
        {
            list.CommandText = "SELECT case_id FROM cases ORDER BY case_id;";
            await using var reader = await list.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                cases.Add(reader.GetString(0));
            }
        }

        foreach (var part in cases.Chunk(CasesAtOnce))
        {
            await FillRemovedEmailsAsync(connection, part, logger, ct).ConfigureAwait(false);
        }

        await RunAsync(connection, $"""
            BEGIN IMMEDIATE;
            CREATE TRIGGER case_removed_emails_changed AFTER UPDATE ON cases
            WHEN json_extract(old.payload_json, '$.emailCopies') IS NOT json_extract(new.payload_json, '$.emailCopies')
            BEGIN DELETE FROM case_removed_emails WHERE case_id = old.case_id; {added} END;
            CREATE TRIGGER case_removed_emails_removed AFTER DELETE ON cases
            BEGIN DELETE FROM case_removed_emails WHERE case_id = old.case_id; END;
            CREATE TRIGGER case_removed_emails_added AFTER INSERT ON cases
            WHEN json_extract(new.payload_json, '$.emailCopies') IS NOT NULL
            BEGIN {added} END;
            COMMIT;
            """, ct).ConfigureAwait(false);
    }

    private static async Task FillRemovedEmailsAsync(SqliteConnection connection, string[] cases, ILogger logger, CancellationToken ct)
    {
        const int damaged = 11;
        const int error = 1;
        try
        {
            await using var transaction = connection.BeginTransaction(deferred: false);
            await using var cmd = connection.CreateCommand();
            cmd.Transaction = transaction;
            cmd.CommandText = RemovedEmailRows.Replace("{source}", "(SELECT * FROM cases WHERE case_id BETWEEN $first AND $last) AS new, ", StringComparison.Ordinal);
            cmd.Parameters.AddWithValue("$first", cases[0]);
            cmd.Parameters.AddWithValue("$last", cases[^1]);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await transaction.CommitAsync(ct).ConfigureAwait(false);
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is damaged or error)
        {
            if (cases.Length == 1)
            {
                logger.LogError(ex, "Case {CaseId} is damaged in the database, so its removed emails could not be indexed. Restore a backup.", cases[0]);
                return;
            }

            foreach (var half in cases.Chunk((cases.Length + 1) / 2))
            {
                await FillRemovedEmailsAsync(connection, half, logger, ct).ConfigureAwait(false);
            }
        }
    }

    // Pre-v1.2.4 Benign calendar invitations (.ics) with HTTP/HTTPS URLs and no recorded link inspections, indexed in their own
    // tiny table so every queue refresh and System check is O(1) without scanning cases or reparsing payload_json.
    private const string UncheckedIcsRows = """
        INSERT OR REPLACE INTO case_unchecked_ics (case_id)
        SELECT new.case_id
        FROM {source}
        WHERE new.verdict = 'Benign'
          AND CASE WHEN json_valid(new.payload_json) THEN
              coalesce(json_array_length(new.payload_json, '$.phishingInspections'), 0) = 0
              AND EXISTS (
                  SELECT 1 FROM json_each(new.payload_json, '$.artifactAnalyses') a
                  WHERE json_extract(a.value, '$.detectedFileType') = 'Calendar Invitation'
                     OR lower(coalesce(json_extract(a.value, '$.fileName'), '')) LIKE '%.ics'
              )
              AND EXISTS (
                  SELECT 1 FROM json_each(new.payload_json, '$.extractedIocs') i
                  WHERE json_extract(i.value, '$.type') = 'Url'
                    AND (lower(coalesce(json_extract(i.value, '$.value'), '')) LIKE 'http://%'
                      OR lower(coalesce(json_extract(i.value, '$.value'), '')) LIKE 'https://%')
              )
          ELSE 0 END;
        """;

    /// <summary>Creates and fills the unchecked pre-v1.2.4 calendar-invitation index.</summary>
    public static async Task EnsureUncheckedIcsIndexCreatedAsync(SqliteConnection connection, ILogger logger, CancellationToken ct)
    {
        var added = UncheckedIcsRows.Replace("{source}", "(SELECT new.case_id, new.verdict, new.payload_json) AS new", StringComparison.Ordinal);
        await using (var check = connection.CreateCommand())
        {
            check.CommandText = "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'case_unchecked_ics_added' AND instr(sql, $added) > 0);";
            check.Parameters.AddWithValue("$added", added);
            if (Convert.ToInt64(await check.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) == 1)
            {
                return;
            }
        }

        await RunAsync(connection, """
            BEGIN IMMEDIATE;
            DROP TRIGGER IF EXISTS case_unchecked_ics_added;
            DROP TRIGGER IF EXISTS case_unchecked_ics_changed;
            DROP TRIGGER IF EXISTS case_unchecked_ics_removed;
            DROP TABLE IF EXISTS case_unchecked_ics;
            CREATE TABLE case_unchecked_ics (
                case_id TEXT PRIMARY KEY
            ) WITHOUT ROWID;
            COMMIT;
            """, ct).ConfigureAwait(false);

        var cases = new List<string>();
        await using (var list = connection.CreateCommand())
        {
            list.CommandText = "SELECT case_id FROM cases WHERE verdict = 'Benign' ORDER BY case_id;";
            await using var reader = await list.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                cases.Add(reader.GetString(0));
            }
        }

        foreach (var part in cases.Chunk(CasesAtOnce))
        {
            await FillUncheckedIcsAsync(connection, part, logger, ct).ConfigureAwait(false);
        }

        await RunAsync(connection, $"""
            BEGIN IMMEDIATE;
            CREATE TRIGGER case_unchecked_ics_changed AFTER UPDATE ON cases
            WHEN old.verdict IS NOT new.verdict
              OR json_extract(old.payload_json, '$.phishingInspections') IS NOT json_extract(new.payload_json, '$.phishingInspections')
              OR json_extract(old.payload_json, '$.artifactAnalyses') IS NOT json_extract(new.payload_json, '$.artifactAnalyses')
              OR json_extract(old.payload_json, '$.extractedIocs') IS NOT json_extract(new.payload_json, '$.extractedIocs')
            BEGIN DELETE FROM case_unchecked_ics WHERE case_id = old.case_id; {added} END;
            CREATE TRIGGER case_unchecked_ics_removed AFTER DELETE ON cases
            BEGIN DELETE FROM case_unchecked_ics WHERE case_id = old.case_id; END;
            CREATE TRIGGER case_unchecked_ics_added AFTER INSERT ON cases
            WHEN new.verdict = 'Benign'
            BEGIN {added} END;
            COMMIT;
            """, ct).ConfigureAwait(false);
    }

    private static async Task FillUncheckedIcsAsync(SqliteConnection connection, string[] cases, ILogger logger, CancellationToken ct)
    {
        const int damaged = 11;
        const int error = 1;
        try
        {
            await using var transaction = connection.BeginTransaction(deferred: false);
            await using var cmd = connection.CreateCommand();
            cmd.Transaction = transaction;
            cmd.CommandText = UncheckedIcsRows.Replace("{source}", "(SELECT case_id, verdict, payload_json FROM cases WHERE case_id BETWEEN $first AND $last) AS new", StringComparison.Ordinal);
            cmd.Parameters.AddWithValue("$first", cases[0]);
            cmd.Parameters.AddWithValue("$last", cases[^1]);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await transaction.CommitAsync(ct).ConfigureAwait(false);
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is damaged or error)
        {
            if (cases.Length == 1)
            {
                logger.LogError(ex, "Case {CaseId} is damaged in the database, so it could not be checked for unvisited calendar links. Restore a backup.", cases[0]);
                return;
            }

            foreach (var half in cases.Chunk((cases.Length + 1) / 2))
            {
                await FillUncheckedIcsAsync(connection, half, logger, ct).ConfigureAwait(false);
            }
        }
    }

    private static async Task<object?> RunAsync(SqliteConnection connection, string sql, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = sql;
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
    }
}

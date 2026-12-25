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

    // "new" is the row of a trigger, or each row of the table when it is filled for the first time.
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
        FROM {source}json_each(json_array(new.case_id, new.sentinel_incident_id, json_extract(new.payload_json, '$.title'), json_extract(new.payload_json, '$.source'), json_extract(new.payload_json, '$.createdBy'), json_extract(new.payload_json, '$.assignedTo'))) t
        WHERE t.value IS NOT NULL;

        INSERT INTO case_values (case_id, kind, value, shown)
        SELECT new.case_id, 3, CAST(n.value AS TEXT), ''
        FROM {source}json_each(json_array(json_extract(new.payload_json, '$.sentinelIncidentNumber'))) n WHERE n.value IS NOT NULL;
        """;

    private static readonly string[] Fields = ["extractedIocs", "artifactAnalyses", "title", "source", "createdBy", "assignedTo", "sentinelIncidentNumber"];

    /// <summary>Creates and fills the table when the database is from a version that did not have it.</summary>
    public static async Task EnsureCreatedAsync(SqliteConnection connection, ILogger logger, CancellationToken ct)
    {
        await using var transaction = connection.BeginTransaction(deferred: false);
        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'case_values');";
        if (Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) == 1)
        {
            return;
        }

        cmd.CommandText = "SELECT COUNT(*) FROM cases;";
        if (await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is long count and > 0)
        {
            logger.LogInformation("Preparing {CaseCount} cases for faster searches. This happens once and can take minutes.", count);
        }

        var added = Rows.Replace("{source}", string.Empty, StringComparison.Ordinal);
        var changed = string.Join(" OR ", Fields.Select(f => $"json_extract(old.payload_json, '$.{f}') IS NOT json_extract(new.payload_json, '$.{f}')"));
        cmd.CommandText = $"""
            CREATE TABLE case_values (
                case_id TEXT NOT NULL,
                kind INTEGER NOT NULL,
                value TEXT NOT NULL,
                shown TEXT NOT NULL,
                PRIMARY KEY (case_id, kind, value, shown)
            ) WITHOUT ROWID;

            {Rows.Replace("{source}", "cases AS new, ", StringComparison.Ordinal)}

            CREATE INDEX idx_case_values_value ON case_values (value);

            CREATE TRIGGER case_values_added AFTER INSERT ON cases BEGIN {added} END;
            CREATE TRIGGER case_values_changed AFTER UPDATE ON cases
            WHEN old.sentinel_incident_id IS NOT new.sentinel_incident_id OR {changed}
            BEGIN DELETE FROM case_values WHERE case_id = old.case_id; {added} END;
            CREATE TRIGGER case_values_removed AFTER DELETE ON cases BEGIN DELETE FROM case_values WHERE case_id = old.case_id; END;
            """;
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        await transaction.CommitAsync(ct).ConfigureAwait(false);
    }
}

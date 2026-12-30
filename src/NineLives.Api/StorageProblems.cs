using Microsoft.Data.Sqlite;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Orchestrator.Persistence;

namespace NineLives.Api;

/// <summary>
/// Somebody who cannot sign in because a disk is full has to know whom to tell. Without this, they read about an unexpected
/// error, like for any other mistake in the program.
/// </summary>
internal static class StorageProblems
{
    /// <summary>"SQLite Error 14: 'unable to open database file'" names neither the file nor what is wrong with it.</summary>
    public static void LogUnusableDatabase(ILoggerFactory loggers, StorageOptions options, string problem, bool isPermission)
    {
        var file = Path.GetFullPath(new SqliteConnectionStringBuilder(options.SqliteConnectionString).DataSource);
        var folder = Path.GetDirectoryName(file) ?? file;
        loggers.CreateLogger("NineLives.Startup").LogCritical(
            "NineLives cannot start, because it cannot use its database {File}. {Problem} {Remedy}",
            file, problem, isPermission ? $"The user of the service needs to be able to write to the folder {folder}. In the container this is the user 1654: 'chown -R 1654:1654' on the host helps when the folder is mounted from there." : "See the runbook in docs-site/getting-started/operations.md.");
    }

    public static async Task TranslateAsync(HttpContext context, RequestDelegate next)
    {
        try
        {
            await next(context);
        }
        catch (SqliteException ex) when (StorageHealth.Describe(ex.SqliteErrorCode) is { } problem)
        {
            context.RequestServices.GetService<SqliteAuditAndCaseStore>()?.NoteStorageProblem(problem);
            throw new StorageUnavailableException(problem, ex);
        }
    }
}

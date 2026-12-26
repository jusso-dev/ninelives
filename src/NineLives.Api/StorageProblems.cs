using Microsoft.Data.Sqlite;
using NineLives.Core.Models;

namespace NineLives.Api;

/// <summary>
/// Somebody who cannot sign in because a disk is full has to know whom to tell. Without this, they read about an unexpected
/// error, like for any other mistake in the program.
/// </summary>
internal static class StorageProblems
{
    public static async Task TranslateAsync(HttpContext context, RequestDelegate next)
    {
        try
        {
            await next(context);
        }
        catch (SqliteException ex) when (StorageHealth.Describe(ex.SqliteErrorCode) is { } problem)
        {
            throw new StorageUnavailableException(problem, ex);
        }
    }
}

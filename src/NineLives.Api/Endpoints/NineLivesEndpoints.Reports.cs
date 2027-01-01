using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Api.Endpoints;

public static partial class NineLivesEndpoints
{
    internal static string? ReportLimitProblem(long selected, int read, long previous, int previousRead)
    {
        if (selected <= read && previous <= previousRead)
        {
            return null;
        }

        var interval = selected <= read ? "the preceding comparison period"
            : previous <= previousRead ? "the selected period" : "each of the selected and comparison periods";
        return $"More than {CaseQuery.MaxExport} cases came in during {interval}. Choose a shorter period.";
    }

    private static void MapReportEndpoints(WebApplication app)
    {
        app.MapGet("/api/v1/reports/period", async (HttpContext http, string? from, string? before, IAuditAndCaseStore store, IOptions<StorageOptions> storage, CancellationToken ct) =>
        {
            const int maxDays = 366;
            const int firstYear = 2000;
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (!TryParseTime(from, out var first) || !TryParseTime(before, out var end) || first is not { } start || end is not { } stop || start >= stop || start.Year < firstYear || (stop - start).TotalDays > maxDays)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"Name the first day as 'from' and the day after the last one as 'before', at most {maxDays} days apart, for example from=2026-12-01&before=2027-01-01."));
            }

            var length = stop - start;
            var cases = await ReadAsync(start, stop);
            var deletedAfter = storage.Value.DeleteClosedCasesAfterDays is > 0 and var days ? days : (int?)null;
            var isEarlierComplete = deletedAfter is not { } limit || start - length >= DateTimeOffset.UtcNow.AddDays(-limit);
            var earlier = isEarlierComplete ? await ReadAsync(start - length, start) : ([], 0L);

            if (ReportLimitProblem(cases.Total, cases.Cases.Count, earlier.Total, earlier.Cases.Count) is { } problem)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", problem));
            }

            var previous = PeriodReport.Of(earlier.Cases, start - length, start);
            return Results.Ok(PeriodReport.Of(cases.Cases, start, stop) with
            {
                Before = isEarlierComplete ? new PeriodTotals(previous.Received, previous.Outcomes.TruePositive, previous.HoursToFirstLook, previous.HoursToClose, previous.Reopened, previous.ChangedDecision) : null,
                CasesAreDeletedAfterDays = deletedAfter
            });

            async Task<(IReadOnlyList<CaseSummary> Cases, long Total)> ReadAsync(DateTimeOffset after, DateTimeOffset until)
            {
                var found = await store.QueryCasesAsync(new CaseQuery { CreatedAfter = after.AddTicks(-1), CreatedBefore = until, IsExport = true }, ct);
                return (found.Cases, found.Total);
            }
        }).RequirePermission(NineLivesPermissions.CasesRead);
    }
}

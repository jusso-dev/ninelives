using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Export;
using NineLives.Orchestrator.Workflow;
using NineLives.Security.Logging;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>Investigation cases, and the checks that feed them.</summary>
public static partial class NineLivesEndpoints
{
    /// <summary>Returns null when one of them is not known.</summary>
    private static CaseQuery? ReadFilters(
        AuthenticatedPrincipal principal, IIocExtractor iocExtractor, string? status, string? assignedTo, string? verdict, string? q, string? sort, string? classification, int? changedWithinHours,
        string? createdFrom, string? createdAfter, string? createdBefore, string? closedFrom, string? closedBefore, string? changedAfter, string? needsRecheck = null, string? needsFollowUp = null, string? changedAfterId = null)
    {
        var normalizedRecheck = needsRecheck?.Trim().ToLowerInvariant();
        if (normalizedRecheck is not (null or "" or "ics"))
        {
            return null;
        }

        var normalizedFollowUp = needsFollowUp?.Trim().ToLowerInvariant();
        if (normalizedFollowUp is not (null or "" or "reply" or "removal"))
        {
            return null;
        }

        var normalizedChangedAfterId = string.IsNullOrWhiteSpace(changedAfterId) ? null : changedAfterId.Trim();
        if (normalizedChangedAfterId is not null && (string.IsNullOrWhiteSpace(changedAfter) || normalizedChangedAfterId.Length > 64 || normalizedChangedAfterId.Any(char.IsWhiteSpace)))
        {
            return null;
        }

        return !TryParseStatuses(status, out var statuses) || !TryParseOptional<ThreatVerdict>(verdict, out var parsedVerdict) || !TryParseOptional<CaseClassification>(classification, out var parsedClassification) ||
            !TryParseTime(createdFrom, out var firstCreated) || !TryParseTime(createdAfter, out var after) || !TryParseTime(createdBefore, out var before) ||
            !TryParseTime(closedFrom, out var firstClosed) || !TryParseTime(closedBefore, out var lastClosed) || !TryParseTime(changedAfter, out var lastChange) || sort?.ToLowerInvariant() is not (null or "" or "recent" or "urgent" or "created" or "changed") ? null
            : new CaseQuery(
                Statuses: statuses,
                AssignedTo: string.Equals(assignedTo, "me", StringComparison.OrdinalIgnoreCase) ? principal.Email : assignedTo,
                Unassigned: string.Equals(assignedTo, "none", StringComparison.OrdinalIgnoreCase),
                Verdict: parsedVerdict,
                // Analysts paste indicators defanged, but they are stored as they were seen.
                Search: q is null ? null : iocExtractor.Refang(q),
                MostUrgentFirst: string.Equals(sort, "urgent", StringComparison.OrdinalIgnoreCase))
            {
                Classification = parsedClassification,
                OldestFirst = string.Equals(sort, "created", StringComparison.OrdinalIgnoreCase),
                OldestChangeFirst = string.Equals(sort, "changed", StringComparison.OrdinalIgnoreCase),
                ChangedAfter = lastChange,
                ChangedAfterId = normalizedChangedAfterId,
                CreatedFrom = firstCreated,
                CreatedAfter = after,
                CreatedBefore = before,
                ClosedFrom = firstClosed,
                ClosedBefore = lastClosed,
                ChangedSince = changedWithinHours is { } hours ? DateTimeOffset.UtcNow.AddHours(-hours) : null,
                NeedsCalendarLinkRecheck = normalizedRecheck == "ics",
                NeedsFollowUp = string.IsNullOrEmpty(normalizedFollowUp) ? null : normalizedFollowUp
            };
    }

    private static IResult UnknownFilter() => Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "Unknown status, verdict, classification, needsRecheck, needsFollowUp, sort or time. Write a time as 2026-12-31 or 2026-12-31T08:00:00Z."));

    /// <summary>Without a time zone, it is in UTC, like every time in an answer.</summary>
    private static bool TryParseTime(string? value, out DateTimeOffset? time)
    {
        time = null;
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        // The year comes first, because 05/12 is a day in May for some and in December for others
        if (!DateOnly.TryParseExact(value.AsSpan(0, Math.Min(10, value.Length)), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
        {
            return false;
        }

        // A time from an answer ends with "+00:00", and a plus sign in an address means a space
        var isParsed = DateTimeOffset.TryParse(value.Contains('T') ? value.Replace(' ', '+') : value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed);
        time = isParsed ? parsed : null;
        return isParsed;
    }

    // Missing IDs come from the URL. Keep arbitrary path text out of the permanent ledger.
    [GeneratedRegex(@"\ACASE-[0-9]{8}-[0-9A-F]{8}\z", RegexOptions.CultureInvariant)]
    private static partial Regex GeneratedCaseId();

    private static async Task<InvestigationCase?> ReadCaseForAnswerAsync(
        string caseId, AuthenticatedPrincipal reader, IAuditAndCaseStore store, CancellationToken ct)
    {
        var answer = (await store.GetCaseAsync(caseId, ct))?.ForAnswer();
        if (answer is not null || GeneratedCaseId().IsMatch(caseId))
        {
            await store.AppendAuditAsync(LedgerEntry.CaseRead(reader, answer?.CaseId ?? caseId, outcome: answer is null ? "NotFound" : "Success"));
        }

        return answer;
    }

    /// <summary>Complete cases can hold megabytes, so only one at a time is in memory while the answer is written.</summary>
    private static async IAsyncEnumerable<InvestigationCase> ReadCasesAsync(
        IReadOnlyList<CaseSummary> cases, IAuditAndCaseStore store, [EnumeratorCancellation] CancellationToken ct)
    {
        foreach (var summary in cases)
        {
            if (await store.GetCaseAsync(summary.CaseId, ct) is { } found)
            {
                yield return found.ForAnswer();
            }
        }
    }

    private static void MapCasesAndAnalysis(WebApplication app)
    {
        // Sentinel comments link here. The console reads the case ID from the address after sign-in.
        app.MapGet("/cases/{caseId}", (IWebHostEnvironment environment, HttpContext http) =>
        {
            http.Response.Headers.CacheControl = "no-cache";
            return Results.File(environment.WebRootFileProvider.GetFileInfo("index.html").PhysicalPath!, "text/html; charset=utf-8");
        });

        app.MapGet("/api/v1/cases", async (
            HttpContext http,
            IAuditAndCaseStore store,
            int? limit,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (RefuseUnlessInRange("limit", limit, 1, CaseQuery.MaxPage) is { } refusal)
            {
                return refusal;
            }

            var newest = await store.QueryCasesAsync(new CaseQuery(Limit: limit ?? 50), ct);
            // Record the selection once before streaming any content. A later deletion may shorten the response.
            if (newest.Cases.Count > 0)
            {
                var ids = string.Join(", ", newest.Cases.Select(c => c.CaseId));
                await store.AppendAuditAsync(LedgerEntry.CaseRead(principal!, ids, "InvestigationCases"));
            }

            return Results.Ok(ReadCasesAsync(newest.Cases, store, ct));
        }).RequirePermission(NineLivesPermissions.CasesRead);

        app.MapGet("/api/v1/cases/queue", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IIocExtractor iocExtractor,
            string? status,
            string? assignedTo,
            string? verdict,
            string? q,
            string? sort,
            string? classification,
            int? changedWithinHours,
            string? createdFrom,
            string? createdAfter,
            string? createdBefore,
            string? closedFrom,
            string? closedBefore,
            string? changedAfter,
            string? changedAfterId,
            int? limit,
            int? offset,
            bool? onePerEmail,
            bool? groupCampaigns,
            string? needsRecheck,
            string? needsFollowUp,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if ((RefuseUnlessInRange("limit", limit, 1, CaseQuery.MaxPage) ?? RefuseUnlessInRange("offset", offset, 0, int.MaxValue) ?? RefuseUnlessInRange("changedWithinHours", changedWithinHours, 1, CaseQuery.MaxHours)) is { } refusal)
            {
                return refusal;
            }

            return ReadFilters(principal!, iocExtractor, status, assignedTo, verdict, q, sort, classification, changedWithinHours, createdFrom, createdAfter, createdBefore, closedFrom, closedBefore, changedAfter, needsRecheck, needsFollowUp, changedAfterId) is { } query
                ? Results.Ok(await store.QueryCasesAsync(query with { Limit = limit ?? 50, Offset = offset ?? 0, OnePerEmail = onePerEmail is true, GroupCampaigns = groupCampaigns is true }, ct))
                : UnknownFilter();
        }).RequirePermission(NineLivesPermissions.CasesRead);

        // For a report to somebody who has no access. It is a copy of case data, so the ledger has who took it.
        app.MapGet("/api/v1/cases/export.csv", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IIocExtractor iocExtractor,
            ISessionRevocationStore sessions,
            string? status,
            string? assignedTo,
            string? verdict,
            string? q,
            string? sort,
            string? classification,
            int? changedWithinHours,
            string? createdFrom,
            string? createdAfter,
            string? createdBefore,
            string? closedFrom,
            string? closedBefore,
            string? changedAfter,
            string? needsRecheck,
            string? needsFollowUp,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (RefuseUnlessInRange("changedWithinHours", changedWithinHours, 1, CaseQuery.MaxHours) is { } refusal)
            {
                return refusal;
            }

            if (ReadFilters(principal!, iocExtractor, status, assignedTo, verdict, q, sort, classification, changedWithinHours, createdFrom, createdAfter, createdBefore, closedFrom, closedBefore, changedAfter, needsRecheck, needsFollowUp) is not { } query)
            {
                return UnknownFilter();
            }

            var found = await store.QueryCasesAsync(query with { IsExport = true }, ct);
            if (IsSessionEnded(principal!, sessions))
            {
                return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SessionEnded", "Your sessions were ended by an administrator. Sign in again."));
            }

            if (found.Total > found.Cases.Count)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"{found.Total} cases match, and a table can have {CaseQuery.MaxExport}. Narrow the filters."));
            }

            await store.AppendAuditAsync(
                actor: principal!.Email,
                actorRole: principal.RoleNames,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "case.export",
                resourceType: "InvestigationCase",
                resourceId: "queue",
                outcome: "Success",
                detailsJson: SerializeDetails("cases", found.Cases.Count.ToString(CultureInfo.InvariantCulture), "filters", http.Request.QueryString.Value ?? string.Empty),
                ct: ct);
            static string? Hours(DateTimeOffset from, DateTimeOffset? until) => until is null ? null : Math.Max(0, (until.Value - from).TotalHours).ToString("0.0#####", CultureInfo.InvariantCulture);
            static string Time(DateTimeOffset? time) => time?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) ?? string.Empty;
            string?[] headings =
            [
                "Case", "Title", "Source", "Sentinel incident", "Severity", "Status", "Verdict", "Risk score", "Classification", "Assigned to", "Created by",
                "Created (UTC)", "Last change (UTC)", "Closed (UTC)", "Closed by", "Verdict when closed", "Hours until closed", "Last note", "Reported by", "Message of the reporter",
                "First look (UTC)", "Hours until first look", "First closed (UTC)", "First closed by", "First classification", "Times reopened", "Rules", "Risk score available"
            ];
            static string? Defang(string? value) => string.IsNullOrEmpty(value) ? value : CaseExplainer.DefangText(value);
            return Results.File(
                CsvTable.Write(found.Cases.Select(c => (IReadOnlyList<string?>)
                [
                    c.CaseId, Defang(c.Title), c.Source, c.SentinelIncidentNumber?.ToString(CultureInfo.InvariantCulture), c.Severity, c.Status.ToString(), c.Verdict.ToString(),
                    c.RiskScoreAvailable ? c.RiskScore.ToString(CultureInfo.InvariantCulture) : null, c.Classification?.ToString(), c.AssignedTo, c.CreatedBy, Time(c.CreatedAtUtc), Time(c.UpdatedAtUtc), Time(c.ClosedAtUtc), c.ClosedBy, c.VerdictWhenClosed?.ToString(),
                    Hours(c.CreatedAtUtc, c.FirstClosedAtUtc), Defang(c.LastNote), c.IsReporterConfirmed is false ? $"{Defang(c.ReportedBy)}{StaticArtifactAnalyzer.NotConfirmed}" : Defang(c.ReportedBy), Defang(c.ReporterMessage),
                    Time(c.FirstLookUtc), Hours(c.CreatedAtUtc, c.FirstLookUtc), Time(c.FirstClosedAtUtc), c.FirstClosedBy, c.FirstClassification?.ToString(), c.ReopenCount?.ToString(CultureInfo.InvariantCulture), c.Rules, c.RiskScoreAvailable ? "yes" : "no"
                ]).Prepend(headings)),
                "text/csv; charset=utf-8",
                $"ninelives-cases-{DateTimeOffset.UtcNow:yyyyMMdd-HHmm}.csv");
        }).RequirePermission(NineLivesPermissions.CasesRead);

        app.MapGet("/api/v1/cases/workload", async (HttpContext http, IAuditAndCaseStore store, CancellationToken ct) =>
            RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.CasesRead) ? errorResult! : Results.Ok(await store.GetWorkloadAsync(ct)))
            .RequirePermission(NineLivesPermissions.CasesRead);

        // Otherwise somebody learns by chance that their case has a new owner or their decision was corrected
        app.MapGet("/api/v1/cases/changes", async (HttpContext http, int? days, IAuditAndCaseStore store, CancellationToken ct) =>
        {
            const int defaultDays = 14;
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (RefuseUnlessInRange("days", days, 1, 90) is { } refusal)
            {
                return refusal;
            }

            return Results.Ok(await store.GetChangesByOthersAsync(principal!.Email, DateTimeOffset.UtcNow.AddDays(-(days ?? defaultDays)), ct));
        }).RequirePermission(NineLivesPermissions.CasesRead);

        // Who can be given a case. A name with a typing error belongs to nobody, and the case would be in no one's list.
        app.MapGet("/api/v1/cases/people", async (HttpContext http, IAuditAndCaseStore store, CancellationToken ct) =>
            RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.CasesUpdate) ? errorResult! : Results.Ok(await store.GetPeopleAsync(ct)))
            .RequirePermission(NineLivesPermissions.CasesUpdate);

        app.MapGet("/api/v1/cases/{caseId}/related", async (
            HttpContext http,
            string caseId,
            IAuditAndCaseStore store,
            IIndicatorPolicy indicatorPolicy,
            CancellationToken ct) =>
        {
            const int maxIndicators = 500;
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (await store.GetCaseAsync(caseId, ct) is not { } investigationCase)
            {
                return CaseNotFound(caseId);
            }

            // What belongs to the organisation, to everybody or to no one is in many cases and connects none of them. So is
            // the logo below every email of a company.
            var pictures = investigationCase.ArtifactAnalyses.Where(a => a is { Verdict: ThreatVerdict.Benign, DetectedFileType: "Image" } or { SizeBytes: 0 })
                .SelectMany(a => new[] { a.Sha256, a.Sha1, a.Md5 }).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var indicators = investigationCase.ExtractedIocs.Where(ioc => indicatorPolicy.GetRefusal(ioc) is null).Select(ioc => ioc.Value).Where(value => !pictures.Contains(value)).Take(maxIndicators).ToList();
            var related = await store.FindRelatedCasesAsync(
                caseId,
                indicators,
                [.. investigationCase.ArtifactAnalyses.Where(a => a.Sha256.Length > 0 && !pictures.Contains(a.Sha256))],
                [.. ReportedEmails.In(investigationCase).Select(e => e.Email.Email!).Where(e => e is { From.Length: > 0, Subject.Length: > 0 })],
                [.. indicators.Select(IndicatorComparer.PageOf).OfType<string>().Where(IsOnePage).Distinct(IndicatorComparer.Instance)],
                ct);
            var cases = new List<RelatedCase>();
            foreach (var other in related.Cases)
            {
                cases.Add(other.Classification is not null && await store.GetCaseAsync(other.CaseId, ct) is { } closed ? other with { HasSameEvidence = SameEmail.HasSameEvidence(investigationCase, closed) } : other);
            }

            return Results.Ok(related with { Cases = cases });

            // On a platform, only the parameters say whose form or document it is: "forms.office.com/Pages/ResponsePage.aspx?id="
            bool IsOnePage(string page) => Uri.TryCreate(page, UriKind.Absolute, out var uri) && indicatorPolicy.GetRefusal(new ExtractedIoc(IocType.Domain, uri.SafeHost(), uri.SafeHost())) is null;
        }).RequirePermission(NineLivesPermissions.CasesRead);

        // For a file that should never have been uploaded, or a person who asks for it
        app.MapPost("/api/v1/cases/{caseId}/delete", async (HttpContext http, string caseId, DeleteCaseRequest request, IDetonationWorkflowService workflow, CancellationToken ct) =>
        {
            const int maxReason = 500;
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesDelete))
            {
                return errorResult!;
            }

            if (request.Reason?.Trim() is not { Length: > 0 and <= maxReason } reason)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"Give a reason with up to {maxReason} characters. It goes into the ledger."));
            }

            try
            {
                return await workflow.DeleteCaseAsync(caseId, reason, AuditActor.From(principal!, http.GetClientIp()), ct) ? Results.NoContent() : CaseNotFound(caseId);
            }
            catch (InvalidOperationException ex)
            {
                return Refuse(StatusCodes.Status409Conflict, new ErrorResponse("CaseInUse", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.CasesDelete);

        // Removes personal details from an open or closed case without destroying threat evidence or active protections.
        app.MapPost("/api/v1/cases/{caseId}/redact-personal-data", async (HttpContext http, string caseId, RedactPersonalDataRequest request, IDetonationWorkflowService workflow, CancellationToken ct) =>
        {
            const int maxReason = 500;
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesDelete))
            {
                return errorResult!;
            }

            if (request.Reason?.Trim() is not { Length: > 0 and <= maxReason } reason)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"Give a reason with up to {maxReason} characters. It goes into the ledger."));
            }

            var updated = await workflow.RedactCasePersonalDataAsync(caseId, reason, AuditActor.From(principal!, http.GetClientIp()), ct);
            if (updated is null)
            {
                return CaseNotFound(caseId);
            }

            // Read the sibling count atomically captured under _blockLock so header, activity note, and ledger always agree.
            var lastComment = updated.Activity?.LastOrDefault()?.Comment;
            if (!string.IsNullOrEmpty(lastComment))
            {
                var match = SiblingCasesNoteRegex().Match(lastComment);
                if (match.Success)
                {
                    http.Response.Headers["X-NineLives-Other-Campaign-Cases"] = match.Groups[1].Value;
                }
            }

            return Results.Ok(AnswerFor(updated, principal!));
        }).RequirePermission(NineLivesPermissions.CasesDelete);

        // Re-checks unchecked (or all) HTTP/HTTPS links on an existing case while preserving its status and first decision.
        app.MapPost("/api/v1/cases/{caseId}/recheck-links", async (HttpContext http, string caseId, IDetonationWorkflowService workflow, CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.InspectUrl)
                || RequirePermission(http, out principal, out errorResult, NineLivesPermissions.CasesUpdate))
            {
                return errorResult!;
            }

            try
            {
                var updated = await workflow.RecheckCaseLinksAsync(caseId, principal!, http.GetClientIp(), ct);
                return updated is null ? CaseNotFound(caseId) : Results.Ok(AnswerFor(updated, principal!));
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.InspectUrl);

        app.MapPost("/api/v1/cases/assign", async (HttpContext http, AssignCasesRequest request, IDetonationWorkflowService workflow, CancellationToken ct) =>
        {
            const int maxCases = 200;
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesUpdate))
            {
                return errorResult!;
            }

            if (request is not { AssignedTo: not null, Cases.Count: > 0 and <= maxCases } || request.Cases.Any(c => c?.CaseId is not { Length: > 0 }))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"Name the new assignee, and 1 to {maxCases} cases with their current one."));
            }

            try
            {
                return Results.Ok(await workflow.AssignCasesAsync(request, principal!, http.GetClientIp(), ct));
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.CasesUpdate);

        // A draft for people and for playbooks. NineLives sends nothing itself.
        app.MapGet("/api/v1/cases/{caseId}/reply", async (HttpContext http, string caseId, IAuditAndCaseStore store, CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (await store.GetCaseAsync(caseId, ct) is not { } reported)
            {
                return CaseNotFound(caseId);
            }

            var draft = ReporterReply.For(reported);
            await store.AppendAuditAsync(LedgerEntry.CaseRead(principal!, reported.CaseId, "ReporterReply"));
            return Results.Ok(draft);
        }).RequirePermission(NineLivesPermissions.CasesRead);

        app.MapGet("/api/v1/cases/{caseId}/same-email", async (HttpContext http, string caseId, IAuditAndCaseStore store, CancellationToken ct) =>
            RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.CasesRead) ? errorResult!
            : await store.GetCaseAsync(caseId, ct) is { } investigationCase ? Results.Ok(await FindSameEmailAsync(store, investigationCase, ct))
            : CaseNotFound(caseId))
            .RequirePermission(NineLivesPermissions.CasesRead);

        app.MapGet("/api/v1/cases/{caseId}/same-email/replies", async (HttpContext http, string caseId, IAuditAndCaseStore store, CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (await store.GetCaseAsync(caseId, ct) is not { } investigationCase)
            {
                return CaseNotFound(caseId);
            }

            var campaignKey = investigationCase.CampaignKey ?? SameEmail.CampaignKeyOf(investigationCase);
            if (campaignKey is null)
            {
                await store.AppendAuditAsync(LedgerEntry.CaseRead(principal!, investigationCase.CaseId, "CampaignReplies"));
                return Results.Ok(new CampaignRepliesResponse([], 0, ParentClassification: investigationCase.Resolution?.Classification));
            }

            var (matches, totalMatches) = await store.FindCasesByCampaignKeyAsync(campaignKey, MaxSameEmail + 1, ct);
            var replies = matches
                .Where(other => !string.Equals(other.CaseId, caseId, StringComparison.Ordinal) &&
                                (other.Reporter is not null || other.ArtifactAnalyses.Any(a => a.Email is not null)))
                .Take(MaxSameEmail)
                .Select(other => new CampaignReporterReply(
                    other.CaseId,
                    SameEmail.ReporterOf(other) ?? other.Reporter?.Name,
                    other.Reporter?.IsConfirmed,
                    other.Status,
                    other.Resolution?.Classification,
                    ReporterReply.For(other),
                    other.Activity?.Count ?? 0))
                .ToList();
            var otherTotal = Math.Max(replies.Count, totalMatches - 1);
            var unansweredTotal = await store.CountUnansweredCampaignCasesAsync(campaignKey, caseId, ct);
            var ids = string.Join(", ", replies.Select(r => r.CaseId).Prepend(investigationCase.CaseId));
            await store.AppendAuditAsync(LedgerEntry.CaseRead(principal!, ids, "CampaignReplies"));
            return Results.Ok(new CampaignRepliesResponse(replies, otherTotal, unansweredTotal, investigationCase.Resolution?.Classification));
        }).RequirePermission(NineLivesPermissions.CasesRead);

        app.MapPost("/api/v1/cases/{caseId}/same-email/close", async (
            HttpContext http,
            string caseId,
            CloseCasesRequest request,
            IAuditAndCaseStore store,
            IDetonationWorkflowService workflow,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesUpdate))
            {
                return errorResult!;
            }

            if (await store.GetCaseAsync(caseId, ct) is not { } investigationCase)
            {
                return CaseNotFound(caseId);
            }

            // Only what the analyst has seen in the list, and only as long as it still belongs there
            var same = (await FindSameEmailAsync(store, investigationCase, ct)).Cases.Select(c => c.CaseId).ToHashSet(StringComparer.Ordinal);
            return await CloseCasesAsync(http, principal!, request, MaxSameEmail, same.Contains, workflow, store, ct);
        }).RequirePermission(NineLivesPermissions.CasesUpdate);

        app.MapPost("/api/v1/cases/close", async (HttpContext http, CloseCasesRequest request, IDetonationWorkflowService workflow, IAuditAndCaseStore store, CancellationToken ct) =>
        {
            const int maxCases = 200;
            return RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesUpdate)
                ? errorResult!
                : await CloseCasesAsync(http, principal!, request, maxCases, _ => true, workflow, store, ct);
        }).RequirePermission(NineLivesPermissions.CasesUpdate);

        app.MapPatch("/api/v1/cases/{caseId}", async (
            HttpContext http,
            string caseId,
            UpdateCaseRequest request,
            IDetonationWorkflowService workflow,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesUpdate))
            {
                return errorResult!;
            }

            try
            {
                var updated = await workflow.UpdateCaseAsync(caseId, request, principal!, http.GetClientIp(), ct);
                return updated is null ? CaseNotFound(caseId) : Results.Ok(AnswerFor(updated, principal!));
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
            catch (CaseClosedByAnalystException ex)
            {
                return Refuse(StatusCodes.Status409Conflict, new ErrorResponse("CaseClosedByAnalyst", ex.Message));
            }
            catch (InvalidOperationException ex)
            {
                return Refuse(StatusCodes.Status409Conflict, new ErrorResponse("CaseChanged", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.CasesUpdate);

        app.MapGet("/api/v1/cases/{caseId}", async (
            HttpContext http,
            string caseId,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            var found = await ReadCaseForAnswerAsync(caseId, principal!, store, ct);
            return found is null ? CaseNotFound(caseId) : Results.Ok(found);
        }).RequirePermission(NineLivesPermissions.CasesRead);

        app.MapGet("/api/v1/cases/{caseId}/export/stix", async (
            HttpContext http,
            string caseId,
            IAuditAndCaseStore store,
            IIndicatorPolicy indicatorPolicy,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (await store.GetCaseAsync(caseId, ct) is not { } found)
            {
                return CaseNotFound(caseId);
            }

            await store.AppendAuditAsync(
                actor: principal!.Email,
                actorRole: principal.RoleNames,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "case.export.stix",
                resourceType: "InvestigationCase",
                resourceId: caseId,
                outcome: "Success",
                detailsJson: "{}",
                ct: ct);

            return Results.File(StixBundleBuilder.Build(found, indicatorPolicy), "application/stix+json;version=2.1", $"{found.CaseId}.stix.json");
        }).RequirePermission(NineLivesPermissions.CasesRead);

        app.MapGet("/api/v1/cases/{caseId}/export/report", async (
            HttpContext http,
            string caseId,
            bool? notes,
            IAuditAndCaseStore store,
            IOptions<SentinelOptions> sentinelOptions,
            IOptions<NineLivesSecurityOptions> securityOptions,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (await store.GetCaseAsync(caseId, ct) is not { } found)
            {
                return CaseNotFound(caseId);
            }

            // The report names its own entry, so that a reader can ask whether it is the original
            var entry = await store.AppendAuditAsync(new LedgerEntry(
                AuditActor.From(principal!, http.GetClientIp()), "case.export.report", "InvestigationCase", caseId, "Success",
                new() { ["verdict"] = found.Verdict.ToString(), ["status"] = found.Status.ToString(), ["activityCount"] = (found.Activity?.Count ?? 0).ToString(CultureInfo.InvariantCulture), ["notes"] = notes is false ? "left out" : "included" }));
            var mayReadLedger = principal!.HasPermission(NineLivesPermissions.AuditRead);
            var (ledger, matching) = notes is not false && mayReadLedger
                ? await store.SearchAuditAsync(new AuditQuery(CaseId: caseId, IsExport: true) { ExcludeCaseReads = true }, ct)
                : (Array.Empty<AuditEntry>(), 0L);
            var otherCampaignReports = !string.IsNullOrWhiteSpace(found.CampaignKey)
                ? await store.CountCampaignSiblingsAsync(found.CampaignKey, found.CaseId, ct)
                : 0;
            http.Response.Headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
            return Results.File(
                CaseReport.Write(found, new CaseReportOrigin(principal!.Email, entry, BuildInfo.Version, sentinelOptions.Value.PublicPortalBaseUrl, ledger.Reverse().ToList(), securityOptions.Value.ExternalReportContact)
                {
                    LedgerTotal = matching,
                    LedgerWithheld = !mayReadLedger
                }, withNotes: notes is not false, otherCampaignReports: otherCampaignReports),
                "text/html; charset=utf-8",
                $"{found.CaseId}-report.html");
        }).RequirePermission(NineLivesPermissions.CasesRead);

        app.MapPost("/api/v1/cases", async (
            HttpContext http,
            CreateCaseRequest request,
            IDetonationWorkflowService workflow,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            var requiredPermission = request.LaunchDetonationChamber
                ? NineLivesPermissions.ChambersLaunch
                : NineLivesPermissions.CasesCreate;

            if (RequirePermission(http, out var principal, out var errorResult, requiredPermission))
            {
                return errorResult!;
            }

            try
            {
                var created = await workflow.CreateAndTriageCaseAsync(request, principal!, http.GetClientIp(), ct);
                if (created.Existing is true)
                {
                    return Results.Ok(await ExistingCaseAnswerAsync(created, principal!, store));
                }

                return Results.Created($"/api/v1/cases/{created.CaseId}", created.ForAnswer());
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.CasesCreate, NineLivesPermissions.ChambersLaunch);

        app.MapPost("/api/v1/inspect/url", async (
            HttpContext http,
            InspectUrlRequest request,
            IPhishingInspector inspector,
            IIocExtractor iocExtractor,
            IDetonationWorkflowService workflow,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.InspectUrl)
                || !string.IsNullOrWhiteSpace(request.CaseId) && RequirePermission(http, out principal, out errorResult, NineLivesPermissions.CasesUpdate))
            {
                return errorResult!;
            }

            if (string.IsNullOrWhiteSpace(request.Url))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "Url is required."));
            }

            if (!string.IsNullOrWhiteSpace(request.CaseId) && await store.GetCaseAsync(request.CaseId, ct) is null)
            {
                return CaseNotFound(request.CaseId);
            }

            var result = await inspector.InspectAsync(iocExtractor.CompleteLink(request.Url), ct);
            var entry = new LedgerEntry(
                AuditActor.From(principal!, http.GetClientIp()),
                result.BlockedReason is not null ? "phishing.inspect.blocked_ssrf" : "phishing.inspect",
                "Url",
                request.CaseId ?? "standalone",
                result.BlockedReason is not null ? "Denied" : "Success",
                new() { ["url"] = Redactor.Sanitize(SentLink.Of(request.Url)), ["verdict"] = result.Verdict.ToString(), ["riskScore"] = result.RiskScore.ToString(CultureInfo.InvariantCulture) });
            if (string.IsNullOrWhiteSpace(request.CaseId) || await workflow.AddCheckToCaseAsync(request.CaseId, principal!, inspection: result, entry: entry) is null)
            {
                await store.AppendAuditAsync(entry);
            }

            return Results.Ok(result);
        }).RequirePermission(NineLivesPermissions.InspectUrl);

        app.MapPost("/api/v1/enrich/cyberbro", async (
            HttpContext http,
            EnrichIocsRequest request,
            ICyberbroClient cyberbro,
            IDetonationWorkflowService workflow,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.EnrichCyberbro)
                || !string.IsNullOrWhiteSpace(request.CaseId) && RequirePermission(http, out principal, out errorResult, NineLivesPermissions.CasesUpdate))
            {
                return errorResult!;
            }

            if (!string.IsNullOrWhiteSpace(request.CaseId) && await store.GetCaseAsync(request.CaseId, ct) is null)
            {
                return CaseNotFound(request.CaseId);
            }

            var report = await cyberbro.AnalyzeAsync(request.RawText, request.Engines, ct);
            const int maxNamed = 50;
            var entry = new LedgerEntry(
                AuditActor.From(principal!, http.GetClientIp()),
                "cyberbro.enrich",
                "ThreatIntel",
                string.IsNullOrWhiteSpace(report.AnalysisId) ? "none" : report.AnalysisId,
                report.Completed ? "Success" : "Degraded",
                new()
                {
                    ["malicious"] = report.MaliciousEngineCount.ToString(CultureInfo.InvariantCulture),
                    ["caseId"] = request.CaseId ?? "standalone",
                    // Services outside the organisation know these now; drop URL credentials/fragments and redact token params
                    ["indicators"] = string.Join(' ', report.SubmittedIndicators.Take(maxNamed).Select(v =>
                        Uri.TryCreate(v, UriKind.Absolute, out _) ? Redactor.Sanitize(SentLink.Of(v)) : v)),
                    ["indicatorCount"] = report.SubmittedIndicators.Count.ToString(CultureInfo.InvariantCulture)
                });
            if (string.IsNullOrWhiteSpace(request.CaseId) || await workflow.AddCheckToCaseAsync(request.CaseId, principal!, lookup: report, entry: entry) is null)
            {
                await store.AppendAuditAsync(entry);
            }

            return Results.Ok(report);
        }).RequirePermission(NineLivesPermissions.EnrichCyberbro);

        app.MapPost(RequestBodyLimitMiddleware.SampleUploadPath, async (
            HttpContext http,
            IDetonationWorkflowService workflow,
            IOptions<JsonOptions> json,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ArtifactsAnalyze))
            {
                return errorResult!;
            }

            try
            {
                var (sample, earlier) = await ReadAndAnalyzeSampleAsync(http, principal!, workflow, json.Value, ct);
                RequestBodyLimitMiddleware.Release(http); // Lookups can take a minute and no longer need the content
                var mayRead = principal!.HasPermission(NineLivesPermissions.CasesRead);
                if (earlier is not null)
                {
                    return Results.Ok(mayRead ? earlier : earlier with { Explanation = null });
                }

                // This adds evidence to the work of somebody else, like a link that is inspected for a case
                if (!string.IsNullOrWhiteSpace(sample!.CaseId) && RequirePermission(http, out _, out var notAllowed, NineLivesPermissions.CasesUpdate))
                {
                    return notAllowed!;
                }

                var result = await workflow.RecordSampleAsync(sample, principal!, http.GetClientIp(), ct);
                return Results.Ok(mayRead || string.IsNullOrWhiteSpace(sample.CaseId) ? result : result with { Explanation = null });
            }
            catch (ReporterMutedException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ReporterMuted", ex.Message));
            }
            catch (SampleTooLargeException ex)
            {
                return Refuse(StatusCodes.Status413PayloadTooLarge, new ErrorResponse("SampleTooLarge", ex.Message));
            }
            catch (KeyNotFoundException ex)
            {
                return Refuse(StatusCodes.Status404NotFound, new ErrorResponse("NotFound", ex.Message));
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
            catch (InvalidOperationException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("PolicyViolation", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.ArtifactsAnalyze).WithMetadata(new KnownParameters("fileName", "caseId", "externalId", "runCyberbroHashLookup", "runPhishingInspection"));
    }

    private static async Task<InvestigationCase> ExistingCaseAnswerAsync(InvestigationCase found, AuthenticatedPrincipal reader, IAuditAndCaseStore store)
    {
        if (!reader.HasPermission(NineLivesPermissions.CasesRead))
        {
            return found.OnlyOutcome();
        }

        var answer = found.ForAnswer();
        await store.AppendAuditAsync(LedgerEntry.CaseRead(reader, found.CaseId));
        return answer;
    }

    private static InvestigationCase AnswerFor(InvestigationCase investigationCase, AuthenticatedPrincipal principal) =>
        principal.HasPermission(NineLivesPermissions.CasesRead) ? investigationCase.ForAnswer() : investigationCase.OnlyOutcome();

    private const int MaxSameEmail = 200;

    /// <summary>Each case is closed on its own and has its own entry in the ledger. One that has changed since somebody saw it stays open.</summary>
    private static async Task<IResult> CloseCasesAsync(
        HttpContext http, AuthenticatedPrincipal principal, CloseCasesRequest request, int maxCases, Func<string, bool> mayClose, IDetonationWorkflowService workflow, IAuditAndCaseStore store, CancellationToken ct)
    {
        if (request.Classification is not { } classification || string.IsNullOrWhiteSpace(request.Comment) || request.Cases is not { Count: > 0 } cases || cases.Count > maxCases || cases.Any(c => c?.CaseId is not { Length: > 0 }))
        {
            return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"Closing needs a classification, a comment and 1 to {maxCases} cases with their activityCount."));
        }

        var distinctCases = cases.OfType<SeenCase>().DistinctBy(c => c.CaseId).ToList();
        var batchSize = distinctCases.Count > 1 ? distinctCases.Count : (int?)null;
        var (closed, left, already) = (new List<string>(), new List<string>(), new List<string>());
        foreach (var seen in distinctCases)
        {
            // A finding that somebody has written is not replaced by one for many cases, and a colleague decides about their own
            var current = await store.GetCaseAsync(seen.CaseId, ct);
            if (current?.Status == CaseStatus.Closed)
            {
                already.Add(seen.CaseId);
                continue;
            }

            if (current?.AssignedTo is { Length: > 0 } owner && !owner.Equals(principal.Email, StringComparison.OrdinalIgnoreCase))
            {
                left.Add(seen.CaseId);
                continue;
            }

            try
            {
                var change = new UpdateCaseRequest(CaseStatus.Closed, Classification: classification, Comment: request.Comment, ExpectedActivityCount: seen.ActivityCount);
                var isClosed = mayClose(seen.CaseId) && await workflow.UpdateCaseAsync(seen.CaseId, change, principal, http.GetClientIp(), ct, bulkBatchSize: batchSize) is not null;
                (isClosed ? closed : left).Add(seen.CaseId);
            }
            catch (InvalidOperationException)
            {
                // Somebody else has changed it, or closed it since it was read
                (await store.GetCaseAsync(seen.CaseId, ct) is { Status: CaseStatus.Closed } ? already : left).Add(seen.CaseId);
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
        }

        return Results.Ok(new ClosedCases(closed, left, already));
    }

    private static async Task<SameEmailCases> FindSameEmailAsync(IAuditAndCaseStore store, InvestigationCase investigationCase, CancellationToken ct)
    {
        if (!SameEmail.IsAbout(investigationCase))
        {
            return new SameEmailCases([], 0);
        }

        var selfOpen = investigationCase.Status == CaseStatus.Closed ? 0 : 1;
        var campaignKey = investigationCase.CampaignKey ?? SameEmail.CampaignKeyOf(investigationCase);
        if (!string.IsNullOrWhiteSpace(campaignKey))
        {
            var titleCountTask = store.QueryCasesAsync(new CaseQuery([CaseStatus.Open, CaseStatus.InProgress], Limit: 1) { Title = investigationCase.Title }, ct);
            var campaignOpenTask = store.FindOpenCampaignCasesAsync(
                campaignKey,
                investigationCase.CaseId,
                investigationCase.Title,
                investigationCase.AssignedTo,
                investigationCase.Severity,
                SameEmail.LatestHandoverNoteOf(investigationCase),
                MaxSameEmail,
                ct);
            var foundTitle = await titleCountTask;
            var (campaignCandidates, campaignOpenTotal, sameTitleCampaignTotal) = await campaignOpenTask;

            var same = new List<SameEmailCase>();
            var rejectedInBatch = 0;
            var rejectedSameTitleInBatch = 0;
            foreach (var other in campaignCandidates)
            {
                if (SameEmail.CanBeClosedWith(investigationCase, other))
                {
                    same.Add(new SameEmailCase(other.CaseId, SameEmail.ReporterOf(other), other.Verdict, other.Status, other.AssignedTo, other.CreatedAtUtc, other.Activity?.Count ?? 0));
                }
                else
                {
                    rejectedInBatch++;
                    if (string.Equals(other.Title, investigationCase.Title, StringComparison.Ordinal))
                    {
                        rejectedSameTitleInBatch++;
                    }
                }
            }

            var totalIdentical = Math.Max(same.Count, campaignOpenTotal - rejectedInBatch);
            var moreIdentical = Math.Max(0, totalIdentical - same.Count);
            var sameTitleIdentical = Math.Max(0, sameTitleCampaignTotal - rejectedSameTitleInBatch);
            var others = Math.Max(0, (int)foundTitle.Total - selfOpen - sameTitleIdentical);
            return new SameEmailCases(same, others, moreIdentical);
        }

        var fallbackSame = new List<SameEmailCase>();
        var found = await store.QueryCasesAsync(new CaseQuery([CaseStatus.Open, CaseStatus.InProgress], Limit: MaxSameEmail) { Title = investigationCase.Title }, ct);
        foreach (var summary in found.Cases.Where(c => c.CaseId != investigationCase.CaseId))
        {
            if (await store.GetCaseAsync(summary.CaseId, ct) is { } other && SameEmail.CanBeClosedWith(investigationCase, other))
            {
                fallbackSame.Add(new SameEmailCase(other.CaseId, SameEmail.ReporterOf(other), other.Verdict, other.Status, other.AssignedTo, other.CreatedAtUtc, other.Activity?.Count ?? 0));
            }
        }

        return new SameEmailCases(fallbackSame, Math.Max(0, (int)found.Total - fallbackSame.Count - selfOpen));
    }

    /// <summary>Some clients put a mark in front, such as Windows PowerShell, or send another character set.</summary>
    private static ReadOnlyMemory<byte> ToUtf8(byte[] body, string? contentType)
    {
        if (RequestBodyLimitMiddleware.TryGetCharset(contentType, out var charset) && charset is not null && charset.CodePage != Encoding.UTF8.CodePage)
        {
            body = Encoding.Convert(charset, Encoding.UTF8, body);
        }

        return body.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? body.AsMemory(Encoding.UTF8.Preamble.Length) : body;
    }

    /// <summary>Keeps the upload in a method of its own, so that its content can be collected when it returns.</summary>
    private static async Task<(AnalyzedSample? Sample, StaticArtifactAnalysisResult? Earlier)> ReadAndAnalyzeSampleAsync(
        HttpContext http,
        AuthenticatedPrincipal principal,
        IDetonationWorkflowService workflow,
        JsonOptions json,
        CancellationToken ct)
    {
        async Task<(AnalyzedSample?, StaticArtifactAnalysisResult?)> AnalyzeOnceAsync(AnalyzeSampleRequest request) =>
            await workflow.FindEarlierUploadAsync(request, principal, ct) is { } earlier ? (null, earlier) : (await workflow.AnalyzeSampleAsync(request, ct), null);

        // Logic Apps can send an email on with the type with which it has received it, whatever the playbook says
        if (MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var type) &&
            (type.MediaType.Value?.ToLowerInvariant() is "message/rfc822" or "application/octet-stream" || (type.MediaType.Equals("text/plain", StringComparison.OrdinalIgnoreCase) && http.Request.Query.ContainsKey("fileName"))))
        {
            // The file as it is, for tools that cannot encode one of that size, with everything else in the address
            bool Is(string name) => !http.Request.Query.TryGetValue(name, out var value) || (bool.TryParse(value, out var given) ? given : throw new ArgumentException($"{name} must be true or false."));
            return await AnalyzeOnceAsync(new AnalyzeSampleRequest(
                http.Request.Query["fileName"].ToString() is { Length: > 0 } name ? name : type.MediaType.Equals("message/rfc822", StringComparison.OrdinalIgnoreCase) ? "email.eml" : string.Empty,
                await ReadBodyAsync(http, ct),
                http.Request.Query["caseId"].ToString() is { Length: > 0 } caseId ? caseId : null,
                Is("runCyberbroHashLookup"),
                Is("runPhishingInspection"))
            {
                ExternalId = http.Request.Query["externalId"]
            });
        }

        if (!http.Request.HasJsonContentType())
        {
            throw new InvalidRequestException("The sample must be sent as JSON, or as it is with the type message/rfc822 or application/octet-stream.", statusCode: StatusCodes.Status415UnsupportedMediaType);
        }

        if (http.Request.Query.Count > 0)
        {
            throw new InvalidRequestException("With a JSON body, everything belongs into the body and not into the address.");
        }

        try
        {
            var contract = (JsonTypeInfo<AnalyzeSampleRequest>)json.SerializerOptions.GetTypeInfo(typeof(AnalyzeSampleRequest));
            var request = JsonSerializer.Deserialize(ToUtf8(await ReadBodyAsync(http, ct), http.Request.ContentType).Span, contract) ?? throw new InvalidRequestException("The body must be a JSON object.");
            return await AnalyzeOnceAsync(request);
        }
        catch (JsonException ex) when (ex.Path == "$.contentBase64")
        {
            throw new ArgumentException("ContentBase64 is not valid Base64.", ex);
        }
        catch (JsonException ex)
        {
            throw InvalidRequestException.From(ex);
        }
    }

    /// <summary>Accepts one status, <c>active</c> for everything still to be worked, or <c>all</c>.</summary>
    private static bool TryParseStatuses(string? value, out IReadOnlyList<CaseStatus>? statuses)
    {
        statuses = string.Equals(value, "active", StringComparison.OrdinalIgnoreCase) ? [CaseStatus.Open, CaseStatus.InProgress] : null;
        if (statuses is not null || !TryParseOptional<CaseStatus>(value, out var status))
        {
            return statuses is not null;
        }

        statuses = status is { } single ? [single] : null;
        return true;
    }

    [GeneratedRegex(@"(\d+) other cases? in the same campaign", RegexOptions.CultureInvariant)]
    private static partial Regex SiblingCasesNoteRegex();
}

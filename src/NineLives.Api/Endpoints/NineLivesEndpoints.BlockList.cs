using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>What people have confirmed as malicious, for the systems that block it.</summary>
public static partial class NineLivesEndpoints
{
    private const int MaxBlockList = 10_000;

    private static void MapBlockList(WebApplication app)
    {
        app.MapGet("/api/v1/cases/{caseId}/indicators", async (HttpContext http, string caseId, IAuditAndCaseStore store, IIndicatorPolicy policy, CancellationToken ct) =>
        {
            if (RequirePermission(http, out _, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (await store.GetCaseAsync(caseId, ct) is not { } found)
            {
                return CaseNotFound(caseId);
            }

            var evidence = policy.SelectByEvidence(found).Select(i => i.Value).ToHashSet(StringComparer.Ordinal);
            var published = policy.SelectPublishable(found).Select(i => i.Value).ToHashSet(StringComparer.Ordinal);
            return Results.Ok(new JudgedIndicators(
                [.. found.ExtractedIocs.Select(i => new JudgedIndicator(i.Type, i.Value, i.DefangedValue, evidence.Contains(i.Value), published.Contains(i.Value), policy.GetRefusal(i)))],
                IndicatorPolicy.MaxPublishedPerCase));
        });

        app.MapGet(NineLivesAuthKeys.BlockListPath, async (
            HttpContext http, IAuditAndCaseStore store, IIndicatorPolicy policy, string? type, int? days, string? format, bool? scheme, CancellationToken ct) =>
        {
            if (!http.Items.ContainsKey(NineLivesAuthKeys.IsBlockListReader) && RequirePermission(http, out _, out var errorResult, NineLivesPermissions.CasesRead))
            {
                // Many firewalls send a password only after they were asked for it
                http.Response.Headers.WWWAuthenticate = "Basic realm=\"NineLives block list\"";
                return errorResult!;
            }

            IocType? wanted = type?.ToLowerInvariant() switch { "url" => IocType.Url, "domain" => IocType.Domain, "ip" => IocType.IpAddress, "sha256" => IocType.Sha256, _ => null };
            var isText = string.Equals(format, "text", StringComparison.OrdinalIgnoreCase);
            if ((type is not null || isText) && wanted is null || format is not null && !isText && !string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "'type' is url, domain, ip or sha256, and 'format' is json or text. A text has one type."));
            }

            const int usual = 30;
            if (RefuseUnlessInRange("days", days, 1, 365) is { } refusal)
            {
                return refusal;
            }

            var since = DateTimeOffset.UtcNow.AddDays(-(days ?? usual));
            var confirmed = await store.QueryCasesAsync(new CaseQuery([CaseStatus.Closed]) { Classification = CaseClassification.TruePositive, ChangedSince = since, IsExport = true }, ct);
            var entries = new Dictionary<string, BlockListEntry>(IndicatorComparer.Instance);
            foreach (var summary in confirmed.Cases.Where(c => c.ClosedAtUtc >= since).OrderByDescending(c => c.ClosedAtUtc))
            {
                // Read again, because somebody can have opened the case in the meantime. With a stolen API key, somebody could close
                // a case about any site, and a firewall would block it for everybody. So only decisions of people count.
                if (entries.Count >= MaxBlockList || await store.GetCaseAsync(summary.CaseId, ct) is not { Resolution: { Classification: CaseClassification.TruePositive, IsByAPerson: true, MaliciousIndicators: not null } resolution } found)
                {
                    continue;
                }

                foreach (var ioc in policy.SelectPublishable(found).Where(i => wanted is null || i.Type == wanted))
                {
                    if ((ioc.Type == IocType.Url ? AsRequested(ioc.Value) : ioc.Value) is { } value)
                    {
                        entries.TryAdd(value, new BlockListEntry(ioc.Type, value, found.CaseId, resolution.ClosedAtUtc));
                    }
                }
            }

            var list = entries.Values.Take(MaxBlockList).ToList();
            http.Response.Headers.CacheControl = "no-store";
            return !isText ? Results.Ok(new BlockList(list, days ?? usual))
                : Results.Text(string.Concat(list.Select(e => $"{(scheme is false ? WithoutScheme(e.Value) : e.Value)}\n")), "text/plain; charset=utf-8");
        });
    }

    /// <summary>
    /// The link as a proxy or firewall sees it: without a user name, and without what follows a "#", which no browser sends and
    /// which often has the address of the victim. Null for one with a character that a firewall takes for "anything".
    /// </summary>
    private static string? AsRequested(string link)
    {
        var scheme = link.IndexOf("://", StringComparison.Ordinal);
        if (scheme <= 0 || link.AsSpan().IndexOfAny('*', '^') >= 0)
        {
            return null;
        }

        var start = scheme + 3;
        link = link.IndexOf('#') is >= 0 and var fragment ? link[..fragment] : link;
        var end = link.AsSpan(start).IndexOfAny('/', '?', '\\') is >= 0 and var length ? start + length : link.Length;
        var user = link.LastIndexOf('@', end - 1, end - start);
        link = user >= 0 ? string.Concat(link.AsSpan(0, start), link.AsSpan(user + 1)) : link;

        // Without the slash, some firewalls also match names that only begin like this one
        return link.AsSpan(start).IndexOfAny('/', '?') < 0 ? $"{link}/" : link;
    }

    private static string WithoutScheme(string link) => link.IndexOf("://", StringComparison.Ordinal) is > 0 and var at ? link[(at + 3)..] : link;
}

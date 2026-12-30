using System.Globalization;
using System.Text;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Security.Logging;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>Serves the pages of the internal threat intelligence service behind sign-in and permissions.</summary>
public static partial class NineLivesEndpoints
{
    private static void MapCyberbroLiveProxy(WebApplication app)
    {
        app.MapGet("/cyberbro", HandleCyberbroRootProxy).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapPost("/analyze", HandleCyberbroAnalyzeProxy).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/results/{analysisId}", HandleCyberbroPassThrough).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/graph/{analysisId}", HandleCyberbroPassThrough).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/export/{analysisId}", HandleCyberbroExportProxy).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/history", HandleCyberbroPassThrough).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/stats", HandleCyberbroPassThrough).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/about", HandleCyberbroPassThrough).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/static/{**assetPath}", HandleCyberbroPassThrough).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/api/is_analysis_complete/{analysisId}", HandleCyberbroPassThrough).RequirePermission(NineLivesPermissions.EnrichCyberbro);
        app.MapGet("/api/results/{analysisId}", HandleCyberbroExportProxy).RequirePermission(NineLivesPermissions.EnrichCyberbro);
    }

    private static Task<IResult> HandleCyberbroRootProxy(
        HttpContext http,
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> cyberbroOptions,
        IIocExtractor iocExtractor,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        return ProxyToCyberbroAsync(http, "/", "cyberbro.live_ui.open", "cyberbro-live", httpClientFactory, cyberbroOptions.Value, iocExtractor, store, ct);
    }

    private static Task<IResult> HandleCyberbroAnalyzeProxy(
        HttpContext http,
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> cyberbroOptions,
        IIocExtractor iocExtractor,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        return ProxyToCyberbroAsync(http, "/analyze", "cyberbro.live_ui.analyze", "cyberbro-live", httpClientFactory, cyberbroOptions.Value, iocExtractor, store, ct);
    }

    private static Task<IResult> HandleCyberbroExportProxy(
        HttpContext http,
        string analysisId,
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> cyberbroOptions,
        IIocExtractor iocExtractor,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        var path = http.Request.Path.Value ?? "/";
        if (path.Contains("..", StringComparison.Ordinal) || path.Contains('\\'))
        {
            return Task.FromResult<IResult>(Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("InvalidPath", "Disallowed path characters.")));
        }

        var safeId = Redactor.Sanitize(analysisId);
        return ProxyToCyberbroAsync(http, path, "cyberbro.live_ui.export", string.IsNullOrWhiteSpace(safeId) ? "cyberbro-live" : safeId, httpClientFactory, cyberbroOptions.Value, iocExtractor, store, ct);
    }

    private static Task<IResult> HandleCyberbroPassThrough(
        HttpContext http,
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> cyberbroOptions,
        IIocExtractor iocExtractor,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        var path = http.Request.Path.Value ?? "/";
        if (path.Contains("..", StringComparison.Ordinal) || path.Contains('\\'))
        {
            return Task.FromResult<IResult>(Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("InvalidPath", "Disallowed path characters.")));
        }

        return ProxyToCyberbroAsync(http, path, auditAction: null, auditResourceId: "cyberbro-live", httpClientFactory, cyberbroOptions.Value, iocExtractor, store, ct);
    }

    private static async Task<IResult> ProxyToCyberbroAsync(
        HttpContext http,
        string upstreamPath,
        string? auditAction,
        string auditResourceId,
        IHttpClientFactory httpClientFactory,
        CyberbroOptions opts,
        IIocExtractor iocExtractor,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.EnrichCyberbro))
        {
            return errorResult!;
        }

        byte[]? postBody = null;
        if (HttpMethods.IsPost(http.Request.Method))
        {
            using var ms = new MemoryStream();
            await http.Request.Body.CopyToAsync(ms, ct);
            postBody = ms.ToArray();
        }

        List<string>? auditDetails = null;
        if (auditAction is not null)
        {
            auditDetails = ["enabled", opts.Enabled ? "true" : "false"];
            if (postBody is not null)
            {
                auditDetails.Add("bodyBytes");
                auditDetails.Add(postBody.Length.ToString(CultureInfo.InvariantCulture));
                // Scan the entire buffered payload (already capped by RequestBodyLimitMiddleware) so padding cannot hide observables,
                // and strip URL userinfo, fragments, and secret query values before recording in the permanent ledger.
                var text = ExtractAnalyzedText(postBody, http.Request.ContentType);
                var iocs = iocExtractor.Extract(text).Take(50)
                    .Select(i => i.Type == IocType.Url ? iocExtractor.Defang(Redactor.Sanitize(SentLink.Of(i.Value))) : i.DefangedValue)
                    .ToList();
                if (iocs.Count > 0)
                {
                    auditDetails.Add("indicators");
                    auditDetails.Add(string.Join(", ", iocs));
                }
            }

            if (string.Equals(auditAction, "cyberbro.live_ui.export", StringComparison.Ordinal))
            {
                auditDetails.Add("path");
                auditDetails.Add(Redactor.Sanitize(upstreamPath));
                if (http.Request.QueryString.HasValue)
                {
                    auditDetails.Add("query");
                    auditDetails.Add(Redactor.Sanitize(http.Request.QueryString.Value));
                }
            }
        }

        Task RecordAuditAsync(string outcome, int? upstreamStatus = null)
        {
            if (auditAction is null || auditDetails is null)
            {
                return Task.CompletedTask;
            }

            var details = upstreamStatus is { } status
                ? [.. auditDetails, "statusCode", status.ToString(CultureInfo.InvariantCulture)]
                : auditDetails.ToArray();
            return store.AppendAuditAsync(
                actor: principal!.Email,
                actorRole: principal.RoleNames,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: auditAction,
                resourceType: "ThreatIntel",
                resourceId: auditResourceId,
                outcome: outcome,
                detailsJson: SerializeDetails(details),
                ct: CancellationToken.None);
        }

        if (!opts.Enabled)
        {
            await RecordAuditAsync("Degraded");
            const string offlineHtml = """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                  <meta charset="UTF-8">
                  <title>Threat intelligence</title>
                  <style>
                    body { margin: 0; padding: 3rem 1rem; color: #44546f; font: 0.875rem/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; text-align: center; }
                    p { margin: 0; }
                  </style>
                </head>
                <body>
                  <p data-testid="cyberbro-offline-preview">Threat intelligence is turned off. An administrator can turn it on with the setting Cyberbro__Enabled.</p>
                </body>
                </html>
                """;
            return Results.Text(offlineHtml, "text/html; charset=utf-8");
        }

        if (string.Equals(auditAction, "cyberbro.live_ui.open", StringComparison.Ordinal))
        {
            await RecordAuditAsync("Success");
        }

        var query = http.Request.QueryString.HasValue ? http.Request.QueryString.Value : string.Empty;
        var targetUri = $"{upstreamPath}{query}";

        using var upstreamRequest = new HttpRequestMessage(new HttpMethod(http.Request.Method), targetUri);

        if (postBody is not null)
        {
            var bodyContent = new ByteArrayContent(postBody);
            if (!string.IsNullOrWhiteSpace(http.Request.ContentType))
            {
                bodyContent.Headers.TryAddWithoutValidation("Content-Type", http.Request.ContentType);
            }

            upstreamRequest.Content = bodyContent;
        }

        var auditUpstreamOutcome = auditAction is not null && !string.Equals(auditAction, "cyberbro.live_ui.open", StringComparison.Ordinal);

        try
        {
            var client = httpClientFactory.CreateClient("cyberbro-proxy");
            using var upstreamResponse = await client.SendAsync(
                upstreamRequest,
                HttpCompletionOption.ResponseHeadersRead,
                ct);

            if (auditUpstreamOutcome)
            {
                var status = (int)upstreamResponse.StatusCode;
                // Cyberbro /analyze can redirect (3xx) to /results/{id} on success; only 4xx/5xx are failures.
                await RecordAuditAsync(status < 400 ? "Success" : "Failed", status);
            }

            http.Response.StatusCode = (int)upstreamResponse.StatusCode;

            if (upstreamResponse.Headers.Location is { } location)
            {
                // Rewrite absolute internal upstream redirects to safe relative paths
                var locValue = location.IsAbsoluteUri ? location.PathAndQuery : location.ToString();
                if (!locValue.StartsWith('/'))
                {
                    locValue = "/" + locValue;
                }

                http.Response.Headers["Location"] = locValue;
            }

            var contentType = upstreamResponse.Content.Headers.ContentType;
            if (contentType is not null)
            {
                http.Response.ContentType = contentType.ToString();
            }

            if (string.Equals(contentType?.MediaType, "text/html", StringComparison.OrdinalIgnoreCase))
            {
                var (html, policy) = PreviewContentPolicy.Protect(await upstreamResponse.Content.ReadAsStringAsync(ct));
                http.Response.Headers.ContentSecurityPolicy = policy;
                await http.Response.WriteAsync(html, ct);
                return Results.Empty;
            }

            await using var upstreamStream = await upstreamResponse.Content.ReadAsStreamAsync(ct);
            await upstreamStream.CopyToAsync(http.Response.Body, ct);
            return Results.Empty;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            if (auditUpstreamOutcome)
            {
                await RecordAuditAsync("Failed");
            }

            return Refuse(StatusCodes.Status502BadGateway, new ErrorResponse("ThreatIntelUnavailable", $"Unable to reach internal threat intel service: {Redactor.Sanitize(ex.Message)}"));
        }
    }

    private static string ExtractAnalyzedText(byte[] body, string? contentType)
    {
        var raw = Encoding.UTF8.GetString(body);
        if (contentType?.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) != true)
        {
            return raw;
        }

        // Split form fields BEFORE decoding each value so adjacent keys (e.g. &engines=virustotal) never merge into URLs.
        var values = new StringBuilder(raw.Length);
        foreach (var pair in raw.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            var encodedValue = eq >= 0 ? pair[(eq + 1)..] : pair;
            values.Append(System.Net.WebUtility.UrlDecode(encodedValue)).Append('\n');
        }

        return values.ToString();
    }
}

using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Logging;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>Serves the pages of the internal threat intelligence service behind sign-in and permissions.</summary>
public static partial class NineLivesEndpoints
{
    private static void MapCyberbroLiveProxy(WebApplication app)
    {
        app.MapGet("/cyberbro", HandleCyberbroRootProxy);
        app.MapPost("/analyze", HandleCyberbroPassThrough);
        app.MapGet("/results/{analysisId}", HandleCyberbroPassThrough);
        app.MapGet("/graph/{analysisId}", HandleCyberbroPassThrough);
        app.MapGet("/export/{analysisId}", HandleCyberbroPassThrough);
        app.MapGet("/history", HandleCyberbroPassThrough);
        app.MapGet("/stats", HandleCyberbroPassThrough);
        app.MapGet("/about", HandleCyberbroPassThrough);
        app.MapGet("/static/{**assetPath}", HandleCyberbroPassThrough);
        app.MapGet("/api/is_analysis_complete/{analysisId}", HandleCyberbroPassThrough);
        app.MapGet("/api/results/{analysisId}", HandleCyberbroPassThrough);
    }

    private static Task<IResult> HandleCyberbroRootProxy(
        HttpContext http,
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> cyberbroOptions,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        return ProxyToCyberbroAsync(http, "/", auditOpen: true, httpClientFactory, cyberbroOptions.Value, store, ct);
    }

    private static Task<IResult> HandleCyberbroPassThrough(
        HttpContext http,
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> cyberbroOptions,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        var path = http.Request.Path.Value ?? "/";
        if (path.Contains("..", StringComparison.Ordinal) || path.Contains('\\'))
        {
            return Task.FromResult<IResult>(Results.BadRequest(
                new ErrorResponse("InvalidPath", "Disallowed path characters.")));
        }

        return ProxyToCyberbroAsync(http, path, auditOpen: false, httpClientFactory, cyberbroOptions.Value, store, ct);
    }

    private static async Task<IResult> ProxyToCyberbroAsync(
        HttpContext http,
        string upstreamPath,
        bool auditOpen,
        IHttpClientFactory httpClientFactory,
        CyberbroOptions opts,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.EnrichCyberbro))
        {
            return errorResult!;
        }

        if (auditOpen)
        {
            await store.AppendAuditAsync(
                actor: principal!.Email,
                actorRole: principal.PrimaryRole,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "cyberbro.live_ui.open",
                resourceType: "ThreatIntel",
                resourceId: "cyberbro-live",
                outcome: opts.Enabled ? "Success" : "Degraded",
                detailsJson: SerializeDetails("enabled", opts.Enabled ? "true" : "false"),
                ct: ct);
        }

        if (!opts.Enabled)
        {
            const string offlineHtml = """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                  <meta charset="UTF-8">
                  <title>Threat Intel Live Preview</title>
                  <style>
                    body { margin: 0; padding: 2rem; background: #f4f5f7; color: #172b4d; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
                    .box { max-width: 38rem; margin: 2rem auto; padding: 1.5rem; border: 1px solid #dfe1e6; border-left: 4px solid #0c66e4; border-radius: 6px; background: #ffffff; box-shadow: 0 1px 3px rgba(9, 30, 66, 0.08); }
                    h2 { margin: 0 0 0.5rem; color: #172b4d; font-size: 1.05rem; font-weight: 700; }
                    p { margin: 0; color: #44546f; font-size: 0.88rem; line-height: 1.55; }
                  </style>
                </head>
                <body>
                  <div class="box" data-testid="cyberbro-offline-preview">
                    <h2>Live Threat Intel Preview (Dry-Run Mode)</h2>
                    <p>The live Cyberbro sidecar is currently disabled in this test environment. On homelab or production, this live preview streams the authenticated Cyberbro workbench directly behind NineLives SSO and RBAC.</p>
                  </div>
                </body>
                </html>
                """;
            return Results.Text(offlineHtml, "text/html; charset=utf-8");
        }

        var query = http.Request.QueryString.HasValue ? http.Request.QueryString.Value : string.Empty;
        var targetUri = $"{upstreamPath}{query}";

        using var upstreamRequest = new HttpRequestMessage(new HttpMethod(http.Request.Method), targetUri);

        if (HttpMethods.IsPost(http.Request.Method))
        {
            using var ms = new MemoryStream();
            await http.Request.Body.CopyToAsync(ms, ct);
            var bodyContent = new ByteArrayContent(ms.ToArray());
            if (!string.IsNullOrWhiteSpace(http.Request.ContentType))
            {
                bodyContent.Headers.TryAddWithoutValidation("Content-Type", http.Request.ContentType);
            }

            upstreamRequest.Content = bodyContent;
        }

        try
        {
            var client = httpClientFactory.CreateClient("cyberbro-proxy");
            using var upstreamResponse = await client.SendAsync(
                upstreamRequest,
                HttpCompletionOption.ResponseHeadersRead,
                ct);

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
            return Results.Json(
                new ErrorResponse("ThreatIntelUnavailable", $"Unable to reach internal threat intel service: {Redactor.Sanitize(ex.Message)}"),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status502BadGateway);
        }
    }
}

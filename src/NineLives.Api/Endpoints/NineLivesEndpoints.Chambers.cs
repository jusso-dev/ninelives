using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>Detonation chambers, and the gate in front of them.</summary>
public static partial class NineLivesEndpoints
{
    private static void MapDetonationChambers(WebApplication app)
    {
        app.MapGet("/api/v1/chambers", async (
            HttpContext http,
            IAuditAndCaseStore store,
            bool? activeOnly,
            int? limit,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.ChambersRead))
            {
                return errorResult!;
            }

            var chambers = await store.ListChambersAsync(activeOnly ?? false, ct, limit);
            return Results.Ok(chambers.Select(c => c.WithoutAccessUrl()).ToList());
        }).RequirePermission(NineLivesPermissions.ChambersRead);

        app.MapGet("/api/v1/chambers/unconfirmed", async (IAuditAndCaseStore store, CancellationToken ct) =>
            Results.Ok(await store.UnconfirmedChambersAsync(ct))).RequirePermission(NineLivesPermissions.ChambersRead);

        app.MapPost("/api/v1/chambers/{chamberId}/confirm-end", async (HttpContext http, string chamberId,
            ConfirmChamberEndRequest request, IAuditAndCaseStore store) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersQuarantine))
            {
                return errorResult!;
            }
            if (principal!.AuthMethod == "ApiKey")
            {
                return Refuse(403, new ErrorResponse("Forbidden", "A signed-in administrator must verify the provider record."));
            }
            var reference = request.Reference?.Trim();
            if (string.IsNullOrEmpty(reference) || reference.Length > 80 || !char.IsAsciiLetterOrDigit(reference[0]) ||
                reference.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
            {
                return Refuse(400, new ErrorResponse("ValidationError", "Enter an incident ID of up to 80 characters. Start with a letter or digit. Dots, underscores and hyphens are allowed."));
            }
            if (!await store.ConfirmChamberEndAsync(chamberId, reference, AuditActor.From(principal, http.GetClientIp())))
            {
                return Refuse(409, new ErrorResponse("InvalidChamberState", "This chamber is not awaiting a manual check. Refresh Detonation chambers."));
            }
            return Results.NoContent();
        }).RequirePermission(NineLivesPermissions.ChambersQuarantine);

        app.MapGet("/api/v1/chambers/{chamberId}", async (
            HttpContext http,
            string chamberId,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.ChambersRead))
            {
                return errorResult!;
            }

            var chamber = await store.GetChamberAsync(chamberId, ct);
            return chamber is null
                ? Refuse(StatusCodes.Status404NotFound, new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."))
                : Results.Ok(chamber.WithoutAccessUrl());
        }).RequirePermission(NineLivesPermissions.ChambersRead);

        // The reverse proxy passes on what the page of the chamber has in its address
        app.MapGet("/api/v1/chambers/{chamberId}/authorize", HandleChamberAuthorize).WithMetadata(new KnownParameters());

        app.MapPost("/api/v1/chambers/launch", async (
            HttpContext http,
            LaunchChamberRequest request,
            INekoChamberOrchestrator orchestrator,
            IIocExtractor iocExtractor,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersLaunch))
            {
                return errorResult!;
            }

            if (string.IsNullOrWhiteSpace(request.CaseId))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"CaseId is required. Use {DetonationChamber.WithoutCase} for a chamber without a case."));
            }

            if (request.CaseId != DetonationChamber.WithoutCase && await store.GetCaseAsync(request.CaseId, ct) is null)
            {
                return CaseNotFound(request.CaseId);
            }

            if (!string.IsNullOrWhiteSpace(request.SampleSha256) && (request.SampleSha256.Length != 64 || !request.SampleSha256.All(char.IsAsciiHexDigit)))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "SampleSha256 must be a SHA-256 hash with 64 characters."));
            }

            // The console and most colleagues pass links on in a form that nobody can click
            var target = string.IsNullOrWhiteSpace(request.TargetUrl) ? null : iocExtractor.CompleteLink(request.TargetUrl);
            try
            {
                var chamber = await orchestrator.LaunchChamberAsync(
                    caseId: request.CaseId,
                    targetUrl: target,
                    sampleSha256: request.SampleSha256,
                    profile: request.BrowserProfile,
                    ttlMinutes: request.TtlMinutes,
                    actor: AuditActor.ForLaunch(principal!, http.GetClientIp()),
                    ct: ct);

                return Results.Created($"/api/v1/chambers/{chamber.ChamberId}", chamber.WithoutAccessUrl());
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
            catch (ChamberLimitException ex)
            {
                // One ends after some minutes, so asking again is worth it, unlike after other refusals
                http.Response.Headers.RetryAfter = "60";
                return Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse("ChamberLimitReached", ex.Message));
            }
            catch (SandboxNotIsolatedException ex)
            {
                return Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse("SandboxNotIsolated", ex.Message));
            }
            catch (InvalidOperationException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ChamberLaunchRejected", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.ChambersLaunch);

        app.MapPost("/api/v1/chambers/{chamberId}/token", async (
            HttpContext http,
            string chamberId,
            IAuditAndCaseStore store,
            ISessionTokenService sessionService,
            ISessionRevocationStore sessions,
            INekoChamberOrchestrator orchestrator,
            IOptions<NineLivesSecurityOptions> securityOptions,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersAccess))
            {
                return errorResult!;
            }

            var chamber = await store.GetChamberAsync(chamberId, ct);
            if (chamber is null)
            {
                return Refuse(StatusCodes.Status404NotFound, new ErrorResponse("ChamberUnavailable", "Chamber does not exist or is no longer running."));
            }

            if (chamber.Status == ChamberStatus.Quarantined)
            {
                await store.AppendAuditAsync(
                    actor: principal!.Email,
                    actorRole: principal.RoleNames,
                    authMethod: principal.AuthMethod,
                    sourceIp: http.GetClientIp(),
                    action: "chamber.access_token.denied",
                    resourceType: "DetonationChamber",
                    resourceId: chamber.ChamberId,
                    outcome: "Denied",
                    detailsJson: SerializeDetails("reason", "Workspace is quarantined by an administrator."),
                    ct: ct);

                return Refuse(StatusCodes.Status423Locked, new ErrorResponse("ChamberQuarantined", $"Workspace '{chamber.ChamberId}' is quarantined by an administrator ({chamber.QuarantineReason ?? "containment hold"})."));
            }

            // One that has expired is ended within a minute
            if (chamber.Status != ChamberStatus.Running || chamber.ExpiresAtUtc <= DateTimeOffset.UtcNow)
            {
                return Refuse(StatusCodes.Status404NotFound, new ErrorResponse("ChamberUnavailable", "Chamber does not exist or is no longer running."));
            }

            chamber = await orchestrator.RecordOpeningAsync(chamberId, AuditActor.From(principal!, http.GetClientIp()), ct) ?? chamber;
            if (chamber.Status != ChamberStatus.Running)
            {
                return Refuse(StatusCodes.Status409Conflict, new ErrorResponse("ChamberUnavailable", $"Somebody has changed the chamber in this moment. It is {chamber.Status.ToString().ToLowerInvariant()} now."));
            }

            var tokenExpiry = DateTimeOffset.UtcNow.AddMinutes(5);
            if (chamber.ExpiresAtUtc < tokenExpiry)
            {
                tokenExpiry = chamber.ExpiresAtUtc;
            }

            if (principal!.AuthMethod != "ApiKey")
            {
                var deadline = sessions.Deadline(principal);
                if (deadline <= DateTimeOffset.UtcNow)
                {
                    return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SessionEnded", "Sign in again."));
                }
                if (deadline < tokenExpiry) tokenExpiry = deadline;
            }
            var token = sessionService.IssueChamberAccessToken(chamber.ChamberId, principal.Email, tokenExpiry);
            if (IsSessionEnded(principal, sessions))
            {
                return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SessionEnded", "Sign in again."));
            }
            AppendChamberCookie(http, securityOptions.Value, chamber.ChamberId, token, tokenExpiry);

            await store.AppendAuditAsync(
                actor: principal.Email,
                actorRole: principal.RoleNames,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "chamber.access_token.issued",
                resourceType: "DetonationChamber",
                resourceId: chamber.ChamberId,
                outcome: "Success",
                detailsJson: SerializeDetails("expiresAtUtc", tokenExpiry.ToString("O"), "caseId", chamber.CaseId, "targetUrl", chamber.TargetUrl ?? string.Empty),
                ct: ct);

            var isKasmFragmentUrl = chamber.AccessUrl.Contains('#');
            var cleanAccessUrl = isKasmFragmentUrl || chamber.AccessUrl.EndsWith('/')
                ? chamber.AccessUrl
                : chamber.AccessUrl + "/";
            var roomPassword = await orchestrator.GetRoomPasswordAsync(chamber, ct);

            return Results.Ok(new ChamberAccessTokenResponse(
                ChamberId: chamber.ChamberId,
                AccessUrl: AppendTokenPreservingFragment(cleanAccessUrl, token) + SignInToRoom(principal.Email, roomPassword),
                EphemeralToken: token,
                ExpiresAtUtc: tokenExpiry,
                CleanAccessUrl: cleanAccessUrl,
                RoomPassword: roomPassword));
        }).RequirePermission(NineLivesPermissions.ChambersAccess);

        app.MapPost("/api/v1/chambers/{chamberId}/extend", async (HttpContext http, string chamberId, ExtendChamberRequest? request, INekoChamberOrchestrator orchestrator, CancellationToken ct) =>
        {
            const int usualMinutes = 15;
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersLaunch))
            {
                return errorResult!;
            }

            if (request?.Minutes is <= 0)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "'minutes' must be at least 1."));
            }

            try
            {
                return await orchestrator.ExtendChamberAsync(chamberId, request?.Minutes ?? usualMinutes, AuditActor.From(principal!, http.GetClientIp()), ct) is { } extended
                    ? Results.Ok(extended.WithoutAccessUrl())
                    : Refuse(StatusCodes.Status404NotFound, new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."));
            }
            catch (InvalidOperationException ex)
            {
                return Refuse(StatusCodes.Status409Conflict, new ErrorResponse("InvalidChamberState", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.ChambersLaunch);

        app.MapPost("/api/v1/chambers/{chamberId}/burn", async (
            HttpContext http,
            string chamberId,
            BurnChamberRequest? request,
            INekoChamberOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersBurn))
            {
                return errorResult!;
            }

            var reason = NormalizeReason(request?.Reason, string.Empty);

            var burned = await orchestrator.BurnChamberAsync(chamberId, reason, AuditActor.From(principal!, http.GetClientIp()), ct);
            return burned is null
                ? Refuse(StatusCodes.Status404NotFound, new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."))
                : Results.Ok(burned.WithoutAccessUrl());
        }).RequirePermission(NineLivesPermissions.ChambersBurn);

        app.MapPost("/api/v1/chambers/{chamberId}/quarantine", async (
            HttpContext http,
            string chamberId,
            QuarantineChamberRequest? request,
            INekoChamberOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersQuarantine))
            {
                return errorResult!;
            }

            var reason = NormalizeReason(request?.Reason, string.Empty);

            try
            {
                var quarantined = await orchestrator.QuarantineChamberAsync(
                    chamberId,
                    reason,
                    AuditActor.From(principal!, http.GetClientIp()),
                    request?.TerminateUpstreamSession ?? false,
                    ct);

                return quarantined is null
                    ? Refuse(StatusCodes.Status404NotFound, new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."))
                    : Results.Ok(quarantined.WithoutAccessUrl());
            }
            catch (InvalidOperationException ex)
            {
                return Refuse(StatusCodes.Status409Conflict, new ErrorResponse("InvalidChamberState", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.ChambersQuarantine);

        app.MapPost("/api/v1/chambers/{chamberId}/release", async (
            HttpContext http,
            string chamberId,
            ReleaseChamberRequest? request,
            INekoChamberOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersQuarantine))
            {
                return errorResult!;
            }

            var reason = NormalizeReason(request?.Reason, string.Empty);

            try
            {
                var released = await orchestrator.ReleaseChamberAsync(
                    chamberId,
                    reason,
                    AuditActor.From(principal!, http.GetClientIp()),
                    ct);

                return released is null
                    ? Refuse(StatusCodes.Status404NotFound, new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."))
                    : Results.Ok(released.WithoutAccessUrl());
            }
            catch (InvalidOperationException ex)
            {
                return Refuse(StatusCodes.Status409Conflict, new ErrorResponse("InvalidChamberState", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.ChambersQuarantine);
    }

    private static void AppendChamberCookie(
        HttpContext http,
        NineLivesSecurityOptions opts,
        string chamberId,
        string token,
        DateTimeOffset expiresAt)
    {
        if (string.IsNullOrWhiteSpace(opts.ChamberCookieName))
        {
            return;
        }

        var cookiePath = opts.ChamberCookieName.StartsWith("__Host-", StringComparison.Ordinal)
            ? "/"
            : $"/chambers/{chamberId}";

        http.Response.Cookies.Append(opts.ChamberCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = opts.RequireHttpsCookies,
            SameSite = SameSiteMode.Lax,
            Expires = expiresAt,
            Path = cookiePath,
            IsEssential = true
        });
    }

    private static async Task<IResult> HandleChamberAuthorize(
        HttpContext http,
        string chamberId,
        IAuditAndCaseStore store,
        ISessionTokenService sessionService,
        ISessionRevocationStore sessions,
        INekoChamberOrchestrator orchestrator,
        IOptions<NineLivesSecurityOptions> securityOptions,
        CancellationToken ct)
    {
        var secOpts = securityOptions.Value;

        // Authenticate and authorize the caller BEFORE looking up the chamber so unauthenticated callers
        // or read-only keys cannot probe whether a chamber ID exists, is running, or is quarantined.
        var queryToken = http.Request.Query["token"].ToString();
        var headerToken = http.Request.Headers[NineLivesAuthKeys.ChamberTokenHeaderName].ToString();
        string? cookieToken = null;
        if (!string.IsNullOrWhiteSpace(secOpts.ChamberCookieName))
        {
            http.Request.Cookies.TryGetValue(secOpts.ChamberCookieName, out cookieToken);
        }

        bool IsEnded(string? subject, DateTimeOffset? issuedAtUtc) =>
            subject is not null &&
            sessions.GetSessionsEndedBefore(subject) is { } endedAt &&
            (issuedAtUtc is null || issuedAtUtc <= endedAt);

        async Task<IResult> RejectEndedAsync()
        {
            await AuditOpenEndpointAsync(
                http, store, "chamber.authorize.denied", "ChamberToken", "DetonationChamber", chamberId,
                "Sessions were ended for this user by an administrator.");
            return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SessionEnded", "Your sessions were ended by an administrator. Sign in again."));
        }

        string? authSubject = null;
        DateTimeOffset? authIssuedAt = null;
        bool enforceCutoff = true;
        AuditActor? authActor = null;
        string? setCookieToken = null;

        // (a) Short-lived AES-256-GCM chamber access token via ?token=, X-NineLives-Chamber-Token, or chamber cookie
        if (!string.IsNullOrWhiteSpace(queryToken) &&
            sessionService.ValidateChamberAccessToken(queryToken, chamberId, out var querySubject, out var queryIat))
        {
            if (IsEnded(querySubject, queryIat))
            {
                return await RejectEndedAsync();
            }

            authSubject = querySubject ?? "chamber-token";
            authIssuedAt = queryIat;
            authActor = new AuditActor(authSubject, "ChamberToken", "ChamberToken", http.GetClientIp());
            setCookieToken = queryToken.Trim();
        }
        else if (!string.IsNullOrWhiteSpace(headerToken) &&
            sessionService.ValidateChamberAccessToken(headerToken, chamberId, out var headerSubject, out var headerIat))
        {
            if (IsEnded(headerSubject, headerIat))
            {
                return await RejectEndedAsync();
            }

            authSubject = headerSubject ?? "chamber-token";
            authIssuedAt = headerIat;
            authActor = new AuditActor(authSubject, "ChamberToken", "ChamberToken", http.GetClientIp());
            setCookieToken = headerToken.Trim();
        }
        else if (!string.IsNullOrWhiteSpace(cookieToken) &&
            sessionService.ValidateChamberAccessToken(cookieToken, chamberId, out var cookieSubject, out var cookieIat))
        {
            if (IsEnded(cookieSubject, cookieIat))
            {
                // Clear the stale chamber cookie; if the user has legitimately signed in again since End Sessions, let their fresh session authorize below.
                if (!string.IsNullOrWhiteSpace(secOpts.ChamberCookieName))
                {
                    var cookiePath = secOpts.ChamberCookieName.StartsWith("__Host-", StringComparison.Ordinal)
                        ? "/"
                        : $"/chambers/{chamberId}";
                    http.Response.Cookies.Delete(secOpts.ChamberCookieName, new CookieOptions
                    {
                        HttpOnly = true,
                        Secure = secOpts.RequireHttpsCookies,
                        SameSite = SameSiteMode.Lax,
                        Path = cookiePath
                    });
                }

                if (http.GetPrincipal() is not { } freshPrincipal || !freshPrincipal.HasPermission(NineLivesPermissions.ChambersAccess))
                {
                    return await RejectEndedAsync();
                }
            }
            else
            {
                authSubject = cookieSubject ?? "chamber-token";
                authIssuedAt = cookieIat;
                authActor = new AuditActor(authSubject, "ChamberToken", "ChamberToken", http.GetClientIp());
            }
        }

        // (b) Authenticated NineLives session principal with chambers:access permission (DetonationOperator / PlatformAdmin)
        if (authSubject is null)
        {
            var principal = http.GetPrincipal();
            if (principal is not null)
            {
                if (!principal.HasPermission(NineLivesPermissions.ChambersAccess))
                {
                    await AuditOpenEndpointAsync(
                        http, store, "chamber.authorize.denied", "ChamberToken", "DetonationChamber", chamberId,
                        $"Insufficient role '{principal.RoleNames}' for detonation chamber access.");

                    return Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("Forbidden", $"Insufficient role '{principal.RoleNames}'. DetonationOperator or PlatformAdmin required."));
                }

                var isPersonSession = !principal.AuthMethod.Equals("ApiKey", StringComparison.OrdinalIgnoreCase);
                if (isPersonSession && IsEnded(principal.Email, principal.IssuedAtUtc))
                {
                    return await RejectEndedAsync();
                }

                authSubject = principal.Email;
                authIssuedAt = principal.IssuedAtUtc;
                enforceCutoff = isPersonSession;
                authActor = AuditActor.From(principal, http.GetClientIp());
            }
            else
            {
                await AuditOpenEndpointAsync(
                    http, store, "chamber.authorize.denied", "ChamberToken", "DetonationChamber", chamberId,
                    "Valid chamber access token or DetonationOperator session required.");

                return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("Unauthorized", "Valid chamber access token or DetonationOperator session required."));
            }
        }

        // Caller is authenticated and authorized for chamber access; now check the chamber's actual state.
        var chamber = await store.GetChamberAsync(chamberId, ct);
        if (chamber is null)
        {
            return Refuse(StatusCodes.Status404NotFound, new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."));
        }

        if (chamber.Status == ChamberStatus.Quarantined)
        {
            await AuditOpenEndpointAsync(
                http, store, "chamber.authorize.denied", "ChamberToken", "DetonationChamber", chamber.ChamberId,
                "Workspace is quarantined by an administrator.");

            return Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("ChamberQuarantined", $"Workspace '{chamber.ChamberId}' is quarantined by an administrator."));
        }

        if (chamber.Status != ChamberStatus.Running || chamber.ExpiresAtUtc <= DateTimeOffset.UtcNow)
        {
            return Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("ChamberUnavailable", "Chamber is not running or has expired."));
        }

        // Track who opened the chamber even when they entered via forward_auth directly without /token
        if (!(chamber.OpenedBy ?? []).Any(o => o.Person.Equals(authSubject, StringComparison.OrdinalIgnoreCase)))
        {
            var updated = await orchestrator.RecordOpeningAsync(chamber.ChamberId, authActor!, ct);
            if (updated is null || updated.Status != ChamberStatus.Running)
            {
                return Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("ChamberUnavailable", "Chamber is not running or has expired."));
            }
        }

        // Re-check the cutoff after saving OpenedBy so a concurrent End Sessions that snapshotted chambers earlier cannot miss this opening.
        if (enforceCutoff && IsEnded(authSubject, authIssuedAt))
        {
            try
            {
                await orchestrator.BurnActiveChamberAsync(chamber.ChamberId, $"Sessions ended for {authSubject}", authActor!, CancellationToken.None);
            }
            catch (UpstreamServiceException)
            {
                // Chamber is moved to Terminating (blocking access) and queued for reaper retry.
            }

            return await RejectEndedAsync();
        }

        if (setCookieToken is not null)
        {
            AppendChamberCookie(http, secOpts, chamber.ChamberId, setCookieToken, chamber.ExpiresAtUtc);
        }

        http.Response.Headers["X-NineLives-Subject"] = authSubject;
        return Results.Ok(new Dictionary<string, string>
        {
            ["status"] = "authorized",
            ["chamberId"] = chamber.ChamberId,
            ["subject"] = authSubject
        });
    }

    /// <summary>Neko asks for a name and a password. It takes both from the address, and then takes them out of it.</summary>
    private static string SignInToRoom(string email, string? password) =>
        password is null ? string.Empty : $"&usr={Uri.EscapeDataString(email.Split('@')[0])}&pwd={Uri.EscapeDataString(password)}";

    private static string AppendTokenPreservingFragment(string accessUrl, string token)
    {
        var encodedToken = Uri.EscapeDataString(token);
        var hashIndex = accessUrl.IndexOf('#');
        if (hashIndex >= 0)
        {
            var beforeHash = accessUrl[..hashIndex];
            var fragment = accessUrl[hashIndex..];
            var separator = beforeHash.Contains('?') ? "&" : "?";
            return $"{beforeHash}{separator}token={encodedToken}{fragment}";
        }

        var sep = accessUrl.Contains('?') ? "&" : "?";
        return $"{accessUrl}{sep}token={encodedToken}";
    }
}

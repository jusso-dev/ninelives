using Microsoft.Data.Sqlite;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Orchestrator.Neko;
using NineLives.Security.Logging;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>Single sign-on, development sign-in and signing out.</summary>
public static partial class NineLivesEndpoints
{
    private static void MapSamlAndAuth(WebApplication app)
    {
        app.MapGet("/saml/metadata", HandleSamlMetadata);
        app.MapGet("/api/auth/saml/metadata", HandleSamlMetadata);

        app.MapGet("/saml/login", HandleSamlLogin);
        app.MapGet("/api/auth/saml/login", HandleSamlLogin);

        app.MapPost("/saml/acs", HandleSamlAcs);
        app.MapPost("/api/auth/saml/acs", HandleSamlAcs);

        app.MapMethods("/saml/slo", ["GET", "POST"], HandleSamlSlo);
        app.MapMethods("/api/auth/saml/slo", ["GET", "POST"], HandleSamlSlo);

        app.MapGet("/api/v1/auth/status", (
            HttpContext http,
            IOptions<Saml2Options> samlOptions,
            IOptions<NineLivesSecurityOptions> securityOptions,
            ISessionRevocationStore sessions,
            TimeProvider clock,
            StartupWarnings warnings,
            NekoFirewallChecker firewallChecker,
            IOptions<NekoOptions> nekoOptions) =>
        {
            var opts = samlOptions.Value;
            var secOpts = securityOptions.Value;
            var principal = http.GetPrincipal();

            if (principal is null)
            {
                return Results.Ok(new SamlStatusResponse(
                    Enabled: opts.Enabled,
                    EntityId: opts.EntityId,
                    AcsUrl: opts.AssertionConsumerServiceUrl,
                    MetadataUrl: "/saml/metadata",
                    IdpEntityId: null,
                    Authenticated: false,
                    Principal: null,
                    DevBootstrapEnabled: secOpts.EnableDevBootstrapAuth,
                    Permissions: []));
            }

            return Results.Ok(new SamlStatusResponse(
                Enabled: opts.Enabled,
                EntityId: opts.EntityId,
                AcsUrl: opts.AssertionConsumerServiceUrl,
                MetadataUrl: "/saml/metadata",
                IdpEntityId: string.IsNullOrWhiteSpace(opts.IdpEntityId) ? null : opts.IdpEntityId,
                Authenticated: true,
                Principal: principal with { IdpSessionIndex = null, NameIdFormat = null },
                DevBootstrapEnabled: secOpts.EnableDevBootstrapAuth,
                Permissions: principal.Permissions,
                NekoFirewallWarning: NekoFirewallWarningFor(principal, warnings, firewallChecker, nekoOptions),
                IdleMinutes: secOpts.SessionIdleMinutes,
                RemainingSeconds: principal.AuthMethod == "ApiKey" ? null :
                    (int)Math.Clamp(Math.Ceiling((sessions.Deadline(principal) - clock.GetUtcNow()).TotalSeconds), 0, 86400)));
        });

        app.MapPost("/api/v1/auth/activity", async (HttpContext http, ISessionRevocationStore sessions, TimeProvider clock, CancellationToken ct) =>
        {
            if (http.GetPrincipal() is not { AuthMethod: "SAML2" or "DevBootstrap" } principal ||
                !await sessions.RecordActivityAsync(principal, ct))
            {
                return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SessionEnded", "Sign in again."));
            }
            var left = sessions.Deadline(principal) - clock.GetUtcNow();
            http.Response.Headers["X-NineLives-Session-Seconds"] = Math.Max(0, Math.Floor(left.TotalSeconds))
                .ToString(System.Globalization.CultureInfo.InvariantCulture);
            return Results.NoContent();
        });

        app.MapPost("/api/v1/auth/dev-login", async (
            HttpContext http,
            DevLoginRequest request,
            ISessionTokenService sessionService,
            ISessionRevocationStore revocations,
            IOptions<NineLivesSecurityOptions> securityOptions,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            var secOpts = securityOptions.Value;
            if (!secOpts.EnableDevBootstrapAuth)
            {
                return Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("Forbidden", "Developer bootstrap authentication is disabled in this environment."));
            }

            if (string.IsNullOrWhiteSpace(request.Email))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "Email is required."));
            }

            var roles = request.Roles is { Count: > 0 }
                ? request.Roles.Where(r => NineLivesRoles.All.Contains(r, StringComparer.OrdinalIgnoreCase)).ToList()
                : new List<string> { NineLivesRoles.PlatformAdmin };

            if (roles.Count == 0)
            {
                roles.Add(NineLivesRoles.SocViewer);
            }

            if (secOpts.IsEmergencyAccount(request.Email))
            {
                return Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("Forbidden", "Emergency access requires single sign-on."));
            }
            var now = DateTimeOffset.UtcNow;
            var expiresAt = now + secOpts.SessionLifetime(roles);
            var principal = new AuthenticatedPrincipal(
                Subject: request.Email.Trim(),
                DisplayName: string.IsNullOrWhiteSpace(request.DisplayName) ? request.Email.Trim() : request.DisplayName.Trim(),
                Email: request.Email.Trim(),
                Roles: roles,
                AuthMethod: "DevBootstrap",
                SessionId: $"dev-{Guid.NewGuid():N}"[..16],
                IssuedAtUtc: now,
                ExpiresAtUtc: expiresAt);

            await revocations.RememberSessionAsync(principal, http.GetClientIp(), ct);
            var token = sessionService.IssueSessionToken(principal);
            AppendSessionCookie(http, secOpts, token, expiresAt);

            await store.AppendAuditAsync(
                actor: principal.Email,
                actorRole: principal.RoleNames,
                authMethod: "DevBootstrap",
                sourceIp: http.GetClientIp(),
                action: "auth.dev_login",
                resourceType: "Session",
                resourceId: principal.SessionId,
                outcome: "Success",
                detailsJson: "{}",
                ct: ct);

            return Results.Ok(new Dictionary<string, string>
            {
                ["token"] = token,
                ["sessionId"] = principal.SessionId,
                ["subject"] = principal.Subject,
                ["role"] = principal.RoleNames
            });
        }).WithMetadata(new RequiresDevBootstrap());

        app.MapPost("/api/v1/auth/logout", async (
            HttpContext http,
            IOptions<NineLivesSecurityOptions> securityOptions,
            IAuditAndCaseStore store,
            ISessionRevocationStore revocations,
            ISaml2ServiceProvider saml,
            CancellationToken ct) =>
        {
            var principal = http.GetPrincipal();
            try
            {
                await EndSessionAsync(http, principal, securityOptions.Value, revocations, ct);

                if (principal is not null)
                {
                    await store.AppendAuditAsync(
                        actor: principal.Email,
                        actorRole: principal.RoleNames,
                        authMethod: principal.AuthMethod,
                        sourceIp: http.GetClientIp(),
                        action: "auth.logout",
                        resourceType: "Session",
                        resourceId: principal.SessionId,
                        outcome: "Success",
                        detailsJson: "{}",
                        ct: ct);
                }
            }
            catch (SqliteException ex) when (StorageHealth.Describe(ex.SqliteErrorCode) is { } problem)
            {
                // The cookie is gone with this answer. An error page would have left it, for whoever sits down here next.
                return Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse(
                    "StorageUnavailable", $"This browser is signed out. NineLives cannot save anything, so a copy of the session works until its time is over. {problem}"));
            }

            // The identity provider still knows the user, so the next person at this computer could sign in with one click
            var result = new Dictionary<string, string> { ["status"] = "signed_out" };
            if (principal is not null && saml.CreateLogoutRequest(principal) is { } address)
            {
                result["identityProviderLogoutUrl"] = address;
            }

            return Results.Ok(result);
        });
    }

    private static void AppendSessionCookie(
        HttpContext http,
        NineLivesSecurityOptions opts,
        string token,
        DateTimeOffset expiresAt)
    {
        http.Response.Cookies.Append(opts.SessionCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = opts.RequireHttpsCookies,
            SameSite = SameSiteMode.Lax,
            Expires = expiresAt,
            Path = "/",
            IsEssential = true
        });
    }

    private static async Task EndSessionAsync(
        HttpContext http,
        AuthenticatedPrincipal? principal,
        NineLivesSecurityOptions opts,
        ISessionRevocationStore revocations,
        CancellationToken ct)
    {
        ClearSessionCookie(http, opts);

        // Session tokens are stateless, so a copied cookie would otherwise stay valid until it expires.
        // API keys are configured credentials rather than sessions and are not affected.
        if (principal is not null && !string.Equals(principal.AuthMethod, "ApiKey", StringComparison.Ordinal))
        {
            await revocations.RevokeSessionAsync(principal.SessionId, principal.ExpiresAtUtc, ct);
        }
    }

    private static void ClearSessionCookie(HttpContext http, NineLivesSecurityOptions opts)
    {
        http.Response.Cookies.Delete(opts.SessionCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = opts.RequireHttpsCookies,
            SameSite = SameSiteMode.Lax,
            Path = "/"
        });
    }

    private static bool IsSafeRelativePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        // Browsers drop tabs and newlines while parsing, which would turn "/\t/evil.example" into "//evil.example".
        return path.StartsWith('/') &&
               !path.StartsWith("//", StringComparison.Ordinal) &&
               !path.Contains('\\') &&
               !path.Any(char.IsControl);
    }

    private static IResult HandleSamlMetadata(ISaml2ServiceProvider saml)
    {
        var xml = saml.BuildServiceProviderMetadataXml();
        return Results.Text(xml, "application/samlmetadata+xml; charset=utf-8");
    }

    private const string SamlRequestCookieName = "__Host-ninelives_saml";
    private const int MaxConcurrentSignIns = 5;

    private static bool SignInIsTiedToBrowser(Saml2Options saml, NineLivesSecurityOptions security) =>
        saml.RequireSameBrowser && security.RequireHttpsCookies;

    /// <summary>The sign-ins this browser has started. More than one, because several tabs can sign in at once.</summary>
    private static string[] StartedSignIns(HttpContext http) =>
        http.Request.Cookies[SamlRequestCookieName]?.Split('.', StringSplitOptions.RemoveEmptyEntries) ?? [];

    private static void StoreStartedSignIns(HttpContext http, IEnumerable<string> requestIds, TimeSpan lifetime) =>
        http.Response.Cookies.Append(SamlRequestCookieName, string.Join('.', requestIds.TakeLast(MaxConcurrentSignIns)), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            // The identity provider posts the response from its own site, and Lax cookies are not sent with that.
            SameSite = SameSiteMode.None,
            MaxAge = lifetime,
            Path = "/",
            IsEssential = true
        });

    private static async Task<IResult> HandleSamlLogin(
        HttpContext http,
        ISaml2ServiceProvider saml,
        IOptions<Saml2Options> samlOptions,
        IOptions<NineLivesSecurityOptions> securityOptions,
        IAuditAndCaseStore store,
        string? relayState,
        CancellationToken ct)
    {
        var opts = samlOptions.Value;
        if (!opts.Enabled || string.IsNullOrWhiteSpace(opts.IdpSsoUrl))
        {
            return Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse("SamlNotConfigured", "SAML 2.0 SSO IdP endpoint (Saml2:IdpSsoUrl) is not configured."));
        }

        var safeRelayState = IsSafeRelativePath(relayState) ? relayState : "/";
        var authnRequest = saml.CreateAuthnRequest(safeRelayState);
        if (SignInIsTiedToBrowser(opts, securityOptions.Value))
        {
            StoreStartedSignIns(http, [.. StartedSignIns(http), authnRequest.RequestId], TimeSpan.FromMinutes(Math.Max(1, opts.AuthnRequestTtlMinutes)));
        }

        await AuditOpenEndpointAsync(
            http, store, "saml.authn_request.issued", "SAML2", "SamlAuthnRequest", authnRequest.RequestId,
            "A sign-in was started.", outcome: "Success");

        return Results.Redirect(authnRequest.RedirectUrl, permanent: false);
    }

    // Do not let two concurrent, differently privileged assertions both observe an empty list.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> SigningIn = new(StringComparer.OrdinalIgnoreCase);

    private static async Task<IResult> HandleSamlAcs(
        HttpContext http,
        ISaml2ServiceProvider saml,
        ISessionTokenService sessionService,
        ISessionRevocationStore revocations,
        IOptions<Saml2Options> samlOptions,
        IOptions<NineLivesSecurityOptions> securityOptions,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        if (!samlOptions.Value.Enabled)
        {
            return Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse("SamlNotConfigured", "SAML 2.0 sign-in is switched off (Saml2:Enabled)."));
        }

        if (!http.Request.HasFormContentType)
        {
            return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("InvalidRequest", "SAML ACS requires application/x-www-form-urlencoded POST."));
        }

        var form = await ReadFormAsync(http, ct);
        var samlResponse = form["SAMLResponse"].ToString();
        var relayState = form["RelayState"].ToString();

        var validation = saml.ValidateSamlResponse(samlResponse);
        if (validation is { IsValid: true, InResponseTo: { Length: > 0 } requestId } && SignInIsTiedToBrowser(samlOptions.Value, securityOptions.Value))
        {
            var started = StartedSignIns(http);
            if (started.Contains(requestId, StringComparer.Ordinal))
            {
                StoreStartedSignIns(http, started.Where(id => id != requestId), TimeSpan.FromMinutes(Math.Max(1, samlOptions.Value.AuthnRequestTtlMinutes)));
            }
            else
            {
                validation = validation with { IsValid = false, Error = "This sign-in was started in another browser. Open NineLives and sign in again." };
            }
        }

        if (!validation.IsValid || string.IsNullOrWhiteSpace(validation.NameId))
        {
            var safeReason = Redactor.Sanitize(validation.Error ?? "SAML assertion validation failed");
            await AuditOpenEndpointAsync(
                http, store, "saml.acs.rejected", "SAML2", "SamlAssertion", validation.AssertionId ?? "unknown",
                validation.Detail is { } detail ? Redactor.Sanitize(detail, maxLength: 1000) : safeReason);

            return SignInRefused(http, safeReason);
        }

        var secOpts = securityOptions.Value;
        var emergency = validation.SignInNames.Any(secOpts.IsEmergencyAccount);
        // Use the reserved address for the whole session, including cutoff and acknowledgement.
        var person = emergency ? secOpts.EmergencyAccount.Trim() : validation.Email ?? validation.NameId;
        if (emergency && !secOpts.EmergencyAccessEnabled)
        {
            await AuditOpenEndpointAsync(http, store, "session.emergency.denied", "SAML2", "Person", person, "Emergency access is disabled.");
            return SignInRefused(http, "Emergency access is disabled.");
        }

        if (!SigningIn.TryAdd(person, 0))
        {
            return SignInRefused(http, "A sign-in for this account is already completing. Try again.");
        }
        try
        {
            var now = DateTimeOffset.UtcNow;
            var cutoff = validation.SignInNames.Select(revocations.GetSessionsEndedBefore).Max();
            // A slow POST cannot resurrect an assertion created before the cutoff. Allow one
            // second of clock uncertainty on the side of refusing a near-simultaneous sign-in.
            if (cutoff is { } ended && (validation.IssuedAtUtc is not { } issued ||
                issued <= ended.AddSeconds(1) || issued > now.AddSeconds(1)))
            {
                const string reason = "Access changed during sign-in. Check the identity provider clock and start a new sign-in.";
                await AuditOpenEndpointAsync(http, store, "saml.acs.rejected", "SAML2", "Person", person, reason);
                return SignInRefused(http, reason);
            }

            // Only a verified assertion can trigger a change to another session.
            var active = await revocations.GetSessionsAsync(ct);
            if (active.Any(s => s.Person.Equals(person, StringComparison.OrdinalIgnoreCase) &&
                !s.Roles.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(validation.MappedRoles)))
            {
                var lostAccess = !NineLivesRbacPolicy.ResolvePermissions(validation.MappedRoles).Contains(NineLivesPermissions.ChambersAccess);
                // Keep the sign-in instant fixed. An administrator cutting access while this
                // request is awaiting storage must still be able to stop the new session.
                var endedIds = await CutOffAsync(person, revocations, now.AddTicks(-1), active, lostAccess);
                await store.AppendAuditAsync(new LedgerEntry(AuditActor.System("role-change"), "session.end", "Person", person,
                    "Success", new()
                    {
                        ["ended"] = endedIds.Count.ToString(System.Globalization.CultureInfo.InvariantCulture),
                        ["sessions"] = string.Join(", ", endedIds),
                        ["ownedWorkspaceCleanupRequested"] = lostAccess ? "true" : "false"
                    }));
            }

            // SAML Conditions/@NotOnOrAfter governs the short assertion validation window (typically 5 min in Authentik/Entra),
            // NOT the authenticated application session lifetime. Use configured SessionTtlMinutes.
            var sessionExpiry = now + secOpts.SessionLifetime(validation.MappedRoles);

            var principal = new AuthenticatedPrincipal(
                Subject: validation.NameId,
                DisplayName: validation.DisplayName ?? validation.NameId,
                Email: person,
                Roles: validation.MappedRoles,
                AuthMethod: "SAML2",
                SessionId: $"sess-{Guid.NewGuid():N}"[..20],
                IssuedAtUtc: now,
                ExpiresAtUtc: sessionExpiry)
            {
                IdpSessionIndex = validation.SessionIndex,
                NameIdFormat = validation.NameIdFormat
            };

            if (validation.SessionIndex is not null)
            {
                await revocations.RememberIdpSessionAsync(validation.SessionIndex, principal.SessionId, sessionExpiry, ct);
            }

            if (emergency)
            {
                await store.AppendAuditAsync(new LedgerEntry(AuditActor.From(principal, http.GetClientIp()), "session.emergency",
                    "Session", principal.SessionId, "Success", new()));
            }

            await revocations.RememberSessionAsync(principal, http.GetClientIp(), ct);

            await store.AppendAuditAsync(
                actor: principal.Email,
                actorRole: principal.RoleNames,
                authMethod: "SAML2",
                sourceIp: http.GetClientIp(),
                action: "saml.acs.authenticated",
                resourceType: "Session",
                resourceId: principal.SessionId,
                outcome: "Success",
                // Some identity providers use the same number for the session, and whoever knows that can end it
                detailsJson: SerializeDetails("assertionIdSha256", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(validation.AssertionId ?? "unknown")))),
                ct: ct);

            AppendSessionCookie(http, secOpts, sessionService.IssueSessionToken(principal), sessionExpiry);
            var redirectTarget = IsSafeRelativePath(relayState) ? relayState : "/";
            return Results.Redirect(redirectTarget, permanent: false);
        }
        finally
        {
            SigningIn.TryRemove(person, out _);
        }
    }

    /// <summary>Anyone can send a form that is damaged or has thousands of fields.</summary>
    private static async Task<IFormCollection> ReadFormAsync(HttpContext http, CancellationToken ct)
    {
        try
        {
            return await http.Request.ReadFormAsync(ct);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            throw new BadHttpRequestException("The form could not be read.", ex);
        }
    }

    /// <summary>The identity provider sends a person here, so a browser gets a page with a way forward instead of JSON.</summary>
    private static IResult SignInRefused(HttpContext http, string reason)
    {
        if (!http.Request.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase))
        {
            return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SamlValidationFailed", reason));
        }

        var page = $"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="UTF-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <title>Sign-in refused - NineLives</title>
              <link rel="stylesheet" href="/styles.css">
            </head>
            <body>
              <main class="refused-page">
                <h1>Sign-in was refused</h1>
                <p>{WebUtility.HtmlEncode(reason)}</p>
                <p><a class="btn btn-primary" href="/saml/login">Sign In Again</a></p>
                <p class="cell-sub">If this keeps happening, send your administrator this reference: {WebUtility.HtmlEncode(http.TraceIdentifier)}</p>
              </main>
            </body>
            </html>
            """;
        return Results.Text(page, "text/html; charset=utf-8", statusCode: StatusCodes.Status401Unauthorized);
    }

    /// <summary>
    /// Ends the session of this browser, and those that the identity provider names. It often asks from a frame in its own
    /// page, and then the browser does not send the cookie of the session. Whoever knows the index of a session was
    /// there when it began, so the request needs no signature, which Entra ID does not add.
    /// </summary>
    private static async Task<IResult> HandleSamlSlo(
        HttpContext http,
        ISaml2ServiceProvider saml,
        IOptions<NineLivesSecurityOptions> securityOptions,
        IAuditAndCaseStore store,
        ISessionRevocationStore revocations,
        CancellationToken ct)
    {
        var principal = http.GetPrincipal();
        await EndSessionAsync(http, principal, securityOptions.Value, revocations, ct);

        if (principal is not null)
        {
            await store.AppendAuditAsync(
                actor: principal.Email,
                actorRole: principal.RoleNames,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "saml.slo.completed",
                resourceType: "Session",
                resourceId: principal.SessionId,
                outcome: "Success",
                detailsJson: "{}",
                ct: ct);
        }

        var isForm = HttpMethods.IsPost(http.Request.Method) && http.Request.HasFormContentType;
        var form = isForm ? await ReadFormAsync(http, ct) : null;
        string Parameter(string name) => (form is null ? http.Request.Query[name] : form[name]).ToString();
        if (saml.ReadLogoutRequest(Parameter("SAMLRequest"), isCompressed: !isForm) is not { } request)
        {
            return Results.Redirect("/", permanent: false);
        }

        foreach (var index in request.SessionIndexes.Distinct(StringComparer.Ordinal))
        {
            foreach (var (sessionId, expiresAtUtc) in await revocations.FindIdpSessionsAsync(index, ct))
            {
                if (!await revocations.RevokeSessionAsync(sessionId, expiresAtUtc, ct))
                {
                    // The identity provider can ask several times at once
                    continue;
                }

                await store.AppendAuditAsync(
                    actor: "identity-provider",
                    actorRole: "None",
                    authMethod: "SAML2",
                    sourceIp: http.GetClientIp(),
                    action: "saml.slo.completed",
                    resourceType: "Session",
                    resourceId: sessionId,
                    outcome: "Success",
                    detailsJson: "{}",
                    ct: ct);
            }
        }

        // Without a session that can be found, the identity provider must not tell the user that everything has ended
        var isDone = request.SessionIndexes.Count > 0 || principal is not null;
        return Results.Redirect(saml.CreateLogoutResponse(request.Id, Parameter("RelayState"), isDone) ?? "/", permanent: false);
    }
}

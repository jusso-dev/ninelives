using System.Security.Cryptography;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Security.Saml;

namespace NineLives.Security.Configuration;

/// <summary>
/// Startup configuration findings. Errors are unsafe enough that a production host must not start.
/// </summary>
public sealed record ConfigurationFindings(IReadOnlyList<string> Errors, IReadOnlyList<string> Warnings);

/// <summary>
/// Detects configurations that would silently run insecurely: published template values used as live secrets,
/// developer sign-in left enabled, or identity settings that grant more than intended.
/// Messages name the setting and never include its value.
/// </summary>
public static class StartupConfigurationValidator
{
    private const string PlaceholderMarker = "REPLACE_WITH";
    private const string TemplateTenant = "00000000-0000-0000-0000-000000000000";
    private const int MinimumSharedSecretLength = 24;
    private const int SessionKeyBytes = 32;

    // Published in docker-compose.dev.yml, so it protects nothing outside local development.
    private const string PublishedDevelopmentSessionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    // SHA-256 thumbprint of the certificate in docker-compose.dev.yml (kristophjunge/test-saml-idp); its private key is public on Docker Hub.
    private const string PublishedDevelopmentIdpCertSha256 =
        "DB1C43AEB9D612B3441CD45D1368C6C96787F9F750E977412185F456015A43A5";

    public static ConfigurationFindings Validate(
        NineLivesSecurityOptions security,
        Saml2Options saml,
        KasmOptions kasm,
        SentinelOptions sentinel,
        DefenderOptions defender,
        NotificationOptions? notifications = null,
        NekoOptions? neko = null)
    {
        var errors = new List<string>();
        var warnings = new List<string>();

        ValidateSecurity(security, errors, warnings);
        var (_, portWarnings) = Core.Services.SsrfGuard.NormalizeAdditionalPorts(security.AllowedOutboundWebPorts);
        warnings.AddRange(portWarnings);
        ValidateSaml(saml, security, errors, warnings);

        CheckSharedSecret("Sentinel:WebhookHmacSecret", sentinel.WebhookHmacSecret, errors, warnings);
        if (!sentinel.RequireWebhookTimestamp && !string.IsNullOrWhiteSpace(sentinel.WebhookHmacSecret))
        {
            warnings.Add("Sentinel:RequireWebhookTimestamp is false, so a captured webhook without a timestamp can be replayed indefinitely.");
        }

        if (kasm is { Enabled: true, DryRunMode: false } && (IsUnset(kasm.ApiKey) || IsUnset(kasm.ApiKeySecret)))
        {
            warnings.Add("Kasm:ApiKey and Kasm:ApiKeySecret are not set, so detonation chambers cannot be launched.");
        }

        if (kasm is { Enabled: true, DryRunMode: false } && kasm.BaseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            warnings.Add("Kasm:BaseUrl begins with http, so the API key of Kasm, which can start and end every session, is sent without encryption.");
        }

        if ((sentinel.Enabled || defender.Enabled) && !sentinel.UseManagedIdentity && (IsUnset(sentinel.TenantId) || IsUnset(sentinel.ClientId) || IsUnset(sentinel.ClientSecret)))
        {
            warnings.Add("Sentinel:TenantId, Sentinel:ClientId and Sentinel:ClientSecret are not all set, so Sentinel and Defender will refuse every request. Set them, or Sentinel:UseManagedIdentity.");
        }

        if (!string.IsNullOrWhiteSpace(notifications?.WebhookUrl))
        {
            if (notifications.Address is not { } address)
            {
                warnings.Add("Notifications:WebhookUrl is no https address, so no messages go to Teams.");
            }
            else if (address.Host.EndsWith(".webhook.office.com", StringComparison.OrdinalIgnoreCase) || address.Host.Equals("outlook.office.com", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add("Notifications:WebhookUrl is the address of an Office 365 connector. Microsoft has switched these off, so make a workflow in Teams and use its address.");
            }
        }

        if ((sentinel.Enabled || notifications?.Address is not null) && HostOfTemplate(sentinel.PublicPortalBaseUrl) is { } host)
        {
            warnings.Add($"Sentinel:PublicPortalBaseUrl still names the host of the template, {host}, so the links in Sentinel comments and in messages to Teams lead nowhere. In Docker Compose, NINELIVES_DOMAIN is enough.");
        }

        if (saml.Enabled && NonTemplateHost(saml.AssertionConsumerServiceUrl) is { } samlHost)
        {
            if (NonTemplateHost(sentinel.PublicPortalBaseUrl) is { } portalHost &&
                !string.Equals(portalHost, samlHost, StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"Sentinel:PublicPortalBaseUrl names '{portalHost}', while Saml2:AssertionConsumerServiceUrl names '{samlHost}'. Exported case reports, Teams messages, and Sentinel writebacks will link to '{portalHost}' until both match the server's current domain.");
            }

            if (NonTemplateHost(saml.SingleLogoutUrl) is { } sloHost &&
                !string.Equals(sloHost, samlHost, StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"Saml2:SingleLogoutUrl names '{sloHost}', while Saml2:AssertionConsumerServiceUrl names '{samlHost}'. Single logout from your identity provider will fail until both match the server's current domain.");
            }

            if (!kasm.Enabled && neko is { DryRunMode: false } &&
                NonTemplateHost(neko.PublicBaseUrl) is { } nekoHost &&
                !string.Equals(nekoHost, samlHost, StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add($"Neko:PublicBaseUrl names '{nekoHost}', while Saml2:AssertionConsumerServiceUrl names '{samlHost}'. Detonation chamber URLs will point to '{nekoHost}' until both match.");
            }
        }

        var destination = new[] { sentinel.DceEndpoint, sentinel.DcrImmutableId };
        if (sentinel.Enabled && (destination.Any(v => v.Contains("-xxxx", StringComparison.Ordinal) || v.EndsWith("-00000000000000000000000000000000", StringComparison.Ordinal)) || destination.Count(string.IsNullOrWhiteSpace) == 1))
        {
            warnings.Add("Sentinel:DceEndpoint and Sentinel:DcrImmutableId do not name a data collection rule, so the audit ledger does not arrive in Sentinel. Take both from the outputs of the template, or leave both empty.");
        }

        if ((sentinel.Enabled || defender.Enabled) && defender.ProtectedDomains.All(string.IsNullOrWhiteSpace))
        {
            warnings.Add("Defender:ProtectedDomains is empty, so your own domains can be published to Sentinel as threat indicators or blocked in Defender.");
        }

        return new ConfigurationFindings(errors, warnings);
    }

    private static void ValidateSecurity(NineLivesSecurityOptions security, List<string> errors, List<string> warnings)
    {
        if (security.SessionIdleMinutes is < -1 or > 1440)
        {
            errors.Add("Security:SessionIdleMinutes must be -1 (installation default), 0 (off), or 1 to 1440.");
        }
        if (security.EmergencyAccessEnabled && string.IsNullOrWhiteSpace(security.EmergencyAccount))
        {
            errors.Add("Set Security:EmergencyAccount before enabling emergency access.");
        }

        // Base64 decoding ignores whitespace, so compare without it.
        var sessionKey = string.Concat((security.SessionEncryptionKeyBase64 ?? string.Empty).Where(c => !char.IsWhiteSpace(c)));
        if (string.IsNullOrEmpty(sessionKey))
        {
            errors.Add("Security:SessionEncryptionKeyBase64 is not set. Generate one with 'openssl rand -base64 32'.");
        }
        else if (IsPlaceholder(sessionKey) || string.Equals(sessionKey, PublishedDevelopmentSessionKey, StringComparison.Ordinal))
        {
            errors.Add("Security:SessionEncryptionKeyBase64 is a published template value, so anyone can forge sessions. Generate one with 'openssl rand -base64 32'.");
        }
        else if (!IsKey(sessionKey))
        {
            errors.Add("Security:SessionEncryptionKeyBase64 is not a key of 32 bytes in Base64. Generate one with 'openssl rand -base64 32', not with '-hex'.");
        }

        if (security.EnableDevBootstrapAuth)
        {
            errors.Add("Security:EnableDevBootstrapAuth is true, which lets anyone sign in as PlatformAdmin without credentials.");
        }

        if (!security.RequireHttpsCookies)
        {
            warnings.Add("Security:RequireHttpsCookies is false, so session cookies can be sent over plain HTTP.");
            if (security.SessionCookieName.StartsWith("__Host-", StringComparison.Ordinal) || security.SessionCookieName.StartsWith("__Secure-", StringComparison.Ordinal))
            {
                warnings.Add($"Security:SessionCookieName is '{security.SessionCookieName}', but browsers accept that prefix only over HTTPS, so nobody stays signed in. Choose a name without it.");
            }
        }

        CheckSharedSecret("Security:MetricsToken", security.MetricsToken, errors, warnings);
        CheckSharedSecret("Security:BlockListToken", security.BlockListToken, errors, warnings);
        foreach (var apiKey in security.ApiKeys)
        {
            CheckSharedSecret($"Security:ApiKeys '{apiKey.Name}'", apiKey.Secret, errors, warnings);
            if (!string.IsNullOrWhiteSpace(apiKey.Secret))
            {
                warnings.AddRange(apiKey.Roles.Where(r => !IsRole(r)).Select(r => $"Security:ApiKeys '{apiKey.Name}' has the role '{r}', which does not exist, so the key cannot do what that role should allow. The roles are {string.Join(", ", NineLivesRoles.All)}."));
                var allowed = NineLivesRbacPolicy.ResolvePermissions(apiKey.RolesInForce);
                warnings.AddRange(apiKey.Permissions.Where(p => !allowed.Contains(p.Trim(), StringComparer.OrdinalIgnoreCase))
                    .Select(p => $"Security:ApiKeys '{apiKey.Name}' is limited to '{p}', which {(NineLivesPermissions.All.Contains(p.Trim(), StringComparer.OrdinalIgnoreCase) ? $"its role {string.Join(", ", apiKey.RolesInForce)} does not have" : "does not exist")}, so the key cannot do that."));
                if (apiKey.Permissions.Count > 0)
                {
                    var effective = apiKey.Permissions.Select(p => p.Trim()).Where(p => allowed.Contains(p, StringComparer.OrdinalIgnoreCase)).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    var defenderPerms = new[] { NineLivesPermissions.DefenderHunt, NineLivesPermissions.DefenderBlock }.Where(effective.Contains).ToList();
                    if (defenderPerms.Count > 0 && !effective.Contains(NineLivesPermissions.CasesRead))
                    {
                        warnings.Add($"Security:ApiKeys '{apiKey.Name}' has {string.Join(" and ", defenderPerms)} without '{NineLivesPermissions.CasesRead}', so Defender endpoints will return only the case outcome without exposure sightings, mailbox copies, or block results. Add '{NineLivesPermissions.CasesRead}' if the caller reads those fields.");
                    }
                }
            }
        }
    }

    private static bool IsKey(string base64) => Convert.TryFromBase64String(base64, new byte[base64.Length], out var length) && length == SessionKeyBytes;

    private static bool IsRole(string name) => NineLivesRoles.All.Contains(name.Trim(), StringComparer.OrdinalIgnoreCase);

    private static void ValidateSaml(
        Saml2Options saml,
        NineLivesSecurityOptions security,
        List<string> errors,
        List<string> warnings)
    {
        if (!saml.Enabled)
        {
            if (!security.EnableDevBootstrapAuth)
            {
                warnings.Add("Saml2:Enabled is false, so nobody can sign in to the console interactively.");
            }

            return;
        }

        var certificates = saml.IdpSigningCertificatesPem.Where(pem => !string.IsNullOrWhiteSpace(pem)).ToList();
        if (certificates.Any(IsPublishedDevelopmentIdpCert))
        {
            errors.Add("Saml2:IdpSigningCertificatesPem holds the published development test IdP certificate, whose private key is public, so anyone can forge a sign-in.");
        }
        if (string.IsNullOrWhiteSpace(saml.IdpSsoUrl) || saml.IdpSsoUrl.Contains(TemplateTenant, StringComparison.Ordinal) || certificates.Count == 0 || certificates.All(IsPlaceholder))
        {
            warnings.Add("Saml2:IdpSsoUrl or Saml2:IdpSigningCertificatesPem is not set, so SAML sign-in will be rejected.");
        }
        else if (string.IsNullOrWhiteSpace(saml.IdpEntityId))
        {
            warnings.Add("Saml2:IdpEntityId is not set, so the assertion issuer is not checked.");
        }

        warnings.AddRange(certificates.Where(c => !IsPlaceholder(c)).Select((c, i) => (Text: c, Number: i + 1)).Where(c => !IdpCertificates.CanRead(c.Text))
            .Select(c => $"Certificate {c.Number} in Saml2:IdpSigningCertificatesPem cannot be read, so nobody whom the identity provider signs in with it gets in. Write the whole PEM file in one line, with \\n for each line break."));

        // Entra ID sends its answer there, so with the address of the template it never arrives
        if (HostOfTemplate(saml.AssertionConsumerServiceUrl) is { } host)
        {
            warnings.Add($"Saml2:AssertionConsumerServiceUrl still names the host of the template, {host}. Set it, Saml2:EntityId and Saml2:SingleLogoutUrl to the address of this server, or nobody can sign in. In Docker Compose, NINELIVES_DOMAIN is enough.");
        }

        warnings.AddRange(saml.GroupToRoleMap.Where(g => !string.IsNullOrWhiteSpace(g.Value) && !IsRole(g.Value))
            .Select(g => $"Saml2:GroupToRoleMap gives the group {g.Key} the role '{g.Value}', which does not exist, so its members get no role. The roles are {string.Join(", ", NineLivesRoles.All)}."));

        if (IdpCertificates.LastExpiryUtc(certificates) is { } expiry && expiry < DateTimeOffset.UtcNow.AddDays(30))
        {
            warnings.Add($"The certificate in Saml2:IdpSigningCertificatesPem ends on {expiry:yyyy-MM-dd}. Add the next one before the identity provider uses it, or nobody can sign in.");
        }

        if (saml.AllowIdpInitiated)
        {
            warnings.Add("Saml2:AllowIdpInitiated is true, so sign-in responses are not tied to a request made by this service.");
        }

        if (!saml.RequireSameBrowser)
        {
            warnings.Add("Saml2:RequireSameBrowser is false, so a person can be signed in to an account that someone else chose.");
        }

        if (!saml.RequireMappedRole)
        {
            // An unknown role counts as SocViewer there
            var role = IsRole(saml.DefaultRole) ? saml.DefaultRole : NineLivesRoles.SocViewer;
            warnings.Add($"Saml2:RequireMappedRole is false, so everybody whom the identity provider signs in gets the role {role} (Saml2:DefaultRole) and can read every case.");
        }
    }

    private static void CheckSharedSecret(string setting, string? value, List<string> errors, List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        if (IsPlaceholder(value))
        {
            errors.Add($"{setting} still holds the published .env.example value. Set a random secret or leave it empty to disable it.");
        }
        else if (value.Trim().Length < MinimumSharedSecretLength)
        {
            warnings.Add($"{setting} is shorter than {MinimumSharedSecretLength} characters. Generate one with 'openssl rand -hex 32'.");
        }
    }

    private static string? HostOfTemplate(string address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) && (uri.Host.Equals("example.com", StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith(".example.com", StringComparison.OrdinalIgnoreCase) || uri.Host.Equals("ninelives.local", StringComparison.OrdinalIgnoreCase)) ? uri.Host : null;

    private static string? NonTemplateHost(string address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) &&
        !string.IsNullOrWhiteSpace(uri.Host) &&
        !uri.IsLoopback &&
        HostOfTemplate(address) is null
            ? uri.Host
            : null;

    private static bool IsUnset(string? value) => string.IsNullOrWhiteSpace(value) || IsPlaceholder(value) || (Guid.TryParse(value, out var id) && id == Guid.Empty);

    private static bool IsPlaceholder(string value) => value.Contains(PlaceholderMarker, StringComparison.OrdinalIgnoreCase);

    private static bool IsPublishedDevelopmentIdpCert(string pem)
    {
        try
        {
            using var certificate = IdpCertificates.Read(pem);
            return string.Equals(
                certificate.GetCertHashString(HashAlgorithmName.SHA256),
                PublishedDevelopmentIdpCertSha256,
                StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (IdpCertificates.IsUnreadable(ex))
        {
            return false;
        }
    }
}

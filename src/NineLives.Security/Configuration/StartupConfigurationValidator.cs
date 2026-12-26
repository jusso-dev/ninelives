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
    private const int MinimumSharedSecretLength = 24;

    // Published in docker-compose.dev.yml, so it protects nothing outside local development.
    private const string PublishedDevelopmentSessionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    public static ConfigurationFindings Validate(
        NineLivesSecurityOptions security,
        Saml2Options saml,
        KasmOptions kasm,
        SentinelOptions sentinel,
        DefenderOptions defender)
    {
        var errors = new List<string>();
        var warnings = new List<string>();

        ValidateSecurity(security, errors, warnings);
        ValidateSaml(saml, security, warnings);

        CheckSharedSecret("Sentinel:WebhookHmacSecret", sentinel.WebhookHmacSecret, errors, warnings);
        if (!sentinel.RequireWebhookTimestamp && !string.IsNullOrWhiteSpace(sentinel.WebhookHmacSecret))
        {
            warnings.Add("Sentinel:RequireWebhookTimestamp is false, so a captured webhook without a timestamp can be replayed indefinitely.");
        }

        if (kasm is { Enabled: true, DryRunMode: false } && (IsUnset(kasm.ApiKey) || IsUnset(kasm.ApiKeySecret)))
        {
            warnings.Add("Kasm:ApiKey and Kasm:ApiKeySecret are not set, so detonation chambers cannot be launched.");
        }

        if ((sentinel.Enabled || defender.Enabled) && !sentinel.UseManagedIdentity && (IsUnset(sentinel.TenantId) || IsUnset(sentinel.ClientId) || IsUnset(sentinel.ClientSecret)))
        {
            warnings.Add("Sentinel:TenantId, Sentinel:ClientId and Sentinel:ClientSecret are not all set, so Sentinel and Defender will refuse every request. Set them, or Sentinel:UseManagedIdentity.");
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

        foreach (var apiKey in security.ApiKeys)
        {
            CheckSharedSecret($"Security:ApiKeys '{apiKey.Name}'", apiKey.Secret, errors, warnings);
        }
    }

    private static void ValidateSaml(
        Saml2Options saml,
        NineLivesSecurityOptions security,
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
        if (string.IsNullOrWhiteSpace(saml.IdpSsoUrl) || certificates.Count == 0 || certificates.All(IsPlaceholder))
        {
            warnings.Add("Saml2:IdpSsoUrl or Saml2:IdpSigningCertificatesPem is not set, so SAML sign-in will be rejected.");
        }
        else if (string.IsNullOrWhiteSpace(saml.IdpEntityId))
        {
            warnings.Add("Saml2:IdpEntityId is not set, so the assertion issuer is not checked.");
        }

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

        if (!saml.RequireMappedRole &&
            !string.Equals(saml.DefaultRole, NineLivesRoles.SocViewer, StringComparison.OrdinalIgnoreCase))
        {
            warnings.Add($"Saml2:RequireMappedRole is false and Saml2:DefaultRole is '{saml.DefaultRole}', so every user of the identity provider gets that role.");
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

    private static bool IsUnset(string? value) => string.IsNullOrWhiteSpace(value) || IsPlaceholder(value) || (Guid.TryParse(value, out var id) && id == Guid.Empty);

    private static bool IsPlaceholder(string value) => value.Contains(PlaceholderMarker, StringComparison.OrdinalIgnoreCase);
}

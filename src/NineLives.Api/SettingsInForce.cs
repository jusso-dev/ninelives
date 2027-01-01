using NineLives.Api.Endpoints;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;

namespace NineLives.Api;

/// <summary>All settings at once, for the pages that describe the service as a whole.</summary>
public sealed class SettingsInForce(
    IOptions<NineLivesSecurityOptions> security,
    IOptions<Saml2Options> saml,
    IOptions<SentinelOptions> sentinel,
    IOptions<DefenderOptions> defender,
    IOptions<KasmOptions> kasm,
    IOptions<NekoOptions> neko,
    IOptions<CyberbroOptions> cyberbro,
    IOptions<NotificationOptions> notifications,
    IOptions<StorageOptions> storage)
{
    public NineLivesSecurityOptions Security => security.Value;
    public Saml2Options Saml => saml.Value;
    public SentinelOptions Sentinel => sentinel.Value;
    public DefenderOptions Defender => defender.Value;
    public KasmOptions Kasm => kasm.Value;
    public NekoOptions Neko => neko.Value;
    public CyberbroOptions Cyberbro => cyberbro.Value;
    public NotificationOptions Notifications => notifications.Value;
    public StorageOptions Storage => storage.Value;

    /// <summary>
    /// Who gets which role, and what is kept for how long. Whoever changes a setting does that outside NineLives, so the ledger
    /// can only say what was in force from this start on. No secrets.
    /// </summary>
    public Dictionary<string, string> DescribeForLedger()
    {
        static string Describe(ScopedApiKeyConfig key) => $"{key.Name} ({string.Join(", ", key.RolesInForce)}{(key.Permissions.Count > 0 ? $", only {string.Join(", ", key.Permissions)}" : string.Empty)})";
        return new()
        {
            ["version"] = BuildInfo.Version,
            ["sessionMinutes"] = Security.SessionLifetime([]).TotalMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["sessionIdleMinutes"] = Security.SessionIdleMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["emergencyAccess"] = Security.EmergencyAccessEnabled ? "enabled" : "disabled",
            ["commit"] = BuildInfo.Commit,
            ["isNativeAot"] = NineLivesEndpoints.IsNativeAot ? "true" : "false",
            ["runtime"] = Environment.Version.ToString(),
            ["groupsWithRole"] = string.Join(", ", Saml.GroupToRoleMap.OrderBy(g => g.Key, StringComparer.Ordinal).Select(g => $"{g.Key} = {g.Value}")),
            ["withoutARole"] = Saml.RequireMappedRole ? "refused" : Saml.DefaultRole,
            ["apiKeys"] = string.Join("; ", Security.ApiKeys.Where(k => !string.IsNullOrWhiteSpace(k.Secret)).Select(Describe)),
            ["closedCasesAreDeletedAfterDays"] = Storage.DeleteClosedCasesAfterDays > 0 ? Storage.DeleteClosedCasesAfterDays.ToString(System.Globalization.CultureInfo.InvariantCulture) : "never",
            ["signInWithoutPassword"] = Security.EnableDevBootstrapAuth ? "true" : "false"
        };
    }
}

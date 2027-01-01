using Microsoft.Extensions.Configuration;
using NineLives.Core.Configuration;

namespace NineLives.Api;

/// <summary>
/// Finds names in the configuration that mean nothing to NineLives. .NET ignores them, so somebody who mistypes the setting
/// that deletes old cases, or that protects the own domains, believes that it is in force.
/// </summary>
public static class UnknownSettings
{
    // A compiled program does not know the names of its own properties. A test compares this list with them.
    public static readonly IReadOnlyDictionary<string, string[]> Names = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
    {
        [NineLivesSecurityOptions.SectionName] =
        [
            "SessionEncryptionKeyBase64", "SessionCookieName", "ChamberCookieName", "SessionTtlMinutes", "AdminSessionTtlMinutes", "SessionIdleMinutes", "EmergencyAccount", "EmergencyAccessEnabled", "RequireHttpsCookies", "RequireAuthForMetrics", "MetricsToken", "BlockListToken", "TrustedProxyCidrs",
            "EnableDevBootstrapAuth", "ApiKeys", "RateLimitRequestsPerMinute", "MaxSampleSizeBytes", "AllowedOutboundWebPorts", "ExternalReportContact", "MutedReporters"
        ],
        [Saml2Options.SectionName] =
        [
            "Enabled", "EntityId", "AssertionConsumerServiceUrl", "SingleLogoutUrl", "IdpEntityId", "IdpSsoUrl", "IdpSloUrl", "IdpSigningCertificatesPem", "ClockSkewSeconds",
            "AuthnRequestTtlMinutes", "AllowIdpInitiated", "RequireSameBrowser", "RoleAttributeNames", "GroupToRoleMap", "RequireMappedRole", "AppRolePrefix", "DefaultRole"
        ],
        [NekoOptions.SectionName] =
        [
            "DockerApiBaseUrl", "NetworkName", "EgressProxyUrl", "FirefoxImage", "ChromiumImage", "TorImage", "PublicBaseUrl", "WebRtcNat1To1", "UdpPortPoolStart", "UdpPortPoolEnd",
            "UdpPortsPerChamber", "DefaultTtlMinutes", "MaxTtlMinutes", "QuarantineHoldHours", "MaxConcurrentChambers", "ContainerMemoryLimitBytes", "ContainerNanoCpus", "ContainerPidsLimit", "ShmSizeBytes", "DryRunMode", "AllowUnverifiedFirewall", "FirewallProbeTarget"
        ],
        [KasmOptions.SectionName] =
        [
            "Enabled", "BaseUrl", "PublicBaseUrl", "ApiKey", "ApiKeySecret", "DefaultUserId", "FirefoxImageId", "ChromiumImageId", "TorImageId", "EnableSharing", "PollReadyTimeoutSeconds",
            "PollIntervalMs", "DefaultTtlMinutes", "MaxTtlMinutes", "QuarantineHoldHours", "MaxConcurrentChambers", "DryRunMode"
        ],
        [CyberbroOptions.SectionName] = ["Enabled", "BaseUrl", "PollIntervalMs", "TimeoutSeconds", "DefaultEngines"],
        [SentinelOptions.SectionName] =
        [
            "Enabled", "WebhookHmacSecret", "RequireWebhookTimestamp", "TriageTimeoutSeconds", "TenantId", "ClientId", "ClientSecret", "UseManagedIdentity", "SubscriptionId",
            "ResourceGroupName", "WorkspaceName", "DcrImmutableId", "DceEndpoint", "AuditStreamName", "PublicPortalBaseUrl"
        ],
        [DefenderOptions.SectionName] = ["Enabled", "HuntLookbackDays", "IndicatorExpiryDays", "AllowEmailRemoval", "ProtectedDomains"],
        [NotificationOptions.SectionName] = ["WebhookUrl", "MinimumVerdict"],
        [StorageOptions.SectionName] = ["SqliteConnectionString", "AuditLogExportPath", "RetentionDays", "DeleteClosedCasesAfterDays"]
    };

    public static readonly IReadOnlyCollection<string> Lists = ["TrustedProxyCidrs", "ApiKeys", "AllowedOutboundWebPorts", "MutedReporters", "IdpSigningCertificatesPem", "RoleAttributeNames", "GroupToRoleMap", "DefaultEngines", "ProtectedDomains"];

    private static readonly string[] NamesOfApiKey = ["Name", "Secret", "Roles", "Permissions"];

    /// <summary>One sentence for each, without the value. The names are written as an environment variable has them.</summary>
    public static IEnumerable<string> Find(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        foreach (var section in configuration.GetChildren())
        {
            if (!Names.TryGetValue(section.Key, out var names))
            {
                // The environment has many variables of other programs, so only one that looks like a slip counts
                if (section.GetChildren().FirstOrDefault()?.Key is { } first && Closest(section.Key, Names.Keys) is { } meant && Names[meant].Contains(first, StringComparer.OrdinalIgnoreCase))
                {
                    yield return $"{section.Key}__{section.GetChildren().First().Key} has no effect, because NineLives has no settings called {section.Key}. Did you mean {meant}?";
                }

                continue;
            }

            foreach (var setting in section.GetChildren())
            {
                if (!names.Contains(setting.Key, StringComparer.OrdinalIgnoreCase))
                {
                    yield return Describe($"{section.Key}__", setting.Key, names);
                }
                else if (Lists.Contains(setting.Key, StringComparer.OrdinalIgnoreCase) && !string.IsNullOrEmpty(setting.Value) && !setting.GetChildren().Any())
                {
                    yield return $"{section.Key}__{setting.Key} has no effect, because it is a list. Write {section.Key}__{setting.Key}__{(setting.Key.Equals("GroupToRoleMap", StringComparison.OrdinalIgnoreCase) ? "GROUP" : "0")} instead.";
                }
                else if (setting.Key.Equals("ApiKeys", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (var key in setting.GetChildren())
                    {
                        var path = $"{section.Key}__{setting.Key}__{key.Key}";
                        if (!string.IsNullOrEmpty(key.Value))
                        {
                            yield return $"{path} has no effect. Write {path}__Name, {path}__Secret and {path}__Roles__0 instead.";
                        }

                        // Without a role of its own, a key gets that of the playbooks, and without a limit all of that. Both may be much more.
                        foreach (var list in new[] { "Roles", "Permissions" }.Where(l => !string.IsNullOrEmpty(key[l]) && !key.GetSection(l).GetChildren().Any()))
                        {
                            yield return $"{path}__{list} has no effect, because it is a list. Write {path}__{list}__0 instead.";
                        }
                    }

                    foreach (var (key, name) in setting.GetChildren().SelectMany(key => key.GetChildren().Select(name => (key.Key, name.Key))).Where(n => !NamesOfApiKey.Contains(n.Item2, StringComparer.OrdinalIgnoreCase)))
                    {
                        yield return Describe($"{section.Key}__{setting.Key}__{key}__", name, NamesOfApiKey);
                    }
                }
            }
        }
    }

    private static string Describe(string before, string name, IEnumerable<string> known) =>
        $"{before}{name} is not a setting of NineLives, so it has no effect.{(Closest(name, known) is { } meant ? $" Did you mean {before}{meant}?" : string.Empty)}";

    private static string? Closest(string name, IEnumerable<string> known)
    {
        var best = known.Select(k => (Name: k, Distance: Distance(name.ToUpperInvariant(), k.ToUpperInvariant()))).MinBy(k => k.Distance);
        return best.Distance <= Math.Max(2, name.Length / 4) && best.Distance < name.Length ? best.Name : null;
    }

    /// <summary>How many letters have to be added, removed or changed.</summary>
    private static int Distance(string a, string b)
    {
        var previous = Enumerable.Range(0, b.Length + 1).ToArray();
        for (var i = 1; i <= a.Length; i++)
        {
            var current = new int[b.Length + 1];
            current[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                current[j] = Math.Min(Math.Min(current[j - 1], previous[j]) + 1, previous[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
            }

            previous = current;
        }

        return previous[^1];
    }
}

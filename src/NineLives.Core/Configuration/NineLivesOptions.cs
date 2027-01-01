using NineLives.Core.Models;

namespace NineLives.Core.Configuration;

public sealed class NineLivesSecurityOptions
{
    public const string SectionName = "Security";

    /// <summary>
    /// Base64-encoded 32-byte (256-bit) master key for AES-256-GCM session &amp; chamber tokens.
    /// If empty in development, an ephemeral cryptographically random key is generated per boot.
    /// </summary>
    public string SessionEncryptionKeyBase64 { get; set; } = string.Empty;

    public string SessionCookieName { get; set; } = "__Host-ninelives_session";
    public string ChamberCookieName { get; set; } = "__Host-ninelives_chamber";
    // -1 selects the original defaults of this installation, determined before the first request.
    public int SessionTtlMinutes { get; set; } = -1;
    public int SessionIdleMinutes { get; set; } = -1;
    public string EmergencyAccount { get; set; } = string.Empty;
    public bool EmergencyAccessEnabled { get; set; }

    public bool IsEmergencyAccount(string person) => !string.IsNullOrWhiteSpace(EmergencyAccount) &&
        person.Trim().Equals(EmergencyAccount.Trim(), StringComparison.OrdinalIgnoreCase);

    public void ApplySessionDefaults(bool upgraded)
    {
        if (SessionTtlMinutes == -1) SessionTtlMinutes = upgraded ? 480 : 720;
        if (SessionIdleMinutes == -1) SessionIdleMinutes = upgraded ? 0 : 15;
        SessionIdleMinutes = Math.Clamp(SessionIdleMinutes, 0, 1440);
    }

    /// <summary>
    /// The same for a <c>PlatformAdmin</c>. Zero means no difference. A session keeps its roles until it ends, so with
    /// just-in-time administration this has to be as short as the activation.
    /// </summary>
    public int AdminSessionTtlMinutes { get; set; }

    public TimeSpan SessionLifetime(IEnumerable<string> roles)
    {
        const int shortest = 5;
        const int longest = 1440;
        var minutes = Math.Clamp(SessionTtlMinutes == -1 ? 720 : SessionTtlMinutes, shortest, longest);
        return TimeSpan.FromMinutes(AdminSessionTtlMinutes > 0 && roles.Contains("PlatformAdmin", StringComparer.OrdinalIgnoreCase) ? Math.Clamp(AdminSessionTtlMinutes, shortest, minutes) : minutes);
    }
    public bool RequireHttpsCookies { get; set; } = true;
    public bool RequireAuthForMetrics { get; set; } = true;

    /// <summary>Opens <c>/metrics</c> and nothing else, unlike an API key, which can read every case. Empty means that there is none.</summary>
    public string MetricsToken { get; set; } = string.Empty;

    /// <summary>
    /// Opens the block list and nothing else, for a firewall that fetches it: as a bearer token, or as the password of basic
    /// authentication with any name, because many firewalls know nothing else.
    /// </summary>
    public string BlockListToken { get; set; } = string.Empty;
    public List<string> TrustedProxyCidrs { get; set; } = ["127.0.0.1/32", "::1/128", "10.219.1.0/28"];

    /// <summary>
    /// Allows local developer bootstrap login (/api/v1/auth/dev-login). MUST remain false in production.
    /// </summary>
    public bool EnableDevBootstrapAuth { get; set; } = false;

    /// <summary>
    /// Scoped automation API keys (map of KeyName -> ApiKeyConfig).
    /// </summary>
    public List<ScopedApiKeyConfig> ApiKeys { get; set; } = [];

    public int RateLimitRequestsPerMinute { get; set; } = 120;

    private const long DefaultMaxSampleSizeBytes = 25 * 1024 * 1024;

    public long MaxSampleSizeBytes { get; set; } = DefaultMaxSampleSizeBytes;

    public long EffectiveMaxSampleSizeBytes => MaxSampleSizeBytes > 0 ? MaxSampleSizeBytes : DefaultMaxSampleSizeBytes;

    /// <summary>
    /// Additional public TCP web ports (beyond 80, 443, 8080, 8443) that link inspection and detonation chambers may open.
    /// Private/internal IP, loopback, link-local, metadata, and DNS rebinding blocks always remain enforced.
    /// </summary>
    public List<int> AllowedOutboundWebPorts { get; set; } = [];

    /// <summary>
    /// Optional team contact address or label (for example <c>soc@example.com</c>) shown on external HTML reports
    /// (<c>notes=false</c>) instead of the exporting analyst's personal work email. Empty falls back to the exporter.
    /// </summary>
    public string ExternalReportContact { get; set; } = string.Empty;

    /// <summary>
    /// Optional list of reporter email addresses temporarily muted during a compromised-mailbox report flood.
    /// Reports from these addresses are refused at ingestion (<c>400 ReporterMuted</c>) without affecting other staff.
    /// </summary>
    public List<string> MutedReporters { get; set; } = [];
}

public sealed class ScopedApiKeyConfig
{
    public string Name { get; set; } = string.Empty;
    public string Secret { get; set; } = string.Empty;
    public List<string> Roles { get; set; } = [];

    /// <summary>When there are any, the key can do these and nothing else that its role allows, such as only <c>artifacts:analyze</c>.</summary>
    public List<string> Permissions { get; set; } = [];

    /// <summary>A key without a role is one for a playbook.</summary>
    public IReadOnlyList<string> RolesInForce => Roles is { Count: > 0 } ? Roles : [NineLivesRoles.SoarAutomation];
}

public sealed class Saml2Options
{
    public const string SectionName = "Saml2";

    public bool Enabled { get; set; } = true;
    public string EntityId { get; set; } = "https://ninelives.local/saml/metadata";
    public string AssertionConsumerServiceUrl { get; set; } = "https://ninelives.local/saml/acs";
    public string SingleLogoutUrl { get; set; } = "https://ninelives.local/saml/slo";
    public string IdpEntityId { get; set; } = string.Empty;
    public string IdpSsoUrl { get; set; } = string.Empty;

    /// <summary>
    /// Where the identity provider signs people out. The console offers to go there after a sign-out, and sessions that
    /// the identity provider ends are confirmed there. Empty for one that only takes signed requests.
    /// </summary>
    public string IdpSloUrl { get; set; } = string.Empty;

    /// <summary>
    /// PEM-encoded X.509 certificate(s) pinned for verifying IdP XMLDSig signatures.
    /// </summary>
    public List<string> IdpSigningCertificatesPem { get; set; } = [];

    public int ClockSkewSeconds { get; set; } = 120;
    public int AuthnRequestTtlMinutes { get; set; } = 10;
    public bool AllowIdpInitiated { get; set; } = false;

    /// <summary>
    /// Accepts a sign-in response only in the browser that started the sign-in. Otherwise an attacker could complete a
    /// victim's sign-in with their own account and see what the victim enters. Not applied when cookies may travel over
    /// plain HTTP, because browsers only send the cookie this needs over HTTPS.
    /// </summary>
    public bool RequireSameBrowser { get; set; } = true;

    public List<string> RoleAttributeNames { get; set; } =
    [
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/role",
        "http://schemas.xmlsoap.org/claims/Group",
        "groups",
        "roles"
    ];

    /// <summary>
    /// Maps IdP group GUIDs or role names to NineLives RBAC roles.
    /// </summary>
    public Dictionary<string, string> GroupToRoleMap { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// When true, fail closed and reject SAML assertions whose user does not match any authorized
    /// GroupToRoleMap entry, AppRolePrefix role, or direct NineLives role claim.
    /// </summary>
    public bool RequireMappedRole { get; set; } = true;

    /// <summary>
    /// Prefix used for Microsoft Entra ID Enterprise Application App Roles (e.g., NineLives.DetonationOperator).
    /// </summary>
    public string AppRolePrefix { get; set; } = "NineLives.";

    public string DefaultRole { get; set; } = "SocViewer";
}

public sealed class NekoOptions
{
    public const string SectionName = "Neko";

    /// <summary>
    /// Hardened Docker socket proxy HTTP endpoint (e.g. http://docker-proxy:2375).
    /// Prefer socket-proxy over direct docker.sock mounts.
    /// </summary>
    public string DockerApiBaseUrl { get; set; } = "http://docker-proxy:2375";

    public string NetworkName { get; set; } = "ninelives_detonation_net";
    public string EgressProxyUrl { get; set; } = "http://egress-proxy:3128";
    public string FirefoxImage { get; set; } = "ghcr.io/m1k1o/neko/firefox:latest";
    public string ChromiumImage { get; set; } = "ghcr.io/m1k1o/neko/chromium:latest";
    public string TorImage { get; set; } = "ghcr.io/m1k1o/neko/tor-browser:latest";
    public string PublicBaseUrl { get; set; } = "https://ninelives.local/chambers";
    public string WebRtcNat1To1 { get; set; } = "127.0.0.1";
    public int UdpPortPoolStart { get; set; } = 52000;
    public int UdpPortPoolEnd { get; set; } = 52199;
    public int UdpPortsPerChamber { get; set; } = 10;
    public int DefaultTtlMinutes { get; set; } = 15;
    public int MaxTtlMinutes { get; set; } = 60;

    /// <summary>
    /// How long a quarantined chamber is kept, whatever was left of its time. It holds evidence and takes a place.
    /// Zero ends it when its own time is over.
    /// </summary>
    public int QuarantineHoldHours { get; set; } = 24;
    public int MaxConcurrentChambers { get; set; } = 10;
    public long ContainerMemoryLimitBytes { get; set; } = 2L * 1024 * 1024 * 1024; // 2 GiB
    public long ContainerNanoCpus { get; set; } = 2_000_000_000; // 2 vCPU
    public long ContainerPidsLimit { get; set; } = 512;
    public long ShmSizeBytes { get; set; } = 2L * 1024 * 1024 * 1024; // 2 GiB
    public bool DryRunMode { get; set; } = false;

    /// <summary>
    /// Allows launching legacy Neko chambers even when the start-up/on-demand host firewall probe could not confirm that
    /// the INPUT and DOCKER-USER iptables rules are in place. Keep false in production so operators cannot open dangerous
    /// links in an unfirewalled chamber.
    /// </summary>
    public bool AllowUnverifiedFirewall { get; set; } = false;

    /// <summary>
    /// Optional <c>ip:port</c> or <c>host:port</c> reachable from the NineLives host itself (for air-gapped or
    /// perimeter-firewalled environments where <c>1.1.1.1:443</c> and <c>8.8.8.8:443</c> are blocked upstream), such as
    /// a corporate DNS server, router, or outbound proxy. NineLives verifies the host can reach it and that Neko chambers
    /// on <see cref="NetworkName"/> cannot, proving host egress filtering is active.
    /// </summary>
    public string FirewallProbeTarget { get; set; } = string.Empty;
}

public sealed class KasmOptions
{
    public const string SectionName = "Kasm";

    /// <summary>
    /// Enables Kasm Workspaces Community Edition as the primary detonation chamber orchestrator.
    /// Set to false only if reverting to the legacy Docker/m1k1o/neko orchestrator.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Base URL for the Kasm Workspaces server Developer API (e.g. https://kasm.internal:443).
    /// </summary>
    public string BaseUrl { get; set; } = "https://kasm:443";

    /// <summary>
    /// Browser-reachable Kasm Workspaces URL prefixed to relative `kasm_url` session paths
    /// returned by `/api/public/request_kasm` (defaults to BaseUrl when omitted).
    /// </summary>
    public string PublicBaseUrl { get; set; } = "https://kasm.ninelives.local";

    /// <summary>
    /// Kasm Developer API key generated under Settings -> Developers -> Add API Key.
    /// </summary>
    public string ApiKey { get; set; } = string.Empty;

    /// <summary>
    /// Kasm Developer API secret paired with ApiKey.
    /// </summary>
    public string ApiKeySecret { get; set; } = string.Empty;

    /// <summary>
    /// Optional Kasm User UUID. When empty, Kasm CE automatically provisions an isolated anonymous session user.
    /// </summary>
    public string DefaultUserId { get; set; } = string.Empty;

    /// <summary>
    /// Optional explicit Kasm Workspace image UUIDs. When empty, NineLives auto-discovers matching
    /// enabled browser images via POST /api/public/get_images.
    /// </summary>
    public string FirefoxImageId { get; set; } = string.Empty;
    public string ChromiumImageId { get; set; } = string.Empty;
    public string TorImageId { get; set; } = string.Empty;

    public bool EnableSharing { get; set; } = false;
    public int PollReadyTimeoutSeconds { get; set; } = 60;
    public int PollIntervalMs { get; set; } = 1000;
    public int DefaultTtlMinutes { get; set; } = 15;
    public int MaxTtlMinutes { get; set; } = 60;

    /// <summary>
    /// How long a quarantined chamber is kept, whatever was left of its time. It holds evidence and takes a place.
    /// Zero ends it when its own time is over.
    /// </summary>
    public int QuarantineHoldHours { get; set; } = 24;

    /// <summary>
    /// Maximum active sessions (defaults to 5 to align with Kasm Community Edition's concurrent session limit).
    /// </summary>
    public int MaxConcurrentChambers { get; set; } = 5;

    /// <summary>
    /// Simulates Kasm CE sessions locally without calling a live Kasm server (for CI / unit / E2E tests).
    /// </summary>
    public bool DryRunMode { get; set; } = false;
}

public sealed class CyberbroOptions
{
    public const string SectionName = "Cyberbro";

    public bool Enabled { get; set; } = true;
    public string BaseUrl { get; set; } = "http://cyberbro:5000";
    public int PollIntervalMs { get; set; } = 1000;
    public int TimeoutSeconds { get; set; } = 45;
    public List<string> DefaultEngines { get; set; } =
    [
        "reverse_dns",
        "rdap_whois",
        "ipquery",
        "threatfox",
        "virustotal",
        "abuseipdb",
        "google_safe_browsing",
        "mde"
    ];
}

public sealed class SentinelOptions
{
    public const string SectionName = "Sentinel";

    public bool Enabled { get; set; } = false;
    public string WebhookHmacSecret { get; set; } = string.Empty;

    /// <summary>
    /// Requires X-NineLives-Timestamp on HMAC-signed webhooks. A signature without a timestamp never expires
    /// and cannot be tracked by the replay cache, so only disable this for a legacy sender on a trusted network.
    /// </summary>
    public bool RequireWebhookTimestamp { get; set; } = true;

    /// <summary>
    /// How long automated triage of an incident may take. Checks that have not finished by then are reported as unfinished.
    /// Logic Apps stops waiting after two minutes.
    /// </summary>
    public int TriageTimeoutSeconds { get; set; } = 75;

    public string TenantId { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;
    public bool UseManagedIdentity { get; set; } = false;
    public string SubscriptionId { get; set; } = string.Empty;
    public string ResourceGroupName { get; set; } = string.Empty;
    public string WorkspaceName { get; set; } = string.Empty;
    public string DcrImmutableId { get; set; } = string.Empty;
    public string DceEndpoint { get; set; } = string.Empty;
    public string AuditStreamName { get; set; } = "Custom-NineLivesAudit_CL";
    public string PublicPortalBaseUrl { get; set; } = "https://ninelives.local";
}

/// <summary>Messages to a channel of Microsoft Teams about cases that nobody has seen yet.</summary>
public sealed class NotificationOptions
{
    public const string SectionName = "Notifications";

    /// <summary>
    /// The address that the app Workflows gives for "When a Teams webhook request is received". Whoever knows it can write to
    /// the channel, so it is a secret. Empty for no messages.
    /// </summary>
    public string WebhookUrl { get; set; } = string.Empty;

    /// <summary>From which verdict on. Suspicious includes Malicious.</summary>
    public ThreatVerdict MinimumVerdict { get; set; } = ThreatVerdict.Malicious;

    /// <summary>Null when it is not set or no address that NineLives would send something to.</summary>
    public Uri? Address => Uri.TryCreate(WebhookUrl?.Trim(), UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps ? uri : null;
}

/// <summary>
/// Microsoft Defender XDR integration. Uses the managed identity or app registration from <see cref="SentinelOptions"/>.
/// </summary>
public sealed class DefenderOptions
{
    public const string SectionName = "Defender";

    /// <summary>
    /// Enables hunting (Graph ThreatHunting.Read.All) and indicator blocking (WindowsDefenderATP Ti.ReadWrite.All).
    /// </summary>
    public bool Enabled { get; set; } = false;

    /// <summary>How far back to search tenant telemetry. Advanced hunting retains 30 days.</summary>
    public int HuntLookbackDays { get; set; } = 30;

    /// <summary>Block indicators expire after this many days, so a mistaken block does not last forever.</summary>
    public int IndicatorExpiryDays { get; set; } = 30;

    /// <summary>
    /// Lets a PlatformAdmin have the copies of a malicious email taken out of the mailboxes, and put back. Needs the Graph
    /// permission SecurityAnalyzedMessage.ReadWrite.All, which also allows to delete emails for good. NineLives never does that.
    /// </summary>
    public bool AllowEmailRemoval { get; set; } = false;

    /// <summary>
    /// Your own domains, never blocked in addition to the built-in list of shared platforms such as microsoft.com.
    /// </summary>
    public List<string> ProtectedDomains { get; set; } = [];
}

public sealed class StorageOptions
{
    public const string SectionName = "Storage";

    public string SqliteConnectionString { get; set; } = "Data Source=/data/ninelives.db;Cache=Shared";
    public string AuditLogExportPath { get; set; } = "/data/audit.jsonl";

    /// <summary>
    /// Has no effect. It is in many configurations, so it must not start to delete anything either.
    /// </summary>
    public int RetentionDays { get; set; } = 90;

    /// <summary>
    /// Deletes a closed case this many days after its last change. Zero keeps every case. The ledger is always kept, because
    /// its entries prove each other.
    /// </summary>
    public int DeleteClosedCasesAfterDays { get; set; }
}

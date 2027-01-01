# Settings

::: warning Production startup checks
With `ASPNETCORE_ENVIRONMENT=Production`, NineLives logs the reason and refuses to start when the session key is missing or uses the development value, when a credential that grants access to NineLives (session key, API key, webhook secret, metrics token, block-list token) still holds a published template value, when `Saml2__IdpSigningCertificatesPem` uses the published development test IdP certificate, or when `EnableDevBootstrapAuth` is `true`. Risky but valid settings, such as an elevated `DefaultRole` for unmapped users, are logged as warnings.
:::

NineLives binds strongly typed configuration sections defined in `NineLivesOptions.cs` using standard ASP.NET Core double-underscore (`Section__Key`) environment variables or `appsettings.json`.

In the Compose stack, `.env` has the settings that most need, under the names of [`.env.example`](https://github.com/jusso-dev/ninelives/blob/main/.env.example). Compose hands over only those, so a line such as `Kasm__PollIntervalMs=500` in `.env` does nothing. Put every other setting, and further entries of a list, into `docker-compose.override.yml`:

```yaml
services:
  ninelives-api:
    environment:
      Kasm__PollIntervalMs: 500
      Defender__ProtectedDomains__1: example.org
```

## `Security` (`NineLivesSecurityOptions`)

| Config Key (`Security__*`) | Default | Description |
| :--- | :--- | :--- |
| `SessionEncryptionKeyBase64` | *(ephemeral in dev)* | **Required in production.** Base64-encoded 32-byte (256-bit) master key for AES-256-GCM session & chamber tokens (`openssl rand -base64 32`). |
| `SessionCookieName` | `__Host-ninelives_session` | Encrypted session cookie name. `__Host-` enforces `Secure`, `Path=/`, and host-only scope. |
| `ChamberCookieName` | `__Host-ninelives_chamber` | Encrypted short-lived chamber access cookie issued during `/token` and `/authorize`. |
| `SessionTtlMinutes` | `-1` | Installation default of 720 minutes for new databases or 480 for upgrades. Other values clamp to 5–1440. Compose uses `SECURITY_SESSION_TTL_MINUTES`. |
| `SessionIdleMinutes` | `-1` | Installation default of 15 minutes for new databases or off for upgrades. Set 1–1440 minutes or 0 to disable. Compose uses `SECURITY_SESSION_IDLE_MINUTES`. |
| `EmergencyAccount` | Empty | Single exact address matched against signed NameID and all recognised email and UPN values without regard to case. Grants no roles. Compose uses `SECURITY_EMERGENCY_ACCOUNT`. |
| `EmergencyAccessEnabled` | `false` | Permit the named identity through normal SAML only. Set its name first. Compose uses `SECURITY_EMERGENCY_ACCESS_ENABLED`. See [emergency access](/roles/platform-admin#emergency-access). |
| `AdminSessionTtlMinutes` | `0` | The same for a `PlatformAdmin`, at most as long as `SessionTtlMinutes`. `0` means no difference. Compose uses `SECURITY_ADMIN_SESSION_TTL_MINUTES`. Use a limit no longer than the privileged activation. |
| `RequireHttpsCookies` | `true` | Marks session and chamber cookies `Secure`. Set `false` only on local `http://localhost`. |
| `RequireAuthForMetrics` | `true` | `/metrics` requires `audit:read` authentication (`TM-06`). Set it to `false` only when nobody but the monitoring can reach the port. |
| `MetricsToken` | `""` | Opens `/metrics` and nothing else, as `Authorization: Bearer <token>`. An API key with `audit:read` works too, but it can also read every case. |
| `BlockListToken` | `""` | Opens [`/api/v1/block-list`](/integrations/own-tools#a-list-for-the-firewall) and nothing else, as `Authorization: Bearer <token>`, or as the password of basic authentication with any name. |
| `TrustedProxyCidrs` | `["127.0.0.1/32", "::1/128", "10.219.1.0/28"]` | Reverse-proxy CIDRs permitted to supply `X-Forwarded-For` / `X-Real-IP` (`TM-07`). A list of your own replaces this one. In Compose, `TRUSTED_PROXY` in `.env` [adds the network of a gateway](/architecture/overview#behind-a-gateway-or-load-balancer), here and in Caddy. |
| `EnableDevBootstrapAuth` | `false` | Enables `/api/v1/auth/dev-login` and the Dev Bootstrap UI panel. **MUST be `false` in production.** |
| `ApiKeys` | `[]` | Keys for scripts and playbooks: `{ Name, Secret, Roles: ["SoarAutomation"], Permissions: [] }`. With `Permissions`, a key can do only these of what its role allows. [How to add one](/getting-started/operations#a-second-api-key). |
| `RateLimitRequestsPerMinute` | `120` | Requests per minute for each API key, and for each address without a sign-in. A person who is signed in has three times as many, because each open tab of the console asks for new lists by itself. |
| `MaxSampleSizeBytes` | `26214400` (25 MiB) | Maximum file size accepted by `POST /api/v1/artifacts/analyze`. To raise it, also raise `max_size` in the Caddyfile to at least one and a half times this size, and give the container at least 60 times this size as memory. All other requests are limited to 8 MB, or 1 MB without credentials. |
| `AllowedOutboundWebPorts` | `[]` | Extra public TCP web ports (beyond `80`, `443`, `8080`, and `8443`) that link inspection and detonation chambers may open (set in `docker-compose.override.yml` under `ninelives-api.environment` as `Security__AllowedOutboundWebPorts__0: "8444"`). Private/internal IPs, DNS rebinding, and well-known non-web service ports (`22`, `25`, `2375`, `3306`, `6379`, `10250`, etc.) remain strictly blocked. See [Allowing an extra outbound web port](/getting-started/operations#allowing-an-extra-outbound-web-port). |
| `ExternalReportContact` | `""` | Optional team contact address or label (e.g. `soc@example.com`, mapped from `SECURITY_EXTERNAL_REPORT_CONTACT` in `.env`) shown on external HTML reports (`notes=false`) instead of individual analysts' and operators' personal work emails (`Exported`, `Created`, `Assigned to`, `Closed`, Defender action actors, and chamber operators). When empty, falls back to the individual staff sign-in addresses. Internal reports (`notes=true`) and the audit ledger always retain the exact analyst who performed each action. |
| `MutedReporters` | `[]` | Optional list of reporter email addresses temporarily muted during a compromised-mailbox report flood (set in `docker-compose.override.yml` as `Security__MutedReporters__0: "compromised@example.com"`). New reported-email uploads from these addresses are refused (`400 ReporterMuted`) without affecting other staff or shutting down the reporting mailbox. |

## `Saml2` (`Saml2Options`)

| Config Key (`Saml2__*`) | Default | Description |
| :--- | :--- | :--- |
| `Enabled` | `true` | Accepts SAML 2.0 sign-ins. When `false`, `/saml/login` and `/saml/acs` answer `503`. |
| `EntityId` | `https://ninelives.local/saml/metadata` | SAML SP Entity ID registered in Entra ID / IdP. |
| `AssertionConsumerServiceUrl` | `https://ninelives.local/saml/acs` | SAML ACS Reply URL. |
| `SingleLogoutUrl` | `https://ninelives.local/saml/slo` | SAML Single Logout URL. |
| `IdpEntityId` | `""` | Identity Provider Entity ID (e.g., `https://sts.windows.net/<TENANT-GUID>/`). |
| `IdpSsoUrl` | `""` | Identity Provider SSO Redirect URL. |
| `IdpSloUrl` | `""` | Where the identity provider signs people out. When it is set, the console offers after **Sign Out** to end that session, too. The requests are not signed, so leave it empty for a provider that insists on a signature. |
| `IdpSigningCertificatesPem__0` *(list)* | `[]` | One or more pinned X.509 PEM/Base64 IdP signing certificates (supports zero-downtime cert rotation). The published development test IdP certificate is refused in Production. |
| `ClockSkewSeconds` | `120` | Allowed clock skew when validating `NotBefore` / `NotOnOrAfter`. |
| `AuthnRequestTtlMinutes` | `10` | Expiry window for pending SP-initiated `InResponseTo` request IDs. |
| `AllowIdpInitiated` | `false` | Keep `false` in production to enforce SP-initiated `InResponseTo` correlation. |
| `RequireSameBrowser` | `true` | Accepts a sign-in response only in the browser that started the sign-in. Needs HTTPS, so it has no effect when `Security:RequireHttpsCookies` is `false`. |
| `RoleAttributeNames__0` *(list)* | 6 names | Attributes of the assertion that hold groups or roles. The names that Entra ID and most providers use are built in, and yours are added to them. |
| `RequireMappedRole` | `true` | Fail closed (`401`) if a SAML user matches zero `GroupToRoleMap`, `AppRolePrefix`, or direct role claims. |
| `AppRolePrefix` | `NineLives.` | Prefix stripped from Entra ID App Role claims (e.g., `NineLives.DetonationOperator`). |
| `DefaultRole` | `SocViewer` | Fallback role used only when `RequireMappedRole=false`. |
| `GroupToRoleMap__<GUID>` | `{}` | Maps Entra ID Security Group Object GUIDs or group names to NineLives RBAC roles. |

## `Kasm` (`KasmOptions` — Primary Detonation Provider)

| Config Key (`Kasm__*`) | Default | Description |
| :--- | :--- | :--- |
| `Enabled` | `true` | Uses Kasm Workspaces CE Developer API as the primary detonation chamber orchestrator. |
| `BaseUrl` | `https://kasm:443` | Internal HTTPS base URL for Kasm Developer API (`get_images`, `request_kasm`, `get_kasm_status`, `get_kasms`, `destroy_kasm`). |
| `PublicBaseUrl` | `https://kasm.ninelives.local` | Browser-reachable Kasm URL prefixed to relative `kasm_url` paths returned by `request_kasm`. |
| `ApiKey` / `ApiKeySecret` | `""` | Kasm Developer API credentials created under **Settings → Developers → Add API Key**. A new key [needs four permissions](/getting-started/quickstart#an-api-key-for-kasm). |
| `DefaultUserId` | `""` | Optional Kasm User UUID; when empty, Kasm CE provisions an isolated anonymous session user. NineLives always sends `persistent_profile_mode: "Disabled"` so cookies and downloads never carry over between investigations even when all sessions share one user ID. |
| `FirefoxImageId`, `ChromiumImageId`, `TorImageId` | `""` | Optional explicit Kasm Workspace image UUIDs; when empty, auto-discovered via `get_images`. |
| `EnableSharing` | `false` | Controls Kasm session sharing flag on `request_kasm`. |
| `PollReadyTimeoutSeconds` / `PollIntervalMs` | `60` / `1000` | How long a session may take until Kasm reports it as running, up to 180 seconds. One that takes longer is ended, and the launch fails. |
| `DefaultTtlMinutes` / `MaxTtlMinutes` | `15` / `60` | Default and maximum session TTL before `ChamberReaperService` destroys the chamber. |
| `QuarantineHoldHours` | `24` | How long a quarantined session is kept as evidence, whatever was left of its time. `0` ends it when its own time is over. Kasm's own limits for a session still apply. |
| `MaxConcurrentChambers` | `5` | Maximum concurrent active/quarantined sessions (aligned with Kasm CE 5-session limit). |
| `DryRunMode` | `false` | Simulates Kasm CE sessions without calling a live Kasm server (CI/E2E testing). |

## `Neko` (`NekoOptions` — Optional Legacy Fallback)

New chambers use it only when `Kasm__Enabled=false`. Chambers that are already running stay with the product that started them, so leave the settings of both in place until they are gone:
- `DockerApiBaseUrl` (`http://docker-proxy:2375`), `NetworkName` (`ninelives_detonation_net`), `EgressProxyUrl` (`http://egress-proxy:3128`), and `DETONATION_NET_CIDR` (`10.219.3.0/26` on Caddy, refusing every request from the chamber subnet with `403`)
- `FirefoxImage`, `ChromiumImage`, `TorImage` (`ghcr.io/m1k1o/neko/*`)
- `PublicBaseUrl` (`https://ninelives.local/chambers`), `WebRtcNat1To1` (`127.0.0.1`, the address that browsers use for the video), `DefaultTtlMinutes` (`15`), `MaxTtlMinutes` (`60`), `QuarantineHoldHours` (`24`)
- `UdpPortPoolStart` (`52000`), `UdpPortPoolEnd` (`52199`), `UdpPortsPerChamber` (`10`)
- Hard resource caps: `ContainerMemoryLimitBytes` (2 GiB), `ContainerNanoCpus` (2 vCPU), `ContainerPidsLimit` (512), `ShmSizeBytes` (2 GiB), `MaxConcurrentChambers` (`10`), `DryRunMode` (`false`), `AllowUnverifiedFirewall` (`false` — keep `false` in production so NineLives refuses Neko chamber launches until host `INPUT`/`DOCKER-USER` firewall rules pass the probe), `FirewallProbeTarget` (empty by default — optional `ip:port` or `host:port` reachable from the NineLives host for air-gapped or perimeter-firewalled environments where `1.1.1.1:443` and `8.8.8.8:443` are blocked upstream, so NineLives can prove chambers cannot reach internal networks).

## `Cyberbro` (`CyberbroOptions`)

| Config Key (`Cyberbro__*`) | Default | Description |
| :--- | :--- | :--- |
| `Enabled` | `true` | Enables Cyberbro CTI enrichment and the RBAC-gated `/cyberbro` live workbench proxy. |
| `BaseUrl` | `http://cyberbro:5000` | Cyberbro on `ninelives_internal_net`, which only NineLives and Cyberbro join. |
| `PollIntervalMs` / `TimeoutSeconds` | `1000` / `45` | Analysis polling cadence and request timeout. |
| `DefaultEngines` | 8 engines | `reverse_dns`, `rdap_whois`, `ipquery`, `threatfox`, `virustotal`, `abuseipdb`, `google_safe_browsing`, `mde`. A list of your own replaces this one, so an engine that you leave out gets no indicators. An empty list asks none. |

Five of the engines need a key of their own, and find nothing without one. NineLives never sees these keys: Compose gives them from `.env` to Cyberbro only.

| Engine | In `.env` | Where it comes from |
| :--- | :--- | :--- |
| `virustotal` | `CYBERBRO_VIRUSTOTAL_API_KEY` | An account at VirusTotal. The free key is not for commercial use. |
| `abuseipdb` | `CYBERBRO_ABUSEIPDB_API_KEY` | An account at AbuseIPDB |
| `google_safe_browsing` | `CYBERBRO_GOOGLE_SAFE_BROWSING_API_KEY` | A Google Cloud project with the Safe Browsing API |
| `threatfox` | `CYBERBRO_THREATFOX_API_KEY` | An Auth-Key from abuse.ch |
| `mde` | `CYBERBRO_MDE_TENANT_ID`, `CYBERBRO_MDE_CLIENT_ID`, `CYBERBRO_MDE_CLIENT_SECRET` | An app registration in Entra ID with the application permissions `File.Read.All`, `Ip.Read.All` and `Url.Read.All` of `WindowsDefenderATP`. Create one for Cyberbro alone: the identity of NineLives can block and write to Sentinel, which Cyberbro must not be able to do. |

All engines except `mde` ask a service outside your organisation, which then knows the indicator. `virustotal` and `threatfox` do so even without a key, so leave an engine out of `DefaultEngines` if its service must not see what you investigate. See [Defender XDR](/integrations/defender#_1-grant-permissions) for commands that grant the permissions.

## `Sentinel` (`SentinelOptions`), `Defender`, `Notifications` & `Storage` (`StorageOptions`)

| Config Key | Default | Description |
| :--- | :--- | :--- |
| `Sentinel__Enabled` | `false` | Enables outbound Sentinel Incident Comments, STIX 2.1 TI upload, and DCR audit shipping. |
| `Sentinel__WebhookHmacSecret` | `""` | Shared secret for HMAC-SHA256 inbound webhook verification (`TM-05`). |
| `Sentinel__RequireWebhookTimestamp` | `true` | Rejects signed webhooks without `X-NineLives-Timestamp`, which could otherwise be replayed indefinitely. |
| `Sentinel__TriageTimeoutSeconds` | `75` | Time limit for the automated checks of one incident, and for opening the links of an upload or a new case (clamped `1–600`). Checks still running are reported as unfinished. Logic Apps stops waiting after two minutes. |
| `Sentinel__TenantId`, `Sentinel__ClientId`, `Sentinel__ClientSecret` | `""` | Microsoft Entra ID app registration credentials for Sentinel and Defender (used when `Sentinel__UseManagedIdentity=false`). |
| `Sentinel__UseManagedIdentity` | `false` | Uses the managed identity of the machine instead of `TenantId` and `ClientSecret`. Leave `ClientId` empty for the system-assigned one, or set it to that of a user-assigned identity. |
| `Sentinel__SubscriptionId`, `ResourceGroupName`, `WorkspaceName` | `""` | Target Microsoft Sentinel workspace coordinates. |
| `Sentinel__DcrImmutableId`, `DceEndpoint`, `AuditStreamName` | `Custom-NineLivesAudit_CL` | Azure Monitor Logs Ingestion API target. When set, every audit entry is shipped continuously. |
| `Sentinel__PublicPortalBaseUrl` | `https://ninelives.local` | Deep-link base URL included in Sentinel Incident Comments. |
| `Defender__Enabled` | `false` | Enables [Defender XDR](/integrations/defender) hunting and blocking with the Sentinel identity. |
| `Defender__HuntLookbackDays` | `30` | How far back to search (clamped `1–30`, the advanced hunting retention period). |
| `Defender__IndicatorExpiryDays` | `30` | Days until a block expires (clamped `1–365`). |
| `Defender__AllowEmailRemoval` | `false` | Lets a `PlatformAdmin` have [copies of an email removed](/integrations/defender#_5-remove-the-copies) from the mailboxes, and put back. |
| `Defender__ProtectedDomains__0` *(list)* | `[]` | Your own domains. They and their subdomains are never blocked in Defender, published to Sentinel or exported as STIX, even when Defender is disabled. The analysis also uses them to tell your own file and Remote Desktop servers from those of an attacker, and to notice senders and sites that imitate your name, such as `contosso.com` or `contoso-login.com`. |
| `Notifications__WebhookUrl` | `""` | Address of a workflow that writes [messages about dangerous cases](/integrations/teams) to a channel of Teams. It is a secret and must begin with `https`. Empty for no messages. |
| `Notifications__MinimumVerdict` | `Malicious` | `Malicious`, or `Suspicious` for both. |
| `Storage__SqliteConnectionString` | `Data Source=/data/ninelives.db;Cache=Shared` | SQLite WAL store for cases, chambers, and hash-chained audit ledger. |
| `Storage__AuditLogExportPath` | `/data/audit.jsonl` | Optional local append-only JSONL copy of the ledger. Set it to an empty value to turn it off. |
| `Storage__DeleteClosedCasesAfterDays` | `0` | Deletes a closed case, with its evidence and its chambers, this many days after its last change. `0` keeps every case. See [Deleting old cases](/getting-started/operations#deleting-old-cases). |
| `Storage__RetentionDays` | `90` | Has no effect. |

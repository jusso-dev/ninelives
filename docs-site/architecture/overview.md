# System & Azure Hosting Architecture

NineLives is delivered as a Docker Compose stack. It runs on a virtual machine in Azure or on a server of your own, with the same **six Zero-Trust boundaries (`TB-1` to `TB-6`)**:

1. **Microsoft Azure Enterprise Hosting** (AKS or a virtual machine, Entra ID, Front Door / App Gateway WAF, Private Link, Key Vault, Azure Firewall, Kasm Workspaces CE / Isolated Detonation Subnet, Sentinel, Logic Apps, DCE/DCR).
2. **Homelab / Self-Hosted Docker Compose Hosting** (Tailscale Serve `:8490` NineLives & `:8491` Kasm CE, BlakID Authentik SAML 2.0 IdP, Caddy 2 `forward_auth` edge, segmented `10.219.0.0/16` Docker bridge networks).

## 1. Enterprise Microsoft Azure Hosting Architecture

<ScreenshotFigure
  src="/diagrams/azure-hosting-architecture.png"
  alt="NineLives Enterprise Microsoft Azure Hosting Architecture Diagram"
  title="Enterprise Microsoft Azure Hosting Architecture (TB-1 to TB-6)"
  caption="Click to zoom. Vector SVG source is also bundled at /diagrams/azure-hosting-architecture.svg."
/>

### Azure Reference Components by Trust Boundary

| Trust Boundary | Azure Services | Role & Security Controls |
| :--- | :--- | :--- |
| **TB-1: Analysts & Identity** | **Microsoft Entra ID** | Enterprise SAML 2.0 IdP with Conditional Access, MFA, pinned X.509 signing certificates, and Security Group GUID / `NineLives.*` App Role → RBAC mapping. |
| **TB-2: Ingress & WAF Edge** | **Azure Front Door Premium / App Gateway WAF v2** | TLS 1.3 termination, OWASP CRS 3.2 Prevention mode, chamber `forward_auth` token gate (`/api/v1/chambers/{id}/authorize`), HSTS/CSP enforcement, and `TrustedProxyCidrs` real IP propagation over Private Link. |
| **TB-3: Control Plane (`10.219.1.0/24`)** | **AKS or a virtual machine**, **Managed Identity**, **Private ACR** | Runs `NineLives.Api` (~30 MB `.NET 11 Native AOT` chiseled non-root `UID 1654`, zero shell, zero JIT, `read_only: true`, `cap_drop: [ALL]`). |
| **TB-4: Secrets, Data & CTI (`10.219.2.0/24` + `10.219.4.0/28`)** | **Azure Key Vault (Private Endpoint)**, an encrypted **managed disk** for SQLite, **Cyberbro (`cti_egress_net`)** | Stores session AES-256-GCM key, Sentinel HMAC secret, Kasm API credentials, SAML certs, and CTI API keys with zero public network access. Isolates Cyberbro from detonation chambers (`TM-02`). |
| **TB-5: Isolated Detonation Subnet (`10.219.3.0/24`)** | **Kasm Workspaces CE (Primary)** or Legacy `m1k1o/neko`, **Azure Route Table (UDR)**, **Azure Firewall / Squid 6** | Provisions disposable Firefox, Chromium/Brave, and Tor Browser sessions via Kasm CE Developer API over KasmVNC with `PlatformAdmin` quarantine/release controls. NSGs deny east-west traffic; UDR `0.0.0.0/0` forces egress through Azure Firewall / Squid blocking RFC1918, `169.254.169.254` IMDS, Tailnet, and `10.219.0.0/16`. |
| **TB-6: SOAR & SIEM Plane** | **Microsoft Sentinel**, **Azure Logic Apps**, **Azure Monitor (DCE/DCR)**, **Log Analytics** | Logic Apps call NineLives with a scoped API key from Key Vault. Other clients can sign with HMAC-SHA256 instead (`TM-05`). NineLives posts sanitised Markdown comments (`TM-06`), STIX 2.1 TI, and tamper-evident `NineLivesAudit_CL` logs. |

::: warning Not on Azure Container Apps
NineLives keeps its data in SQLite, which [does not work on a network file system](https://www.sqlite.org/wal.html). The only storage of Azure Container Apps that outlives a restart is Azure Files. Use a virtual machine with the production Compose stack.
:::

::: details On AKS
This repository has no manifests for Kubernetes, and nobody has tested NineLives on AKS. Whoever writes them needs to know:

- **One replica,** with the strategy `Recreate`. Two instances on one database are not supported, and a rolling update would start a second one.
- **A managed disk** (`ReadWriteOnce`) at `/data`, with `fsGroup: 1654`. `/tmp` is an `emptyDir`, and the root file system can be read-only.
- **Security context:** `runAsUser: 1654`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`.
- **Probes:** `/healthz` for liveness. `/readyz` for readiness also fails when somebody has changed the ledger, and the console is then unreachable for the investigation, so use it for an alert instead. Allow several minutes for the first start after an upgrade.
- **Settings** are the environment variables in `docker-compose.yml`, those with secrets from a Kubernetes secret. Set `Security__TrustedProxyCidrs__0` to the network of the ingress controller.
- **Cyberbro** has no authentication. A network policy has to let nobody but NineLives reach it.
:::

## 2. Segmented Docker Networks (`10.219.0.0/16`)

In Docker Compose / Homelab deployments, NineLives enforces strict Layer-3 network segmentation:

| Network | Subnet | Mode | Attached Services | Security Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `ninelives_frontend_net` | `10.219.1.0/28` | Bridge | `caddy`, `ninelives-api` | TLS 1.3 ingress, `forward_auth` chamber verification, and trusted reverse-proxy headers. |
| `ninelives_internal_net` | `10.219.2.0/28` | `internal: true` (No Egress) | `ninelives-api`, `cyberbro` | How the API reaches Cyberbro, which has no authentication of its own. |
| `ninelives_docker_api_net` | `10.219.5.0/28` | `internal: true` (No Egress) | `ninelives-api`, `docker-proxy` | Docker lifecycle API for the legacy Neko backend (`EXEC=0`, `IMAGES=0`, `VOLUMES=0`, `SECRETS=0`). The proxy only runs with `--profile neko`. Creating containers is root-equivalent on the host, so no other service may join. |
| `ninelives_detonation_net` | `10.219.3.0/26` | Isolated Bridge | `caddy`, `egress-proxy`, `ninelives-chm-*` | Untrusted browser detonation zone. Zero route to `internal_net` or `cti_egress_net`. |
| `ninelives_cti_egress_net` | `10.219.4.0/28` | Isolated CTI Bridge | `cyberbro`, `egress-proxy` | Dedicated subnet for unauthenticated Cyberbro (`TM-02`), eliminating lateral movement from chambers while permitting audited CTI lookups. |
| `ninelives_kasm_net` | `10.219.6.0/28` | Bridge | `kasm`, `ninelives-api` | Only with `docker-compose.kasm.yml`. Kasm runs hostile pages, so it must not join `frontend_net`, whose members NineLives believes about the address of a client. |

### Production Linux Host Firewall Hardening (`DOCKER-USER`)
Even with `HTTP_PROXY`/`HTTPS_PROXY` and `Dns=["127.0.0.1"]` sinkhole (`TM-03`), a program in a chamber can ignore the proxy and open connections itself. These rules make the egress proxy the only way out of `ninelives_detonation_net`. They concern the legacy Neko chambers; for Kasm, see [what a browser session can reach](/getting-started/operations#what-a-browser-session-can-reach).

```bash
# Run as root after the stack has started, and again whenever the networks are created anew
bridge="br-$(docker network inspect ninelives_detonation_net --format '{{slice .Id 0 12}}')"
address() { docker inspect "$1" --format '{{(index .NetworkSettings.Networks "ninelives_detonation_net").IPAddress}}'; }

# Each command puts its rule in front of the earlier ones, so the one that drops everything comes first here
iptables -I DOCKER-USER -i "$bridge" ! -o "$bridge" -j DROP
iptables -I DOCKER-USER -i "$bridge" -s "$(address ninelives-egress-proxy)" -j RETURN
iptables -I DOCKER-USER -i "$bridge" -s "$(address ninelives-caddy)" -j RETURN
iptables -I DOCKER-USER -i "$bridge" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
```

## 3. Solution Architecture & Native AOT Design

NineLives is partitioned across four `.NET 11` projects (`NineLives.slnx`), all compiled with `<IsAotCompatible>true</IsAotCompatible>`, `<EnableAotAnalyzer>true</EnableAotAnalyzer>`, and `<EnableTrimAnalyzer>true</EnableTrimAnalyzer>`:

| Project | Responsibilities |
| :--- | :--- |
| **`NineLives.Core`** | Domain models (`InvestigationCase`, `DetonationChamber`, `ChamberStatus.Quarantined`, `AuditEntry`), API contracts, strongly typed configuration (`NineLivesOptions`), service interfaces, `StaticArtifactAnalyzer`, `PhishingInspector`, `SsrfGuard`, `IocExtractor`, `AuditHashChain`, and source-generated `System.Text.Json` context (`NineLivesJsonContext`). |
| **`NineLives.Security`** | AOT-native SAML 2.0 Service Provider (`ExclusiveXmlCanonicalizer`, `XmlDsigVerifier`), AES-256-GCM session and chamber tokens (`SessionTokenService`), single-use replay-protected `SentinelHmacValidator`, `CsrfOriginValidationMiddleware`, and security headers/redaction middleware. |
| **`NineLives.Orchestrator`** | Primary `KasmChamberOrchestrator` (`get_images`, `request_kasm`, `get_kasm_status`, `destroy_kasm`, plus quarantine & release), optional legacy `NekoChamberOrchestrator` (Docker HTTP API v1.47 over `docker-proxy`, container `pause`/`unpause`), `ChamberReaperService`, `CyberbroClient`, sanitised `SentinelSoarClient`, and `SqliteAuditAndCaseStore`. |
| **`NineLives.Api`** | Minimal API endpoints (including `/authorize`, `/quarantine`, `/release`, RBAC-gated `/cyberbro` proxy, auth-gated `/metrics`), CIDR-validated `GetClientIp()`, rate limiting, and the embedded single-file enterprise SOC portal UI (`wwwroot/`). |

### Chiseled Native AOT Runtime Footprint
- **Base Runtime**: `mcr.microsoft.com/dotnet/runtime-deps:11.0-resolute-chiseled`
- **Build Flags**: `/p:PublishAot=true /p:InvariantGlobalization=true /p:StripSymbols=true`
- **Security Posture**: Sub-50ms cold start, **zero JIT compiler** (no RWX memory pages), **zero reflection-based JSON serialisation**, **zero shell/curl/wget/apt**, strictly non-root `USER $APP_UID` (`UID 1654`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`.

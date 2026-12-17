# NineLives Architecture

> **"Burn a life, not an endpoint."**

NineLives is a security-first **.NET 11 Native AOT** Cyber SOAR and ephemeral browser detonation platform designed for SOC teams operating **Microsoft Sentinel**, **Microsoft Entra ID (SAML 2.0)**, **Cyberbro**, and **`m1k1o/neko`**. It supports two first-class deployment topologies sharing the exact same Zero-Trust network boundaries (`TB-1`–`TB-6`):

1. **Microsoft Azure Enterprise Hosting** (Container Apps / AKS, Entra ID, Front Door / Application Gateway WAF, Private Link, Key Vault, Azure Firewall, Sentinel, Logic Apps, DCE/DCR).
2. **Homelab / Self-Hosted Docker Compose Hosting** (Tailscale Serve `:8490`, BlakID Authentik SAML 2.0 IdP, Caddy 2 `forward_auth` edge, segmented `10.219.x.x` Docker networks).

For the full STRIDE Threat Model, Data Flow Inventory (`DF-01`–`DF-12`), and verified security audit remediations (`TM-01`–`TM-07`), see [`docs/THREAT_MODEL.md`](./THREAT_MODEL.md).

---

## 1. Enterprise Microsoft Azure Hosting Architecture

![NineLives Azure Hosting Architecture](diagrams/azure-hosting-architecture.png)

*(Vector source: [azure-hosting-architecture.svg](diagrams/azure-hosting-architecture.svg))*

### Azure Reference Components by Trust Boundary

| Trust Boundary | Azure Services | Role & Security Controls |
| :--- | :--- | :--- |
| **TB-1: Analysts & Identity** | **Microsoft Entra ID** | Enterprise SAML 2.0 Identity Provider with Conditional Access, MFA, pinned X.509 signing certificates, and Security Group GUID -> RBAC role mapping (`SocViewer`, `SocAnalyst`, `DetonationOperator`, `PlatformAdmin`). |
| **TB-2: Ingress & WAF Edge** | **Azure Front Door Premium / Application Gateway WAF v2** | TLS 1.3 termination, OWASP CRS 3.2 WAF in Prevention mode, chamber `forward_auth` token gate (`/api/v1/chambers/{id}/authorize`), HSTS/CSP enforcement, and `TrustedProxyCidrs` real client IP propagation over **Azure Private Link**. |
| **TB-3: Control Plane Subnet (`10.219.1.0/24`)** | **Azure Container Apps / AKS**, **Managed Identity**, **Azure Container Registry (ACR)** | Runs `NineLives.Api` (~30 MB `.NET 11 Native AOT` chiseled non-root UID `1654`, zero shell, zero JIT, `read_only: true`, `cap_drop: [ALL]`). Pulls signed images from private ACR and authenticates passwordlessly via Managed Identity. |
| **TB-4: Secrets, Data & CTI Plane (`10.219.2.0/24` + `10.219.4.0/28`)** | **Azure Key Vault (Private Endpoint)**, **Azure Database for PostgreSQL / Encrypted Azure Files**, **Cyberbro (`cti_egress_net`)** | Stores session AES-256-GCM key, Sentinel HMAC secret, SAML certs, and CTI API keys in Key Vault with zero public network access. Hosts **Cyberbro** on an isolated internal subnet (`10.219.4.0/28`) unreachable from detonation chambers (`TM-02`). |
| **TB-5: Isolated Detonation Subnet (`10.219.3.0/24`)** | **Ephemeral `m1k1o/neko` Chambers**, **Azure Route Table (UDR)**, **Azure Firewall / Squid Egress Proxy** | Launches disposable Firefox, Chromium, and Tor Browser chambers (`CapDrop=ALL`, 2 GiB RAM, 2 vCPU, 512 PIDs, `Dns=["127.0.0.1"]` sinkhole, TTL auto-reaper). NSGs deny all east-west traffic; UDR `0.0.0.0/0` forces all egress through Azure Firewall / Squid, blocking RFC1918, `169.254.169.254` IMDS, Tailnet, and `10.219.0.0/16`. |
| **TB-6: SOAR & SIEM Plane** | **Microsoft Sentinel**, **Azure Logic Apps**, **Azure Monitor (DCE/DCR)**, **Log Analytics Workspace** | Logic Apps (`NineLives-AutoTriage-Phishing`, `NineLives-Malware-Detonation`) trigger timestamped HMAC-SHA256 single-use webhooks (`TM-05`). NineLives posts sanitized Markdown incident comments (`TM-06`), STIX 2.1 Threat Intelligence, and tamper-evident `NineLivesAudit_CL` logs via DCE/DCR. |

---

## 2. Homelab & Self-Hosted Docker Compose Architecture

In self-hosted and homelab environments, NineLives preserves the exact same six trust boundaries using **Tailscale Serve (`:8490`)**, **BlakID Authentik (SAML 2.0 IdP)**, **Caddy 2 (`forward_auth`)**, and four strictly segmented Docker bridge networks under `10.219.0.0/16`:

```mermaid
flowchart TB
    subgraph External["TB-1: External & Identity Plane"]
        Analyst["SOC Analyst Browser (Tailscale Serve :8490 / HTTPS + WebRTC)"]
        IdP["Microsoft Entra ID / BlakID Authentik (SAML 2.0 IdP)"]
        Sentinel["TB-6: Microsoft Sentinel (Playbooks, Incidents, TI, DCR)"]
        Internet["Untrusted Internet / Phishing Targets"]
    end

    subgraph Edge["TB-2: Edge Plane (frontend_net — 10.219.1.0/24)"]
        Caddy["Caddy 2 Reverse Proxy (TLS 1.3, forward_auth, TrustedProxyCidrs)"]
        Api["TB-3: NineLives API (.NET 11 Native AOT, Chiseled, Non-Root)"]
    end

    subgraph Internal["TB-4: Air-Gapped Control & CTI Mesh"]
        DockerProxy["Docker Socket Proxy (internal_net: internal=true)"]
        Sqlite[("SQLite WAL + SHA-256 Audit Ledger (/data)")]
        Cyberbro["Cyberbro CTI Engine (cti_egress_net: 10.219.4.0/28)"]
    end

    subgraph Detonation["TB-5: Isolated Detonation Plane (detonation_net — 10.219.3.0/24)"]
        Neko1["Ephemeral Neko Chamber: Firefox (DNS=127.0.0.1)"]
        Neko2["Ephemeral Neko Chamber: TorBrowser (DNS=127.0.0.1)"]
        Squid["Hardened Squid 6 Egress Proxy (Blocks RFC1918, IMDS & 10.219.0.0/16)"]
    end

    Analyst -->|"HTTPS + WebRTC UDP (52000-52199)"| Caddy
    Analyst <-->|"SAML 2.0 Redirect / POST"| IdP
    Sentinel -->|"HMAC-SHA256 Single-Use Webhook"| Caddy
    Caddy -->|"API + forward_auth (/chambers/{id}/authorize)"| Api
    Caddy -.->|"Authorized WS/HTTP Chamber Proxy"| Neko1
    Caddy -.->|"Authorized WS/HTTP Chamber Proxy"| Neko2

    Api --> Sqlite
    Api -->|"HTTP (cti_egress_net)"| Cyberbro
    Api -->|"Docker API (CONTAINERS/NETWORKS only)"| DockerProxy
    Api -->|"Sanitized Comments / STIX TI / DCR Audit"| Sentinel
    DockerProxy -->|"Create / Start / Kill / Remove"| Neko1
    DockerProxy -->|"Create / Start / Kill / Remove"| Neko2

    Neko1 -->|"Forced HTTP_PROXY / HTTPS_PROXY"| Squid
    Neko2 -->|"Forced HTTP_PROXY / HTTPS_PROXY"| Squid
    Cyberbro -.->|"Audited CTI Lookups"| Squid
    Squid -->|"Public Web Only (JSON Audit Logged)"| Internet
```

### Segmented Docker Networks (`10.219.0.0/16`)
| Network | Subnet | Mode | Attached Services | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `ninelives_frontend_net` | `10.219.1.0/24` | Bridge | `caddy`, `ninelives-api` | TLS 1.3 ingress, `forward_auth` chamber verification, and trusted reverse-proxy headers. |
| `ninelives_internal_net` | `10.219.2.0/24` | `internal: true` (No Egress) | `ninelives-api`, `docker-proxy` | Air-gapped privileged Docker lifecycle API (`EXEC=0`, `IMAGES=0`, `VOLUMES=0`, `SECRETS=0`). |
| `ninelives_detonation_net` | `10.219.3.0/24` | Isolated Bridge | `caddy`, `egress-proxy`, `ninelives-chm-*` | Untrusted browser detonation zone. Zero route to `internal_net` or `cti_egress_net`. |
| `ninelives_cti_egress_net` | `10.219.4.0/28` | Isolated CTI Bridge | `ninelives-api`, `cyberbro`, `egress-proxy` | Dedicated subnet for unauthenticated Cyberbro (`TM-02`), preventing lateral movement from detonation chambers while permitting audited CTI lookups. |

### Production Host Firewall Hardening (`DOCKER-USER`)
Even though every Neko chamber receives `HTTP_PROXY=http://egress-proxy:3128`, `HTTPS_PROXY=http://egress-proxy:3128`, and `Dns=["127.0.0.1"]` sinkhole (`TM-03`), sophisticated malware may attempt raw IP sockets bypassing proxy environment variables. On production Linux hosts, enforce egress containment in the `DOCKER-USER` iptables chain so only `egress-proxy` can initiate outbound connections from `ninelives_detonation_net`:

```bash
# Example production egress lock-down (adjust bridge interface name from `docker network inspect`)
# Allow established WebRTC/HTTP replies and Squid proxy traffic; drop arbitrary private/IMDS/Tailnet outbound.
iptables -I DOCKER-USER -i br-<detonation_net_id> -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -I DOCKER-USER -i br-<detonation_net_id> -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10 -j DROP
```

---

## 3. End-to-End Detonation Lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant S as Microsoft Sentinel
    participant A as NineLives API (.NET 11 AOT)
    participant G as SSRF Guard & Pre-Flight
    participant CB as Cyberbro (cti_egress_net)
    participant DP as Docker Socket Proxy
    participant NK as Ephemeral Neko Chamber
    participant R as ChamberReaperService

    S->>A: POST /api/v1/sentinel/incidents/ingest (HMAC-SHA256 + Timestamp)
    A->>A: Verify HMAC, ±5m window, single-use replay cache & RBAC
    A->>A: Extract & defang IOCs (URL, Domain, IP, SHA256, Email, CVE)
    A->>G: Validate target URL against RFC1918/IMDS/Loopback denylist
    G-->>A: Safe public IP + Redirect chain + TLS cert + Phishing risk score
    A->>CB: Submit extracted IOCs to isolated Cyberbro engine
    CB-->>A: Aggregated multi-engine CTI verdicts
    A->>DP: POST /v1.47/containers/create (ninelives-chm-*, DNS=127.0.0.1, 2GB RAM, 512 PIDs)
    DP->>NK: Start ephemeral Firefox / Chromium / TorBrowser container
    A->>A: Append SHA-256 hash-chained audit entry & save case in SQLite
    A-->>S: Write back sanitized Incident Comment + STIX TI Indicators + Chamber URL
    A-->>S: Ship AuditEntry batch to NineLivesAudit_CL via DCR

    Note over NK,R: Analyst passes Caddy forward_auth (/authorize), inspects live via WebRTC; TTL expires or clicks "Burn Life"

    R->>DP: POST /containers/{id}/kill & DELETE /containers/{id}?force=true&v=true
    DP->>NK: Container destroyed (zero persistent state)
    R->>A: Append chamber.burn hash-chained audit entry
```

---

## 4. Solution Architecture & Native AOT Design

NineLives is cleanly partitioned across four .NET 11 projects (`NineLives.slnx`), all compiled with `<IsAotCompatible>true</IsAotCompatible>`, `<EnableAotAnalyzer>true</EnableAotAnalyzer>`, and `<EnableTrimAnalyzer>true</EnableTrimAnalyzer>`:

| Project | Responsibilities |
| :--- | :--- |
| `NineLives.Core` | Domain models (`InvestigationCase`, `DetonationChamber`, `AuditEntry`), API contracts, strongly typed configuration (`NineLivesOptions`), service interfaces, and source-generated `System.Text.Json` context (`NineLivesJsonContext`). |
| `NineLives.Security` | AOT-native SAML 2.0 Service Provider (`ExclusiveXmlCanonicalizer`, `XmlDsigVerifier`), AES-256-GCM session & chamber tokens, single-use replay-protected `SentinelHmacValidator`, `CsrfOriginValidationMiddleware`, `ISsrfGuard`, phishing pre-flight inspector, static YARA-style artifact analyzer, IOC extractor/defanger, and SHA-256 audit hash chain. |
| `NineLives.Orchestrator` | Hardened `NekoChamberOrchestrator` (direct Docker Engine HTTP API v1.47 over `docker-proxy`, DNS sinkhole & URL control-char validation), `ChamberReaperService` background TTL reaper, `CyberbroClient`, sanitized `SentinelSoarClient` (Comments, STIX TI, DCR audit export), and `SqliteAuditAndCaseStore`. |
| `NineLives.Api` | Minimal API endpoints (including `/api/v1/chambers/{chamberId}/authorize`, RBAC-gated `/cyberbro` live preview proxy, and auth-gated `/metrics`), RBAC authorization policies, CIDR-validated `GetClientIp()`, security headers middleware, rate limiting, and the embedded Confluence/ServiceNow-style enterprise security operations portal UI compiled into a single Native AOT executable. |

### Native AOT & Chiseled Image Footprint
- **Base Runtime:** `mcr.microsoft.com/dotnet/runtime-deps:11.0-resolute-chiseled`
- **Build Flags:** `/p:PublishAot=true /p:InvariantGlobalization=true /p:StripSymbols=true` + `<OptimizationPreference>Size</OptimizationPreference>`
- **Runtime Characteristics:**
  - Sub-50ms cold start time with zero JIT compiler at runtime (eliminating RWX memory pages in the API process).
  - Zero reflection-based JSON serialization (100% `JsonSerializerContext` source generation).
  - No `/bin/sh`, `bash`, `curl`, `wget`, or `apt` inside the container image — post-exploitation "living off the land" binaries do not exist.
  - Strictly non-root execution (`USER $APP_UID`, UID `1654`) with read-only root filesystem (`read_only: true`), `cap_drop: [ALL]`, and `no-new-privileges:true`.

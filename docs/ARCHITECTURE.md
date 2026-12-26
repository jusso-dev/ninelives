# NineLives Architecture

> **"Burn a life, not an endpoint."**

NineLives is a security-first **.NET 11 Native AOT** Cyber SOAR and ephemeral browser detonation platform designed for SOC teams operating **Microsoft Sentinel**, **Microsoft Entra ID (SAML 2.0)**, **Cyberbro**, and **Kasm Workspaces Community Edition** (with an optional legacy `m1k1o/neko` Docker fallback). It supports two first-class deployment topologies sharing the exact same Zero-Trust network boundaries (`TB-1` to `TB-6`):

1. **Microsoft Azure Enterprise Hosting** (AKS or a virtual machine, Entra ID, Front Door / Application Gateway WAF, Private Link, Key Vault, Azure Firewall, Kasm Workspaces CE / Isolated Detonation Subnet, Sentinel, Logic Apps, DCE/DCR).
2. **Homelab / Self-Hosted Docker Compose Hosting** (Tailscale Serve `:8490` for NineLives and `:8491` for Kasm Workspaces CE, BlakID Authentik SAML 2.0 IdP, Caddy 2 `forward_auth` edge, segmented `10.219.x.x` Docker networks).

For the full STRIDE Threat Model, Data Flow Inventory (`DF-01` to `DF-12`), and verified security audit remediations (`TM-01` to `TM-07`), see [`docs/THREAT_MODEL.md`](./THREAT_MODEL.md).

## 1. Enterprise Microsoft Azure Hosting Architecture

![NineLives Azure Hosting Architecture](diagrams/azure-hosting-architecture.png)

*(Vector source: [azure-hosting-architecture.svg](diagrams/azure-hosting-architecture.svg))*

### Azure Reference Components by Trust Boundary

| Trust Boundary | Azure Services | Role & Security Controls |
| :--- | :--- | :--- |
| **TB-1: Analysts & Identity** | **Microsoft Entra ID** | Enterprise SAML 2.0 Identity Provider with Conditional Access, MFA, pinned X.509 signing certificates, and Security Group GUID -> RBAC role mapping (`SocViewer`, `SocAnalyst`, `DetonationOperator`, `PlatformAdmin`). |
| **TB-2: Ingress & WAF Edge** | **Azure Front Door Premium / Application Gateway WAF v2** | TLS 1.3 termination, OWASP CRS 3.2 WAF in Prevention mode, chamber `forward_auth` token gate (`/api/v1/chambers/{id}/authorize`), HSTS/CSP enforcement, and `TrustedProxyCidrs` real client IP propagation over **Azure Private Link**. |
| **TB-3: Control Plane Subnet (`10.219.1.0/24`)** | **AKS or a virtual machine**, **Managed Identity**, **Azure Container Registry (ACR)** | Runs `NineLives.Api` (~30 MB `.NET 11 Native AOT` chiseled non-root UID `1654`, zero shell, zero JIT, `read_only: true`, `cap_drop: [ALL]`). Pulls signed images from private ACR and authenticates passwordlessly via Managed Identity. |
| **TB-4: Secrets, Data & CTI Plane (`10.219.2.0/24` + `10.219.4.0/28`)** | **Azure Key Vault (Private Endpoint)**, an encrypted **managed disk** for SQLite, **Cyberbro (`cti_egress_net`)** | Stores session AES-256-GCM key, Sentinel HMAC secret, SAML certs, and CTI API keys in Key Vault with zero public network access. Hosts **Cyberbro** on an isolated internal subnet (`10.219.4.0/28`) unreachable from detonation chambers (`TM-02`). |
| **TB-5: Isolated Detonation Subnet (`10.219.3.0/24`)** | **Kasm Workspaces Community Edition (Primary)** or **Legacy `m1k1o/neko` Chambers**, **Azure Route Table (UDR)**, **Azure Firewall / Squid Egress Proxy** | Provisions disposable Firefox, Chromium/Brave, and Tor Browser sessions via Kasm CE Developer API (`request_kasm`, `get_kasm_status`, `destroy_kasm`, streamed over HTTPS/KasmVNC with TTL auto-reaper) and enforces `PlatformAdmin` workspace quarantine controls (`POST /api/v1/chambers/{id}/quarantine` and `/release`). Optional legacy Docker/`m1k1o/neko` mode (`Kasm:Enabled=false`) enforces `CapDrop=ALL`, 2 GiB RAM, 2 vCPU, 512 PIDs, `Dns=["127.0.0.1"]` sinkhole, and Docker `pause` on quarantine. NSGs deny east-west traffic; UDR `0.0.0.0/0` forces egress through Azure Firewall / Squid blocking RFC1918, `169.254.169.254` IMDS, Tailnet, and `10.219.0.0/16`. |
| **TB-6: SOAR & SIEM Plane** | **Microsoft Sentinel**, **Azure Logic Apps**, **Azure Monitor (DCE/DCR)**, **Log Analytics Workspace** | Logic Apps (`NineLives-AutoTriage-Phishing`, `NineLives-Malware-Detonation`, `NineLives-Reported-Email`) call NineLives with a scoped API key from Key Vault. Clients that can sign use single-use webhooks with a time stamp and HMAC-SHA256 instead (`TM-05`). The playbook for reported emails reads one Exchange Online mailbox through Microsoft Graph with its managed identity. NineLives posts sanitised Markdown incident comments (`TM-06`), STIX 2.1 Threat Intelligence, and tamper-evident `NineLivesAudit_CL` logs via DCE/DCR. |

## 2. Homelab & Self-Hosted Docker Compose Architecture

In self-hosted and homelab environments, NineLives preserves the exact same six trust boundaries using **Tailscale Serve (`:8490` NineLives, `:8491` Kasm Workspaces CE)**, **BlakID Authentik (SAML 2.0 IdP)**, **Caddy 2 (`forward_auth`)**, and segmented Docker bridge networks under `10.219.0.0/16`:

```mermaid
flowchart TB
    subgraph External["TB-1: External & Identity Plane"]
        Analyst["SOC Analyst Browser (Tailscale Serve :8490 Portal / :8491 KasmVNC)"]
        IdP["Microsoft Entra ID / BlakID Authentik (SAML 2.0 IdP)"]
        Sentinel["TB-6: Microsoft Sentinel (Playbooks, Incidents, TI, DCR)"]
        Internet["Untrusted Internet / Phishing Targets"]
    end

    subgraph Edge["TB-2: Edge Plane (frontend_net: 10.219.1.0/28)"]
        Caddy["Caddy 2 Reverse Proxy (TLS 1.3, forward_auth, TrustedProxyCidrs)"]
        Api["TB-3: NineLives API (.NET 11 Native AOT, Chiseled, Non-Root)"]
    end

    subgraph Internal["TB-4: Air-Gapped Control & CTI Mesh"]
        Sqlite[("SQLite WAL + SHA-256 Audit Ledger (/data)")]
        Cyberbro["Cyberbro CTI Engine (cti_egress_net: 10.219.4.0/28)"]
    end

    subgraph Detonation["TB-5: Isolated Detonation Plane (Kasm Workspaces CE)"]
        KasmApi["Kasm Workspaces CE API (:8491 HTTPS Developer API)"]
        Kasm1["Ephemeral Kasm Session: Firefox / Brave (KasmVNC)"]
        Kasm2["Ephemeral Kasm Session: Tor Browser (KasmVNC)"]
        Squid["Hardened Squid 6 Egress Proxy (Blocks RFC1918, IMDS & 10.219.0.0/16)"]
    end

    Analyst -->|"HTTPS (Portal & API)"| Caddy
    Analyst -->|"HTTPS / KasmVNC (Signed Session Token)"| KasmApi
    Analyst <-->|"SAML 2.0 Redirect / POST"| IdP
    Sentinel -->|"Playbooks with a scoped API key"| Caddy
    Caddy -->|"API + RBAC"| Api

    Api --> Sqlite
    Api -->|"HTTP (cti_egress_net)"| Cyberbro
    Api -->|"HTTPS Developer API (get_images / request_kasm / destroy_kasm)"| KasmApi
    Api -->|"Sanitised Comments / STIX TI / DCR Audit"| Sentinel
    KasmApi -->|"Provision / Stream / Quarantine / Destroy"| Kasm1
    KasmApi -->|"Provision / Stream / Quarantine / Destroy"| Kasm2

    Kasm1 -->|"Isolated Egress"| Internet
    Kasm2 -->|"Tor / Isolated Egress"| Internet
    Cyberbro -.->|"Audited CTI Lookups"| Squid
    Squid -->|"Public Web Only (JSON Audit Logged)"| Internet
```

### Segmented Docker Networks (`10.219.0.0/16`)
| Network | Subnet | Mode | Attached Services | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `ninelives_frontend_net` | `10.219.1.0/28` | Bridge | `caddy`, `ninelives-api` | TLS 1.3 ingress, `forward_auth` chamber verification, and trusted reverse-proxy headers. |
| `ninelives_internal_net` | `10.219.2.0/28` | `internal: true` (No Egress) | `ninelives-api`, `cyberbro` | How the API reaches Cyberbro, which has no authentication of its own. |
| `ninelives_docker_api_net` | `10.219.5.0/28` | `internal: true` (No Egress) | `ninelives-api`, `docker-proxy` | Docker lifecycle API for the legacy Neko backend (`EXEC=0`, `IMAGES=0`, `VOLUMES=0`, `SECRETS=0`). The proxy only runs with `--profile neko`. Creating containers is root-equivalent on the host, so no other service may join. |
| `ninelives_detonation_net` | `10.219.3.0/26` | Isolated Bridge | `caddy`, `egress-proxy`, `ninelives-chm-*` | Untrusted browser detonation zone. Zero route to `internal_net` or `cti_egress_net`. |
| `ninelives_cti_egress_net` | `10.219.4.0/28` | Isolated CTI Bridge | `cyberbro`, `egress-proxy` | Dedicated subnet for unauthenticated Cyberbro (`TM-02`), preventing lateral movement from detonation chambers while permitting audited CTI lookups. |
| `ninelives_kasm_net` | `10.219.6.0/28` | Bridge | `kasm`, `ninelives-api` | Only with `docker-compose.kasm.yml`. Kasm runs hostile pages, so it must not join `frontend_net`, whose members NineLives believes about the address of a client. |

### Production Host Firewall Hardening (`DOCKER-USER`)
Even though legacy Neko chambers receive `HTTP_PROXY=http://egress-proxy:3128`, `HTTPS_PROXY=http://egress-proxy:3128`, and `Dns=["127.0.0.1"]` sinkhole (`TM-03`), sophisticated malware may attempt raw IP sockets bypassing proxy environment variables. On production Linux hosts, these rules in the `DOCKER-USER` chain let only `egress-proxy` (and Caddy, for its certificates) open connections from `ninelives_detonation_net`. They concern the legacy Neko chambers; for Kasm, restrict the network of the Kasm host.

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

## 3. End-to-End Detonation & Admin Quarantine Lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant S as Microsoft Sentinel
    participant A as NineLives API (.NET 11 AOT)
    participant G as SSRF Guard & Pre-Flight
    participant CB as Cyberbro (cti_egress_net)
    participant KM as Kasm Workspaces CE API
    participant KS as Ephemeral Kasm Browser Session
    participant R as Admin / ChamberReaperService

    S->>A: POST /api/v1/sentinel/incidents/ingest (API key, or HMAC-SHA256 + timestamp)
    A->>A: Verify the key and RBAC, or HMAC, +/- 5m window and single-use replay cache
    A->>A: Extract & defang IOCs (URL, Domain, IP, SHA256, Email, CVE)
    A->>G: Validate target URL against RFC1918/IMDS/Loopback denylist
    G-->>A: Safe public IP + Redirect chain + TLS cert + Phishing risk score
    A->>CB: Submit extracted IOCs to isolated Cyberbro engine
    CB-->>A: Aggregated multi-engine CTI verdicts
    A->>KM: POST /api/public/get_images & /api/public/request_kasm (Firefox / Chromium / Tor)
    KM->>KS: Provision disposable browser container & KasmVNC stream
    A->>KM: Poll POST /api/public/get_kasm_status until operational_status=running
    A->>A: Append SHA-256 hash-chained audit entry & save case in SQLite
    A-->>S: Write back sanitised Incident Comment + STIX TI Indicators + Link to the Case
    A-->>S: Ship AuditEntry batch to NineLivesAudit_CL via DCR

    Note over A,R: Optional PlatformAdmin Quarantine: POST /api/v1/chambers/{id}/quarantine locks /token (423) and /authorize (403) while holding for review

    R->>KM: POST /api/public/destroy_kasm (kasm_id, user_id, force=true)
    KM->>KS: Session container destroyed (zero persistent state)
    R->>A: Append chamber.burn hash-chained audit entry
```

## 4. Solution Architecture & Native AOT Design

NineLives is cleanly partitioned across four .NET 11 projects (`NineLives.slnx`), all compiled with `<IsAotCompatible>true</IsAotCompatible>`, `<EnableAotAnalyzer>true</EnableAotAnalyzer>`, and `<EnableTrimAnalyzer>true</EnableTrimAnalyzer>`:

| Project | Responsibilities |
| :--- | :--- |
| `NineLives.Core` | Domain models (`InvestigationCase`, `DetonationChamber`, `ChamberStatus.Quarantined`, `AuditEntry`), API contracts, strongly typed configuration (`NineLivesOptions`), service interfaces, `SsrfGuard`, the phishing inspector, the static analyser of files and emails, the IOC extractor, the SHA-256 audit hash chain, and source-generated `System.Text.Json` context (`NineLivesJsonContext`). |
| `NineLives.Security` | AOT-native SAML 2.0 Service Provider (`ExclusiveXmlCanonicalizer`, `XmlDsigVerifier`), AES-256-GCM session and chamber tokens, single-use replay-protected `SentinelHmacValidator`, `CsrfOriginValidationMiddleware`, request limits, and security headers. |
| `NineLives.Orchestrator` | Primary `KasmChamberOrchestrator` (Kasm Workspaces CE Developer API: `get_images`, `request_kasm`, `get_kasm_status`, `destroy_kasm`, plus admin quarantine and release workflows), optional legacy `NekoChamberOrchestrator` (Docker Engine HTTP API v1.47 over `docker-proxy`, including container pause/unpause during quarantine), `ChamberReaperService` background TTL reaper, `CyberbroClient`, sanitised `SentinelSoarClient` (Comments, STIX TI, DCR audit export), and `SqliteAuditAndCaseStore`. |
| `NineLives.Api` | Minimal API endpoints (including `/api/v1/chambers/{chamberId}/authorize`, `/quarantine`, `/release`, RBAC-gated `/cyberbro` live preview proxy, and auth-gated `/metrics`), RBAC authorisation policies, CIDR-validated `GetClientIp()`, security headers middleware, rate limiting, and the embedded Confluence/ServiceNow-style enterprise security operations portal UI compiled into a single Native AOT executable. |

### Native AOT & Chiseled Image Footprint
- **Base Runtime:** `mcr.microsoft.com/dotnet/runtime-deps:11.0-resolute-chiseled`
- **Build Flags:** `/p:PublishAot=true /p:InvariantGlobalization=true /p:StripSymbols=true` + `<OptimizationPreference>Size</OptimizationPreference>`
- **Runtime Characteristics:**
  - Sub-50ms cold start time with zero JIT compiler at runtime (eliminating RWX memory pages in the API process).
  - Zero reflection-based JSON serialisation (100% `JsonSerializerContext` source generation).
  - No `/bin/sh`, `bash`, `curl`, `wget`, or `apt` inside the container image, so post-exploitation "living off the land" binaries do not exist.
  - Strictly non-root execution (`USER $APP_UID`, UID `1654`) with read-only root filesystem (`read_only: true`), `cap_drop: [ALL]`, and `no-new-privileges:true`.

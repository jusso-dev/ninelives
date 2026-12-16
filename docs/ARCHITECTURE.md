# NineLives Architecture

> **"Burn a life, not an endpoint."**

NineLives is a security-first **.NET 11 Native AOT** Cyber SOAR and ephemeral browser detonation platform designed for SOC teams operating **Microsoft Sentinel**, **Microsoft Entra ID (SAML 2.0)**, **Cyberbro**, and **`m1k1o/neko`**.

---

## 1. High-Level System Architecture

```mermaid
flowchart TB
    subgraph External["External & Cloud Plane"]
        Analyst["SOC Analyst Browser (HTTPS + WebRTC)"]
        Entra["Microsoft Entra ID (SAML 2.0 IdP)"]
        Sentinel["Microsoft Sentinel (Playbooks, Incidents, TI, DCR)"]
        Internet["Untrusted Internet / Phishing Targets"]
    end

    subgraph Edge["Edge Plane (frontend_net)"]
        Caddy["Caddy 2 Reverse Proxy (TLS 1.3, HSTS, Security Headers)"]
        Api["NineLives API (.NET 11 Native AOT, Chiseled, Non-Root)"]
    end

    subgraph Internal["Air-Gapped Mesh (internal_net: internal=true)"]
        Cyberbro["Cyberbro CTI Engine (No Host Ports)"]
        DockerProxy["Docker Socket Proxy (Least Privilege)"]
        Sqlite[("SQLite + Hash-Chained Audit Ledger (/data)")]
    end

    subgraph Detonation["Detonation Plane (ninelives_detonation_net)"]
        Neko1["Ephemeral Neko Chamber: Firefox"]
        Neko2["Ephemeral Neko Chamber: TorBrowser"]
        Squid["Hardened Squid Egress Proxy (RFC1918 & IMDS Denied)"]
    end

    Analyst -->|"HTTPS (443) + WebRTC UDP (52000-52199)"| Caddy
    Analyst <-->|"SAML 2.0 Redirect / POST"| Entra
    Sentinel -->|"HMAC-SHA256 Webhook POST"| Caddy
    Caddy --> Api
    Caddy -.->|"WebSocket/HTTP Chamber Proxy"| Neko1
    Caddy -.->|"WebSocket/HTTP Chamber Proxy"| Neko2

    Api --> Sqlite
    Api -->|"HTTP (internal_net)"| Cyberbro
    Api -->|"Docker API (CONTAINERS/NETWORKS only)"| DockerProxy
    Api -->|"Sentinel API / DCR Audit Ingestion"| Sentinel
    DockerProxy -->|"Create / Start / Kill / Remove"| Neko1
    DockerProxy -->|"Create / Start / Kill / Remove"| Neko2

    Neko1 -->|"HTTP_PROXY / HTTPS_PROXY"| Squid
    Neko2 -->|"HTTP_PROXY / HTTPS_PROXY"| Squid
    Cyberbro -.->|"Audited CTI Lookups"| Squid
    Squid -->|"Public Web Only (JSON Audit Logged)"| Internet
```

---

## 2. Network Segmentation & Zero-Trust Boundaries

NineLives separates traffic into three distinct Docker bridge networks to prevent lateral movement and eliminate exposed unauthenticated services:

```mermaid
graph LR
    subgraph frontend_net["ninelives_frontend_net (Bridge)"]
        C["caddy :80/:443"]
        A1["ninelives-api :8080"]
    end

    subgraph internal_net["ninelives_internal_net (internal: true - NO Direct Egress)"]
        A2["ninelives-api"]
        CB["cyberbro :5000"]
        DP["docker-proxy :2375"]
        SQ1["egress-proxy :3128"]
    end

    subgraph detonation_net["ninelives_detonation_net (Isolated Chamber Bridge)"]
        C2["caddy (Chamber Reverse Proxy)"]
        NK["ninelives-chm-* (m1k1o/neko)"]
        SQ2["egress-proxy :3128"]
    end

    C --> A1
    A2 --> CB
    A2 --> DP
    CB --> SQ1
    NK --> SQ2
    C2 -.-> NK
```

### Production Host Firewall Hardening (`DOCKER-USER`)
Even though every Neko chamber receives `HTTP_PROXY=http://egress-proxy:3128` and `HTTPS_PROXY=http://egress-proxy:3128`, sophisticated malware may attempt direct sockets bypassing proxy environment variables. On production Linux hosts, enforce egress containment in the `DOCKER-USER` iptables chain so only `egress-proxy` can initiate outbound connections from `ninelives_detonation_net`:

```bash
# Example production egress lock-down (adjust bridge interface name from `docker network inspect`)
# Allow established WebRTC/HTTP replies and Squid proxy traffic; drop arbitrary outbound from detonation bridge.
iptables -I DOCKER-USER -i br-<detonation_net_id> -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -I DOCKER-USER -i br-<detonation_net_id> -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16 -j DROP
```

---

## 3. End-to-End Detonation Lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant S as Microsoft Sentinel
    participant A as NineLives API (.NET 11 AOT)
    participant G as SSRF Guard & Pre-Flight
    participant CB as Cyberbro (internal_net)
    participant DP as Docker Socket Proxy
    participant NK as Ephemeral Neko Chamber
    participant R as ChamberReaperService

    S->>A: POST /api/v1/sentinel/incidents/ingest (HMAC-SHA256 + X-Api-Key)
    A->>A: Verify HMAC signature, timestamp window & RBAC (SoarAutomation)
    A->>A: Extract & defang IOCs (URL, Domain, IP, SHA256, Email, CVE)
    A->>G: Validate target URL against RFC1918/IMDS/Loopback denylist
    G-->>A: Safe public IP + Redirect chain + TLS cert + Phishing risk score
    A->>CB: Submit extracted IOCs to internal Cyberbro engine
    CB-->>A: Aggregated multi-engine CTI verdicts
    A->>DP: POST /v1.47/containers/create (ninelives-chm-*, 2GB RAM, 512 PIDs, Squid proxy)
    DP->>NK: Start ephemeral Firefox / Chromium / TorBrowser container
    A->>A: Append SHA-256 hash-chained audit entry & save case in SQLite
    A-->>S: Write back Incident Comment + STIX TI Indicators + Chamber URL
    A-->>S: Ship AuditEntry batch to NineLivesAudit_CL via DCR

    Note over NK,R: Analyst inspects threat live via WebRTC; TTL expires or analyst clicks "Burn Life"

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
| `NineLives.Security` | AOT-native SAML 2.0 Service Provider (`ExclusiveXmlCanonicalizer`, `XmlDsigVerifier`), AES-256-GCM session & chamber tokens, HMAC-SHA256 webhook verification, SSRF guard, phishing pre-flight inspector, static YARA-style artifact analyzer, IOC extractor/defanger, and SHA-256 audit hash chain. |
| `NineLives.Orchestrator` | Hardened `NekoChamberOrchestrator` (direct Docker Engine HTTP API v1.47 over `docker-proxy`), `ChamberReaperService` background TTL reaper, `CyberbroClient`, `SentinelSoarClient` (Comments, STIX TI, DCR audit export), and `SqliteAuditAndCaseStore`. |
| `NineLives.Api` | Minimal API endpoints, RBAC authorization policies, security headers middleware, rate limiting, and embedded SOC console UI compiled into a single Native AOT executable. |

### Native AOT & Chiseled Image Footprint
- **Base Runtime:** `mcr.microsoft.com/dotnet/runtime-deps:11.0-resolute-chiseled`
- **Build Flags:** `/p:PublishAot=true /p:InvariantGlobalization=true /p:StripSymbols=true` + `<OptimizationPreference>Size</OptimizationPreference>`
- **Runtime Characteristics:**
  - Sub-50ms cold start time with zero JIT compiler at runtime (eliminating RWX memory pages in the API process).
  - Zero reflection-based JSON serialization (100% `JsonSerializerContext` source generation).
  - No `/bin/sh`, `bash`, `curl`, `wget`, or `apt` inside the container image — post-exploitation "living off the land" binaries do not exist.
  - Strictly non-root execution (`USER $APP_UID`, UID `1654`) with read-only root filesystem (`read_only: true`), `cap_drop: [ALL]`, and `no-new-privileges:true`.

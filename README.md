<p align="center">
  <img src="./docs/assets/ninelives-banner.png" alt="NineLives: Burn a life, not an endpoint." width="100%" />
</p>

# NineLives Cyber SOAR

> ***"Burn a life, not an endpoint."***

[![.NET 11 Native AOT](https://img.shields.io/badge/.NET_11-Native_AOT-512BD4?logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![Chiseled Distroless](https://img.shields.io/badge/Container-Chiseled_Non--Root-0db7ed?logo=docker&logoColor=white)](./Dockerfile)
[![Microsoft Sentinel](https://img.shields.io/badge/SIEM%2FSOAR-Microsoft_Sentinel-0078D4?logo=microsoftazure&logoColor=white)](./docs-site/integrations/sentinel-soar.md)
[![SAML 2.0 SSO](https://img.shields.io/badge/SSO-SAML_2.0_Entra_ID-00A4EF)](./docs-site/integrations/saml-entra-id.md)
[![Documentation](https://img.shields.io/badge/Docs-GitHub_Pages-0C66E4?logo=githubpages&logoColor=white)](https://jusso-dev.github.io/ninelives/)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-green.svg)](./LICENSE)

**NineLives** (`jusso-dev/ninelives`) is a security-first, **.NET 11 Native AOT** Cyber SOAR and Ephemeral **Kasm Workspaces Community Edition** Browser Detonation Platform engineered for SOC teams running **Microsoft Sentinel**, **Cyberbro** CTI enrichment, and **Enterprise SAML 2.0 SSO**.

Instead of analysts clicking phishing links or inspecting suspicious payloads on corporate endpoints or shared static sandboxes, NineLives automates pre-flight inspection, enriches IOCs through an air-gapped Cyberbro sidecar, provisions disposable **Kasm Workspaces CE** browser sessions (Firefox, Chromium, or Tor Browser) streamed over KasmVNC via the Kasm Developer API, provides **`PlatformAdmin` workspace quarantine controls** to isolate suspect sessions immediately, writes findings and STIX Threat Intelligence back to Microsoft Sentinel, and **destroys the session** on TTL expiry or one click.

## Architecture Overview

![NineLives Enterprise Microsoft Azure Hosting Architecture](./docs/diagrams/azure-hosting-architecture.png)

For full **Azure Enterprise** and **Homelab Docker Compose** network segmentation, Kasm Workspaces CE detonation and quarantine sequence flows, and Native AOT design details, see [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md). For the formal **STRIDE Threat Model**, Data Flow Diagram, and verified security audit remediations (`TM-01` to `TM-07`), see [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md).

## Admin Workspace Quarantine & Containment Controls

NineLives includes dedicated **`PlatformAdmin`-only workspace quarantine controls** (`chambers:quarantine`) so security administrators can contain a compromised or misbehaving detonation workspace without disrupting the rest of the SOC:

- **Single-Workspace or Bulk Quarantine:** Quarantine an individual running Kasm CE workspace via the **Quarantine** action in the Detonation Chambers table (`POST /api/v1/chambers/{chamberId}/quarantine`) or freeze every active session at once via the **Admin Workspace Containment** bar (`Quarantine All Running`) with a custom containment reason.
- **Immediate Analyst Access Lockout:** The moment a workspace enters `Quarantined` status, NineLives blocks new ephemeral token issuance (`423 Locked` on `/api/v1/chambers/{chamberId}/token`) and denies reverse-proxy `forward_auth` checks (`403 Forbidden` on `/api/v1/chambers/{chamberId}/authorize`), while keeping the session counted against concurrency quotas and automatic TTL reaping.
- **Forensic Hold, Release, or Burn:** Admins can inspect the quarantined workspace metadata (`quarantinedBy`, `quarantinedAtUtc`, `quarantineReason`), optionally terminate the upstream container immediately (`terminateUpstreamSession: true`), restore analyst access via **Release** (`POST /api/v1/chambers/{chamberId}/release`), or permanently destroy the container via **Burn Life**.
- **Tamper-Evident Audit Trail:** Every quarantine, access denial, release, and burn event is cryptographically chained in SQLite (`chamber.quarantine`, `chamber.access_token.denied`, `chamber.authorize.denied`, `chamber.quarantine.released`, `chamber.burn`) and exportable to Microsoft Sentinel (`NineLivesAudit_CL`) or CEF.

## Enterprise Control Plane & Live Kasm Workspaces Preview

Benchmarked against **10 leading enterprise control planes** (ServiceNow Next Experience, Jira Service Management / Confluence, Kasm Workspaces, Microsoft Sentinel, CrowdStrike Falcon, Cloudflare Zero Trust, Okta / Microsoft Entra, Cortex XSOAR, Datadog / Elastic Security, and VirusTotal Enterprise). See [`design.md`](./design.md).

| Zero-Leak Enterprise SSO Portal | Operations Control Plane Overview |
| :---: | :---: |
| ![Enterprise SSO Portal Gate](./docs/screenshots/01-sso-gate.png) | ![Operations Control Plane Overview](./docs/screenshots/02-control-plane-overview.png) |

| Admin Workspace Quarantine & Live Kasm CE Chambers | Tabbed Case Inspector Drawer |
| :---: | :---: |
| ![Live Kasm CE Chambers & Admin Quarantine Controls](./docs/screenshots/03-kasm-chambers-and-cases.png) | ![Tabbed Case Inspector Slide-Over Drawer](./docs/screenshots/04-case-inspector-drawer.png) |

| Live Kasm Workspaces CE: Anti-Fingerprint Firefox (KasmVNC Control Panel) | Live Kasm Workspaces CE: Isolated Brave (CISA KEV Triage) |
| :---: | :---: |
| ![Live Kasm CE Anti-Fingerprint Firefox Session](./docs/screenshots/07-live-kasm-firefox-workspace.png) | ![Live Kasm CE Isolated Brave Session](./docs/screenshots/08-live-kasm-brave-threat-intel.png) |

| Global `⌘K` Command Palette | Expandable Audit Ledger & RBAC Matrix |
| :---: | :---: |
| ![Global Command Palette](./docs/screenshots/05-command-palette.png) | ![Expandable Hash-Chained Audit Ledger & RBAC](./docs/screenshots/06-audit-and-rbac.png) |

## Feature Matrix

| Capability | Details |
| :--- | :--- |
| **Enterprise Security Operations Portal** | Benchmarked against 10 enterprise control planes (ServiceNow, Jira/Confluence, Kasm Workspaces, Microsoft Sentinel, CrowdStrike, Cloudflare Zero Trust, Okta/Entra, Cortex XSOAR, Datadog/Elastic, VirusTotal): full-bleed docked sidebar shell, global `⌘K` Command Palette, Okta-style Session Account Popover, Kasm CE one-click browser profile launcher cards with live TTL countdowns, `PlatformAdmin` workspace quarantine bar, faceted incident queue with visual risk meters, tabbed slide-over Case Inspector, expandable hash-chained Audit Ledger rows, and strict CSP compliance (zero external CDNs). |
| **Kasm Workspaces CE Detonation Backend** | Provisions disposable isolated browser sessions (`Firefox`, `Chromium`, `TorBrowser`) via the Kasm Workspaces Community Edition Developer API (`get_images`, `request_kasm`, `get_kasm_status`, `destroy_kasm`), auto-discovers enabled browser images, streams over KasmVNC, enforces SSRF and concurrency guards, and reaps expired sessions automatically (`ChamberReaperService`). Optional legacy Docker/`m1k1o/neko` fallback remains available via `Kasm:Enabled=false`. |
| **Admin Workspace Quarantine Controls** | `PlatformAdmin`-exclusive (`chambers:quarantine`) containment controls for single-session or bulk quarantine (`POST /api/v1/chambers/{chamberId}/quarantine`), immediate `423 Locked` / `403 Forbidden` analyst lockout, forensic hold release (`/release`), hard upstream termination, and SHA-256 hash-chained audit logging. |
| **Cyberbro CTI Enrichment** | Runs `ghcr.io/stanfrbd/cyberbro` without host ports, because it has no authentication of its own. Only NineLives reaches it, over an `internal: true` network, and it asks the intelligence services through the egress proxy. Multi-engine enrichment (VirusTotal, AbuseIPDB, ThreatFox, Google Safe Browsing, RDAP/WHOIS, MDE) is behind NineLives RBAC. |
| **Pre-Flight Phishing & Static Artefact Analysis** | SSRF-guarded URL redirect-chain inspection, TLS certificate inspection, punycode/IDN detection, IOC extraction and automatic defanging, plus static binary/script analysis (SHA-256/SHA-1/MD5, Shannon entropy, magic bytes, YARA-style heuristic rules, carved IOCs). |
| **Microsoft Sentinel Bidirectional SOAR** | Deployable Azure Logic App ARM templates ([Phishing Auto-Triage](./deploy/sentinel/NineLives-AutoTriage-Phishing.json), [Malware Detonation](./deploy/sentinel/NineLives-Malware-Detonation.json), [Emails that Users Report in Outlook](./deploy/sentinel/NineLives-Reported-Email.json)), HMAC-SHA256 webhook verification, automated Incident Comments, STIX 2.1 Threat Intelligence upload, and Azure Monitor DCR audit ingestion (`NineLivesAudit_CL`) plus a KQL hunting pack. |
| **Microsoft Defender XDR Response** | Finds the devices, users and mailboxes in your tenant that already met a case's indicators (Microsoft Graph advanced hunting), reports them in the Sentinel incident, and lets a `PlatformAdmin` block indicators on every managed device. Blocks need a reason and a confirmation, expire automatically, and refuse shared platforms and your own domains. See the [Defender guide](https://jusso-dev.github.io/ninelives/integrations/defender). |
| **MITRE ATT&CK & STIX 2.1** | Maps analysis evidence to ATT&CK techniques and exports any case as a STIX 2.1 bundle. |
| **Enterprise SAML 2.0 SSO & RBAC** | AOT-native SAML 2.0 Service Provider with hardened Exclusive XML Canonicalisation (`xml-exc-c14n#`), pinned-certificate XMLDSig verification (XSW/XXE/replay defences), Entra ID security group GUID -> role mapping, and AES-256-GCM encrypted `__Host-` session cookies. |
| **Tamper-Evident Audit Ledger** | Every action is SHA-256 hash-chained in SQLite, exportable in JSONL/CEF, verifiable via API and Sentinel KQL analytics. |
| **Zero-JIT Chiseled Native AOT** | Single native Linux binary built with `.NET 11` (`PublishAot=true`, `StripSymbols=true`, `InvariantGlobalization=true`) running on `runtime-deps:11.0-resolute-chiseled` as non-root `USER $APP_UID` with `read_only: true` and `cap_drop: [ALL]`. |

## Quickstart

### Option 1: Docker Compose (Local Development + Built-In SAML 2.0 Test IdP)

```bash
git clone https://github.com/jusso-dev/ninelives.git
cd ninelives

# Copy environment template (never commit .env!)
cp .env.example .env

# Launch full stack + local test SAML 2.0 IdP on http://localhost:8081
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

- **NineLives API & SOC Console:** `http://localhost:8080`
- **Health Endpoint:** `http://localhost:8080/healthz`
- **Local SAML 2.0 IdP:** `http://localhost:8081` (`user1`/`user1pass` -> `SocAnalyst`, `user2`/`user2pass` -> `PlatformAdmin`)

### Option 2: Production Hardened Deployment (with Kasm Workspaces CE)

```bash
cp .env.example .env
# 1. Set SECURITY_SESSION_ENCRYPTION_KEY_BASE64=$(openssl rand -base64 32)
# 2. Configure NINELIVES_DOMAIN, SAML2_* (Entra ID), SENTINEL_*, and Kasm CE Developer API:
#    KASM_ENABLED=true
#    KASM_BASE_URL=https://kasm.example.com
#    KASM_PUBLIC_BASE_URL=https://kasm.example.com
#    KASM_API_KEY=...
#    KASM_API_KEY_SECRET=...
#    CADDY_TLS_DIRECTIVE=        (empty: a certificate from Let's Encrypt instead of one that Caddy signs itself)
# Upgrading an older stack? Remove its Docker socket proxy first: docker rm -f ninelives-docker-proxy
docker compose up -d --build
```

The [quickstart](./docs-site/getting-started/quickstart.md) has every setting, the permissions of the API key, and how to [run Kasm on the same host](./docs-site/getting-started/quickstart.md#kasm-on-the-same-host) for a trial.

### Option 3: Build & Test Locally with .NET 11 SDK & Playwright E2E

```bash
dotnet restore NineLives.slnx
dotnet test NineLives.slnx --configuration Release

# Run full Playwright Chromium E2E suite (enterprise journeys: SSO, RBAC, detonation, quarantine, Sentinel HMAC, case handling, reported emails, responsive layout)
cd tests/e2e
npm ci
npx playwright install chromium
npm run typecheck
npx playwright test

cd ../..

# Test the production container image (Native AOT, read-only, no capabilities, behind Caddy)
docker build -t ninelives:ci-test . && scripts/smoke-container.sh ninelives:ci-test

# Compile Native AOT binary locally
dotnet publish src/NineLives.Api/NineLives.Api.csproj \
  -c Release \
  /p:PublishAot=true \
  /p:InvariantGlobalization=true \
  /p:StripSymbols=true
```

## API Reference

| Method & Endpoint | Required Role / Auth | Purpose |
| :--- | :--- | :--- |
| `GET /healthz` | Public | Liveness, runtime, Native AOT status, active chamber count (authenticated only), and integration status. |
| `GET /readyz` | Public | Verifies SHA-256 audit hash-chain integrity (`503` on tamper). |
| `GET /metrics` | `SocViewer`+ (when auth-gated) | Prometheus metrics for active chambers, quarantined chambers, cases, audit entries, chain validity, and uptime. |
| `GET /saml/metadata` | Public | SAML 2.0 Service Provider Metadata XML for Entra ID / Okta / Ping import (alias: `/api/auth/saml/metadata`). |
| `GET /saml/login` | Public | Initiates SP-initiated SAML 2.0 `AuthnRequest` redirect to configured IdP (alias: `/api/auth/saml/login`). |
| `POST /saml/acs` | SAML Assertion | Assertion Consumer Service: verifies XMLDSig, prevents XSW/replay, and issues AES-256-GCM session cookies. |
| `GET /api/v1/auth/status` | Session / Public | Returns SAML configuration state, active principal, and resolved RBAC permissions. |
| `POST /api/v1/auth/dev-login` | Dev Only (`EnableDevBootstrapAuth=true`) | Local developer session bootstrap (hard-disabled in production). |
| `POST /api/v1/auth/logout` | Authenticated | Clears session cookie and logs audit event. |
| `GET /api/v1/rbac/me` | Authenticated | Returns the caller's resolved roles and granular permission list. |
| `GET /api/v1/rbac/matrix` | `PlatformAdmin` | Returns enterprise RBAC role definitions, Entra ID App Role mappings, and group-to-role bindings. |
| `GET /api/v1/cases` | `SocViewer`+ | Lists investigation cases with risk scores, verdicts, and linked chambers. |
| `POST /api/v1/cases` | `SocAnalyst`+ | Creates a case, extracts IOCs, runs phishing inspection and Cyberbro enrichment, optionally launches a chamber (`DetonationOperator`+). |
| `GET /api/v1/cases/{caseId}` | `SocViewer`+ | Retrieves full case dossier including Cyberbro report, phishing telemetry, artefact analyses, and chambers. |
| `GET /api/v1/cases/queue` | `SocViewer`+ | Searches and filters every case by status, assignee, verdict or indicator. |
| `PATCH /api/v1/cases/{caseId}` | `SocAnalyst`+ | Assigns, annotates, closes or reopens a case, with conflict detection. |
| `POST /api/v1/inspect/url` | `SocAnalyst`+ | SSRF-guarded pre-flight phishing URL and TLS inspection. |
| `POST /api/v1/enrich/cyberbro` | `SocAnalyst`+ | Extracts IOCs and queries the internal Cyberbro CTI engine. |
| `GET /cyberbro` | `SocAnalyst`+ (`enrich:cyberbro`) | RBAC-gated live proxy to the air-gapped Cyberbro interactive workbench (with dry-run fallback when disabled). |
| `POST /api/v1/artifacts/analyze` | `SocAnalyst`+ | Static malware/script analysis (hashes, entropy, YARA-style rules, carved IOCs). |
| `GET /api/v1/chambers` | `SocViewer`+ | Lists active, quarantined, or historical ephemeral detonation chambers. |
| `POST /api/v1/chambers/launch` | `DetonationOperator`+ | Provisions an isolated **Kasm Workspaces CE** browser session (`Firefox`, `Chromium`, `TorBrowser`) via `request_kasm` (or legacy Neko when `Kasm:Enabled=false`). |
| `POST /api/v1/chambers/{chamberId}/token` | `DetonationOperator`+ | Issues a short-lived AES-256-GCM chamber access token while preserving Kasm SPA `#/connect/kasm/...` URL fragments (`423 Locked` when quarantined). |
| `GET /api/v1/chambers/{chamberId}/authorize` | Chamber Token / `DetonationOperator`+ | Reverse-proxy `forward_auth` endpoint validating ephemeral chamber access tokens or operator sessions (`403 Forbidden` when quarantined). |
| `POST /api/v1/chambers/{chamberId}/quarantine` | `PlatformAdmin` (`chambers:quarantine`) | Immediately quarantines a workspace, locks analyst access (`423`/`403`), optionally terminates the upstream container, and logs a hash-chained `chamber.quarantine` entry. |
| `POST /api/v1/chambers/{chamberId}/release` | `PlatformAdmin` (`chambers:quarantine`) | Releases a quarantined workspace back to `Running` state if its TTL has not expired, logging `chamber.quarantine.released`. |
| `POST /api/v1/chambers/{chamberId}/burn` | `DetonationOperator`+ | Immediately terminates and removes the Kasm CE session (`destroy_kasm`, `force: true`) or legacy container ("burns a life"). |
| `POST /api/v1/sentinel/incidents/ingest` | HMAC-SHA256 / `SoarAutomation` | Microsoft Sentinel Logic App webhook for automated triage, detonation, and write-back. |
| `POST /api/v1/sentinel/cases/{caseId}/writeback` | `SocAnalyst`+ | Writes case summary and STIX indicators back to Microsoft Sentinel. |
| `GET /api/v1/audit` | `SocViewer`+ (`audit:read`) | Queries tamper-evident hash-chained audit ledger with chain health summary. |
| `GET /api/v1/audit/verify` | `SocViewer`+ (`audit:read`) | Cryptographically re-verifies the entire SHA-256 audit hash chain. |
| `GET /api/v1/audit/export/cef` | `SocAnalyst`+ (`audit:export`) | Exports hash-chained audit entries in ArcSight/Sentinel CEF format. |

## Documentation & Guides

- **Exhaustive GitHub Pages Documentation Site (All Roles, User Actions, Screenshots & API):** [https://jusso-dev.github.io/ninelives/](https://jusso-dev.github.io/ninelives/) *(source in [`docs-site/`](./docs-site/))*
- **Operations Runbook (go-live checklist, monitoring, backup, restore, upgrades):** [`docs-site/getting-started/operations.md`](./docs-site/getting-started/operations.md)
- **Changelog (what to know before you upgrade):** [`CHANGELOG.md`](./CHANGELOG.md)
- **Enterprise Portal Design System:** [`design.md`](./design.md)
- **System & Azure Hosting Architecture:** [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
- **STRIDE Threat Model, DFD & Security Audit (`TM-01` to `TM-07`):** [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md)
- **Microsoft Entra ID SAML 2.0 SSO Guide:** [`docs-site/integrations/saml-entra-id.md`](./docs-site/integrations/saml-entra-id.md)
- **Microsoft Sentinel SOAR Playbooks & Audit DCR:** [`docs-site/integrations/sentinel-soar.md`](./docs-site/integrations/sentinel-soar.md)
- **Security Policy & Vulnerability Reporting:** [`SECURITY.md`](./SECURITY.md)
- **Sentinel KQL Analytics & Hunting Pack:** [`deploy/sentinel/kql/ninelives-hunting.kql`](./deploy/sentinel/kql/ninelives-hunting.kql)

## Security Highlights

- **Verified Threat-Model Hardening (`TM-01` to `TM-07`):** Mandatory Caddy `forward_auth` chamber authorisation (`/api/v1/chambers/{chamberId}/authorize`), `PlatformAdmin` workspace quarantine controls (`/quarantine` and `/release`), dedicated `cti_egress_net` (`10.219.4.0/28`) isolation for Cyberbro, `Dns=["127.0.0.1"]` sinkhole on legacy Neko chambers, `CsrfOriginValidationMiddleware`, single-use Sentinel HMAC replay cache, Markdown-sanitised Sentinel comments, auth-gated `/metrics`, and `TrustedProxyCidrs` real client IP extraction.
- **No Direct Docker Socket:** With **Kasm Workspaces CE** enabled (default), `ninelives-api` communicates strictly over HTTPS with the Kasm Developer API (`get_images`, `request_kasm`, `get_kasm_status`, `destroy_kasm`) and needs zero Docker socket access. For optional legacy Docker/`m1k1o/neko` deployments (`Kasm:Enabled=false`), `ninelives-api` talks only to `tecnativa/docker-socket-proxy` (started with `docker compose --profile neko up -d`) over a network no other service joins, with `EXEC=0`, `SECRETS=0`, `IMAGES=0`, `VOLUMES=0`, `SYSTEM=0`, `SWARM=0`, `BUILD=0`.
- **Egress Control:** Link inspection, Cyberbro and legacy Neko chambers go through hardened Squid 6 (`deploy/squid/squid.conf`), which logs as JSON. Kasm sessions run on the Kasm host: route them through Squid, Azure Firewall or a web filter there. The rules block RFC1918, `10.219.0.0/16`, loopback, IPv6 ULA, Tailnet, and cloud metadata (`169.254.169.254`).
- **Chiseled Non-Root API:** No shell, no curl, no JIT, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`.
- **Cryptographic Integrity:** SHA-256 hash-chained audit ledger mirrored to Microsoft Sentinel `NineLivesAudit_CL` with automated chain-break KQL detection.

## Licence

MIT Licence. Copyright (c) 2026 Justin Middler (`jusso-dev`). See [`LICENSE`](./LICENSE).

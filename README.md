<p align="center">
  <img src="./docs/assets/ninelives-banner.png" alt="NineLives: Burn a life, not an endpoint. The overview of the console with cases that wait for an owner." width="100%" />
</p>

# NineLives

**Triage and browser isolation for security teams that work with Microsoft Sentinel and Defender.**

[![Documentation](https://img.shields.io/badge/Docs-GitHub_Pages-0B5CD7)](https://jusso-dev.github.io/ninelives/)
[![Microsoft Sentinel](https://img.shields.io/badge/Microsoft-Sentinel-0B5CD7)](./docs-site/integrations/sentinel-soar.md)
[![Microsoft Defender](https://img.shields.io/badge/Microsoft-Defender_XDR-0B5CD7)](./docs-site/integrations/defender.md)
[![SAML 2.0](https://img.shields.io/badge/SSO-SAML_2.0-0B5CD7)](./docs-site/integrations/saml-entra-id.md)
[![.NET 11 Native AOT](https://img.shields.io/badge/.NET_11-Native_AOT-101F38)](https://dotnet.microsoft.com/)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-101F38)](./LICENSE)

Somebody reports a suspicious email. NineLives reads it, its attachments and its links, says whether it is malicious and why, and names what it could not check. A page that nobody should open on their own computer opens in a disposable browser, which is destroyed after use.

| | |
| :--- | :--- |
| **Triage** | Reported emails, files, links and text become cases, with a verdict, the reasons for it, and the MITRE ATT&CK techniques behind it. Incidents from Sentinel arrive on their own. |
| **Isolation** | Firefox, Chromium or Tor Browser in [Kasm Workspaces](https://www.kasmweb.com/), with a time limit, one-click destruction, and a quarantine that locks a session for an investigation. |
| **Response** | Findings go back to the Sentinel incident. Defender shows who already met an indicator or got the same email, and blocks it on every device. |
| **Evidence** | Every action is in a hash-chained ledger that can be checked without NineLives. Each case can be exported as a report, as STIX 2.1 or as JSON. |

**What it is not:** NineLives reads files and never runs them, so it does not replace a sandbox that shows what a program does. A chamber is a browser for links. There is one server with one database, and no cluster. For a company, the browsers need a [paid licence of Kasm](#status-and-help).

[Quickstart](#quickstart) · [Documentation](https://jusso-dev.github.io/ninelives/) · [Threat model](./docs/THREAT_MODEL.md) · [Changelog](./CHANGELOG.md)

## The console

| Every verdict comes with its reasons | The queue, with the riskiest case first |
| :---: | :---: |
| ![An open case with the reasons for its verdict](./docs-site/public/screenshots/04-case-inspector-drawer.png) | ![The queue of cases with verdicts and risk scores](./docs-site/public/screenshots/17-investigation-cases-queue.png) |

| Disposable browsers | Who has met an indicator, and what is blocked |
| :---: | :---: |
| ![The list of isolated browsers](./docs-site/public/screenshots/03-kasm-chambers-and-cases.png) | ![Devices and users that met the indicators of a case](./docs-site/public/screenshots/21-exposure-and-response.png) |

| An isolated Firefox, streamed from Kasm Workspaces | A sealed record of every action |
| :---: | :---: |
| ![A Firefox session in Kasm Workspaces with its control panel open](./docs-site/public/screenshots/07-live-kasm-firefox-workspace.png) | ![The audit ledger with an entry opened](./docs-site/public/screenshots/06-audit-and-rbac.png) |

## Architecture

![NineLives Enterprise Microsoft Azure Hosting Architecture](./docs/diagrams/azure-hosting-architecture.png)

For full **Azure Enterprise** and **Homelab Docker Compose** network segmentation, Kasm Workspaces CE detonation and quarantine sequence flows, and Native AOT design details, see [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md). For the formal **STRIDE Threat Model**, Data Flow Diagram, and what the project's own reviews have found (`TM-01` to `TM-07`), see [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md).

## Capabilities

| Capability | Details |
| :--- | :--- |
| **Console** | Workspaces for cases, triage, threat intelligence, isolated browsers, the ledger and access control. `⌘K` finds cases and commands. Works with a keyboard and a screen reader (checked against WCAG 2.2 AA in CI), from 320 px on, without anything from another server. |
| **Kasm Workspaces CE Detonation Backend** | Provisions disposable isolated browser sessions (`Firefox`, `Chromium`, `TorBrowser`) via the Kasm Workspaces Community Edition Developer API (`get_images`, `request_kasm`, `get_kasm_status`, `destroy_kasm`), auto-discovers enabled browser images, streams over KasmVNC, enforces SSRF and concurrency guards, and reaps expired sessions automatically (`ChamberReaperService`). Optional legacy Docker/`m1k1o/neko` fallback remains available via `Kasm:Enabled=false`. |
| **Admin Workspace Quarantine Controls** | `PlatformAdmin`-exclusive (`chambers:quarantine`) containment controls for single-session or bulk quarantine (`POST /api/v1/chambers/{chamberId}/quarantine`), immediate `423 Locked` / `403 Forbidden` analyst lockout, forensic hold release (`/release`), hard upstream termination, and SHA-256 hash-chained audit logging. |
| **Cyberbro CTI Enrichment** | Runs `ghcr.io/stanfrbd/cyberbro` without host ports, because it has no authentication of its own. Only NineLives reaches it, over an `internal: true` network, and it asks the intelligence services through the egress proxy. Multi-engine enrichment (VirusTotal, AbuseIPDB, ThreatFox, Google Safe Browsing, RDAP/WHOIS, MDE) is behind NineLives RBAC. |
| **Pre-Flight Phishing & Static Artefact Analysis** | SSRF-guarded URL redirect-chain inspection, TLS certificate inspection, punycode/IDN detection, IOC extraction and automatic defanging, plus static binary/script analysis (SHA-256/SHA-1/MD5, Shannon entropy, magic bytes, YARA-style heuristic rules, carved IOCs). |
| **Microsoft Sentinel Bidirectional SOAR** | Deployable Azure Logic App ARM templates ([Phishing Auto-Triage](./deploy/sentinel/NineLives-AutoTriage-Phishing.json), [Malware Alerts](./deploy/sentinel/NineLives-Malware-Detonation.json), [Emails that Users Report in Outlook](./deploy/sentinel/NineLives-Reported-Email.json)), HMAC-SHA256 webhook verification, automated Incident Comments, STIX 2.1 Threat Intelligence upload, and Azure Monitor DCR audit ingestion (`NineLivesAudit_CL`) plus a KQL hunting pack. |
| **Microsoft Defender XDR Response** | Finds the devices, users and mailboxes in your tenant that already met a case's indicators (Microsoft Graph advanced hunting), reports them in the Sentinel incident, and lets a `PlatformAdmin` block indicators on every managed device. Blocks need a reason and a confirmation, expire automatically, and refuse shared platforms and your own domains. See the [Defender guide](https://jusso-dev.github.io/ninelives/integrations/defender). |
| **Messages to Microsoft Teams** | Tells a channel about a dangerous case that a playbook has brought in and nobody has yet. A campaign is one message, and the words of the sender cannot become a link in it. |
| **MITRE ATT&CK & STIX 2.1** | Maps analysis evidence to ATT&CK techniques and exports any case as a STIX 2.1 bundle. |
| **Enterprise SAML 2.0 SSO & RBAC** | AOT-native SAML 2.0 Service Provider with hardened Exclusive XML Canonicalisation (`xml-exc-c14n#`), pinned-certificate XMLDSig verification (XSW/XXE/replay defences), Entra ID security group GUID -> role mapping, and AES-256-GCM encrypted `__Host-` session cookies. |
| **Tamper-Evident Audit Ledger** | Every action is SHA-256 hash-chained in SQLite, exportable in JSONL/CEF, verifiable via API and Sentinel KQL analytics. |
| **Zero-JIT Chiseled Native AOT** | Single native Linux binary built with `.NET 11` (`PublishAot=true`, `StripSymbols=true`, `InvariantGlobalization=true`) running on `runtime-deps:11.0-resolute-chiseled` as non-root `USER $APP_UID` with `read_only: true` and `cap_drop: [ALL]`. |

## Status and help

There is no released version yet. `main` is tested on every change, and what changed for you is in the [changelog](./CHANGELOG.md). It is a project of one person, without commercial support. Ask questions and report problems as [issues](https://github.com/jusso-dev/ninelives/issues), and vulnerabilities as [SECURITY.md](./SECURITY.md) says.

**Try the parts that you need in your own tenant before you rely on them.** So far, they were tested like this:

| Part | Tested with |
| :--- | :--- |
| The console, the API, the ledger, backups and upgrades | Automated tests, real browsers, and the containers as they are shipped |
| Sign-in | A test identity provider, and not with a real Entra ID tenant |
| Sentinel and its playbooks | Stand-ins for Azure. The queries were checked with Microsoft's own parser. |
| Defender, also the search in mailboxes and removing emails | Stand-ins that answer as Microsoft's documentation says |
| Messages to Teams | A stand-in |
| Kasm Workspaces | A real server with an earlier version, and a stand-in since |
| Cyberbro | The real program, without keys for the services behind it |

**How good the verdicts are** was measured for ordinary mail and files, and [not for real phishing](./docs-site/getting-started/overview.md#how-good-are-the-verdicts). Reports shows it for your own cases.

**What it costs to run** is in the [quickstart](./docs-site/getting-started/quickstart.md#what-it-costs). NineLives itself is free, but Kasm's Community Edition is only for tests, non-profit organisations and non-commercial use.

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
| `GET /metrics` | A token of its own, or `SocViewer`+ | Prometheus metrics for chambers, cases, connections, disk space and the audit ledger. |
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
- **STRIDE Threat Model, with what the project's own reviews have found (`TM-01` to `TM-38`):** [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md)
- **Microsoft Entra ID SAML 2.0 SSO Guide:** [`docs-site/integrations/saml-entra-id.md`](./docs-site/integrations/saml-entra-id.md)
- **Microsoft Sentinel SOAR Playbooks & Audit DCR:** [`docs-site/integrations/sentinel-soar.md`](./docs-site/integrations/sentinel-soar.md)
- **Personal Data (what is kept, where it goes, how it is deleted):** [`docs-site/architecture/personal-data.md`](./docs-site/architecture/personal-data.md)
- **Security Policy & Vulnerability Reporting:** [`SECURITY.md`](./SECURITY.md)
- **Sentinel KQL Analytics & Hunting Pack:** [`deploy/sentinel/kql/ninelives-hunting.kql`](./deploy/sentinel/kql/ninelives-hunting.kql)

## Security Highlights

- **Threat-Model Hardening:** Mandatory Caddy `forward_auth` chamber authorisation (`/api/v1/chambers/{chamberId}/authorize`), `PlatformAdmin` workspace quarantine controls (`/quarantine` and `/release`), dedicated `cti_egress_net` (`10.219.4.0/28`) isolation for Cyberbro, `Dns=["127.0.0.1"]` sinkhole on legacy Neko chambers, `CsrfOriginValidationMiddleware`, single-use Sentinel HMAC replay cache, Markdown-sanitised Sentinel comments, auth-gated `/metrics`, and `TrustedProxyCidrs` real client IP extraction.
- **No Direct Docker Socket:** With **Kasm Workspaces CE** enabled (default), `ninelives-api` communicates strictly over HTTPS with the Kasm Developer API (`get_images`, `request_kasm`, `get_kasm_status`, `destroy_kasm`) and needs zero Docker socket access. For optional legacy Docker/`m1k1o/neko` deployments (`Kasm:Enabled=false`), `ninelives-api` talks only to `tecnativa/docker-socket-proxy` (started with `docker compose --profile neko up -d`) over a network no other service joins, with `EXEC=0`, `SECRETS=0`, `IMAGES=0`, `VOLUMES=0`, `SYSTEM=0`, `SWARM=0`, `BUILD=0`.
- **Egress Control:** Link inspection, Cyberbro and legacy Neko chambers go through hardened Squid 6 (`deploy/squid/squid.conf`), which logs as JSON. Kasm sessions run on the Kasm host: route them through Squid, Azure Firewall or a web filter there. The rules block RFC1918, `10.219.0.0/16`, loopback, IPv6 ULA, Tailnet, and cloud metadata (`169.254.169.254`).
- **Chiseled Non-Root API:** No shell, no curl, no JIT, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`.
- **Cryptographic Integrity:** SHA-256 hash-chained audit ledger mirrored to Microsoft Sentinel `NineLivesAudit_CL` with automated chain-break KQL detection.

## Licence

MIT Licence. Copyright (c) 2026 Justin Middler (`jusso-dev`). See [`LICENSE`](./LICENSE).

<p align="center">
  <img src="./docs/assets/ninelives-banner.png" alt="NineLives — Burn a life, not an endpoint." width="100%" />
</p>

# NineLives Cyber SOAR

> ***"Burn a life, not an endpoint."***

[![.NET 11 Native AOT](https://img.shields.io/badge/.NET_11-Native_AOT-512BD4?logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![Chiseled Distroless](https://img.shields.io/badge/Container-Chiseled_Non--Root-0db7ed?logo=docker&logoColor=white)](./Dockerfile)
[![Microsoft Sentinel](https://img.shields.io/badge/SIEM%2FSOAR-Microsoft_Sentinel-0078D4?logo=microsoftazure&logoColor=white)](./docs/SENTINEL_SOAR.md)
[![SAML 2.0 SSO](https://img.shields.io/badge/SSO-SAML_2.0_Entra_ID-00A4EF)](./docs/SAML_ENTRA_ID.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

**NineLives** (`jusso-dev/ninelives`) is a security-first, **.NET 11 Native AOT** Cyber SOAR & Ephemeral **`m1k1o/neko`** Browser Detonation Platform engineered for SOC teams running **Microsoft Sentinel**, **Cyberbro** CTI enrichment, and **Enterprise SAML 2.0 SSO**.

Instead of analysts clicking phishing links or inspecting suspicious payloads on corporate endpoints or shared static sandboxes, NineLives automates pre-flight inspection, enriches IOCs through an air-gapped Cyberbro sidecar, spins up hardened disposable `m1k1o/neko` browser chambers (Firefox, Chromium, or Tor Browser) streamed over WebRTC, writes findings + STIX Threat Intelligence back to Microsoft Sentinel, and **burns the chamber** on TTL expiry or one click.

---

## Architecture Overview

![NineLives Enterprise Microsoft Azure Hosting Architecture](./docs/diagrams/azure-hosting-architecture.png)

For full **Azure Enterprise** & **Homelab Docker Compose** network segmentation, detonation sequence flows, and Native AOT design details, see [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md). For the formal **STRIDE Threat Model**, Data Flow Diagram, and verified security audit remediations (`TM-01`–`TM-07`), see [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md).

---

## Feature Matrix

| Capability | Details |
| :--- | :--- |
| **Ephemeral Neko Detonation Chambers** | On-demand disposable `m1k1o/neko` containers (`Firefox`, `Chromium`, `TorBrowser`) with WebRTC UDP pool management, strict CPU/RAM/PID limits, Squid egress proxy containment, and automatic TTL reaping (`ChamberReaperService`). |
| **Air-Gapped Cyberbro CTI Enrichment** | Runs `ghcr.io/stanfrbd/cyberbro` strictly on an `internal: true` Docker network with zero host ports — neutralizing Cyberbro's lack of native authentication while exposing multi-engine enrichment (VirusTotal, AbuseIPDB, ThreatFox, URLhaus, Google Safe Browsing, RDAP/WHOIS, MDE) behind NineLives RBAC. |
| **Pre-Flight Phishing & Static Artifact Analysis** | SSRF-guarded URL redirect-chain inspection, TLS certificate inspection, punycode/IDN detection, IOC extraction & automatic defanging, plus static binary/script analysis (SHA-256/SHA-1/MD5, Shannon entropy, magic bytes, YARA-style heuristic rules, carved IOCs). |
| **Microsoft Sentinel Bidirectional SOAR** | Deployable Azure Logic App ARM templates ([Phishing Auto-Triage](./deploy/sentinel/NineLives-AutoTriage-Phishing.json), [Malware Detonation](./deploy/sentinel/NineLives-Malware-Detonation.json)), HMAC-SHA256 webhook verification, automated Incident Comments, STIX 2.1 Threat Intelligence upload, and Azure Monitor DCR audit ingestion (`NineLivesAudit_CL`) + KQL hunting pack. |
| **Enterprise SAML 2.0 SSO & RBAC** | AOT-native SAML 2.0 Service Provider with hardened Exclusive XML Canonicalization (`xml-exc-c14n#`), pinned-certificate XMLDSig verification (XSW/XXE/replay defenses), Entra ID security group GUID -> role mapping, and AES-256-GCM encrypted `__Host-` session cookies. |
| **Tamper-Evident Audit Ledger** | Every action is SHA-256 hash-chained in SQLite, exportable in JSONL/CEF, verifiable via API and Sentinel KQL analytics. |
| **Zero-JIT Chiseled Native AOT** | Single native Linux binary built with `.NET 11` (`PublishAot=true`, `StripSymbols=true`, `InvariantGlobalization=true`) running on `runtime-deps:11.0-resolute-chiseled` as non-root `USER $APP_UID` with `read_only: true` and `cap_drop: [ALL]`. |

---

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

### Option 2: Production Hardened Deployment

```bash
cp .env.example .env
# 1. Set SECURITY_SESSION_ENCRYPTION_KEY_BASE64=$(openssl rand -base64 32)
# 2. Configure NINELIVES_DOMAIN, SAML2_* (Entra ID), NEKO_WEBRTC_NAT1TO1, and SENTINEL_*
# 3. Pre-pull the Neko browser images you plan to allow (docker-proxy intentionally denies IMAGES=1):
docker pull ghcr.io/m1k1o/neko/firefox:latest
docker pull ghcr.io/m1k1o/neko/chromium:latest
docker pull ghcr.io/m1k1o/neko/tor-browser:latest

docker compose up -d --build
```

> **Note:** Because `docker-proxy` intentionally disables the Docker `IMAGES` API (`IMAGES=0`) for least privilege, pre-pull approved `m1k1o/neko` images on the Docker host prior to launching chambers.

### Option 3: Build & Test Locally with .NET 11 SDK

```bash
dotnet restore NineLives.slnx
dotnet test NineLives.slnx --configuration Release

# Compile Native AOT binary locally
dotnet publish src/NineLives.Api/NineLives.Api.csproj \
  -c Release \
  /p:PublishAot=true \
  /p:InvariantGlobalization=true \
  /p:StripSymbols=true
```

---

## API Reference

| Method & Endpoint | Required Role / Auth | Purpose |
| :--- | :--- | :--- |
| `GET /healthz` | Public | Liveness, runtime, Native AOT status, active chamber count, and integration status. |
| `GET /saml/metadata` | Public | SAML 2.0 Service Provider Metadata XML for Entra ID / Okta / Ping import. |
| `GET /saml/login` | Public | Initiates SP-initiated SAML 2.0 `AuthnRequest` redirect to configured IdP. |
| `POST /saml/acs` | SAML Assertion | Assertion Consumer Service — verifies XMLDSig, prevents XSW/replay, issues AES-256-GCM session cookie. |
| `GET /saml/status` | Session / Public | Returns SAML configuration state and currently authenticated principal. |
| `POST /api/v1/auth/dev-login` | Dev Only (`EnableDevBootstrapAuth=true`) | Local developer session bootstrap (hard-disabled in production). |
| `POST /api/v1/auth/logout` | Authenticated | Clears session cookie and logs audit event. |
| `GET /api/v1/cases` | `SocViewer`+ | Lists investigation cases with risk scores, verdicts, and linked chambers. |
| `POST /api/v1/cases` | `SocAnalyst`+ | Creates a case, extracts IOCs, runs phishing inspection & Cyberbro enrichment, optionally launches a chamber. |
| `GET /api/v1/cases/{caseId}` | `SocViewer`+ | Retrieves full case dossier including Cyberbro report, artifact analyses, and chambers. |
| `POST /api/v1/inspect/url` | `SocAnalyst`+ | SSRF-guarded pre-flight phishing URL & TLS inspection. |
| `POST /api/v1/enrich/iocs` | `SocAnalyst`+ | Extracts IOCs and queries the internal Cyberbro CTI engine. |
| `POST /api/v1/artifacts/analyze` | `SocAnalyst`+ | Static malware/script analysis (hashes, entropy, YARA-style rules, carved IOCs). |
| `GET /api/v1/chambers` | `SocViewer`+ | Lists active or historical ephemeral Neko detonation chambers. |
| `POST /api/v1/chambers` | `DetonationOperator`+ | Provisions an isolated `m1k1o/neko` browser chamber (`Firefox`, `Chromium`, `TorBrowser`). |
| `POST /api/v1/chambers/{chamberId}/token` | `DetonationOperator`+ | Issues a short-lived AES-256-GCM chamber access token. |
| `POST /api/v1/chambers/{chamberId}/burn` | `DetonationOperator`+ | Immediately kills and force-removes the detonation container ("burns a life"). |
| `POST /api/v1/sentinel/incidents/ingest` | HMAC-SHA256 / `SoarAutomation` | Microsoft Sentinel Logic App webhook for automated triage, detonation, and write-back. |
| `GET /api/v1/audit` | `PlatformAdmin` | Queries tamper-evident hash-chained audit ledger with chain health summary. |
| `GET /api/v1/audit/verify` | `PlatformAdmin` | Cryptographically re-verifies the entire SHA-256 audit hash chain. |

---

## Documentation & Guides

- **System & Azure Hosting Architecture:** [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
- **STRIDE Threat Model, DFD & Security Audit (`TM-01`–`TM-07`):** [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md)
- **Microsoft Entra ID SAML 2.0 SSO Guide:** [`docs/SAML_ENTRA_ID.md`](./docs/SAML_ENTRA_ID.md)
- **Microsoft Sentinel SOAR Playbooks & Audit DCR:** [`docs/SENTINEL_SOAR.md`](./docs/SENTINEL_SOAR.md)
- **Security Policy & Vulnerability Reporting:** [`SECURITY.md`](./SECURITY.md)
- **Sentinel KQL Analytics & Hunting Pack:** [`deploy/sentinel/kql/ninelives-hunting.kql`](./deploy/sentinel/kql/ninelives-hunting.kql)

---

## Security Highlights

- **Verified Threat-Model Hardening (`TM-01`–`TM-07`):** Mandatory Caddy `forward_auth` chamber authorization (`/api/v1/chambers/{chamberId}/authorize`), dedicated `cti_egress_net` (`10.219.4.0/28`) isolation for Cyberbro, `Dns=["127.0.0.1"]` sinkhole on Neko chambers, `CsrfOriginValidationMiddleware` (`X-Requested-With: NineLives`), single-use Sentinel HMAC replay cache, Markdown-sanitized Sentinel comments, auth-gated `/metrics`, and `TrustedProxyCidrs` real client IP extraction.
- **No Direct Docker Socket:** `ninelives-api` talks only to `tecnativa/docker-socket-proxy` over `internal_net` with `EXEC=0`, `SECRETS=0`, `IMAGES=0`, `VOLUMES=0`, `SYSTEM=0`, `SWARM=0`, `BUILD=0`.
- **Zero-Trust Egress:** All detonation chambers route through hardened Squid 6 (`deploy/squid/squid.conf`) or Azure Firewall blocking RFC1918, `10.219.0.0/16`, loopback, IPv6 ULA, Tailnet, and cloud metadata (`169.254.169.254`), while streaming JSON egress logs.
- **Chiseled Non-Root API:** No shell, no curl, no JIT, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`.
- **Cryptographic Integrity:** SHA-256 hash-chained audit ledger mirrored to Microsoft Sentinel `NineLivesAudit_CL` with automated chain-break KQL detection.

---

## License

MIT License — Copyright (c) 2026 Justin Middler (`jusso-dev`). See [`LICENSE`](./LICENSE).

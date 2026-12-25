# Platform Overview

> ***"Burn a life, not an endpoint."***

**NineLives** (`jusso-dev/ninelives`) is a security-first, **.NET 11 Native AOT** Cyber SOAR and ephemeral **Kasm Workspaces Community Edition** browser detonation platform engineered for SOC teams running **Microsoft Sentinel**, **Cyberbro** CTI enrichment, and **Enterprise SAML 2.0 SSO** (Microsoft Entra ID, Okta, Ping, or Authentik/BlakID).

Instead of SOC analysts clicking suspicious phishing links or inspecting malicious attachments on corporate endpoints—or sharing dirty, persistent sandboxes—NineLives automates pre-flight inspection, enriches indicators of compromise (IoCs) through an air-gapped Cyberbro sidecar, provisions disposable isolated browser sessions streamed over **KasmVNC**, gives **`PlatformAdmin`** immediate workspace quarantine and containment controls, writes findings and STIX 2.1 Threat Intelligence back to Microsoft Sentinel, and **destroys the session** on TTL expiry or a single click (**Burn Life**).

## Core Platform Capabilities

| Capability | Summary | Primary Documentation |
| :--- | :--- | :--- |
| **Zero-Leak Enterprise SSO Portal** | Unauthenticated visitors see only the Enterprise SSO Gate—all SOC panels, cases, chambers, audit entries, and API routes fail closed (`401`). | [Authentication & Sessions](/getting-started/authentication) |
| **Five Least-Privilege RBAC Roles** | Granular 19-permission RBAC policy (`SocViewer`, `SocAnalyst`, `DetonationOperator`, `SoarAutomation`, `PlatformAdmin`) mapped from Entra ID App Roles (`NineLives.*`) or Security Group GUIDs. | [Roles & RBAC Matrix](/roles/) |
| **Live Threat Intel (Cyberbro)** | Runs `ghcr.io/stanfrbd/cyberbro` without host ports on two Docker networks: an internal one that only NineLives shares, and one through which it asks the intelligence services, exposing multi-engine CTI lookups and an interactive embedded preview behind NineLives RBAC. | [Live Threat Intel](/actions/live-threat-intel) |
| **Pre-Flight Phishing & IoC Triage** | Automatic IoC extraction & defanging (URL, Domain, IP, SHA-256/SHA-1/MD5, Email, CVE), SSRF-guarded redirect chain following, TLS certificate inspection, and punycode/IDN detection. | [Phishing & IoC Triage](/actions/phishing-triage) |
| **In-Memory Static Artefact Triage** | Zero-execution file analysis up to **25 MiB**: SHA-256/SHA-1/MD5 hashes, magic-byte type & extension-masquerading detection, Shannon entropy (`>= 7.2`), 29 built-in YARA-style rules (`NL-YARA-001`–`NL-YARA-029`), and IoC carving. | [Static Artefact Analysis](/actions/artifact-analysis) |
| **Kasm Workspaces CE Detonation Chambers** | One-click and custom-configured disposable browser sandboxes (**Firefox**, **Chromium**, **Tor Browser**) over HTTPS/KasmVNC with short-lived AES-256-GCM access tokens, `forward_auth`, and automatic TTL reaping (`ChamberReaperService`). | [Detonation Chambers](/actions/detonation-chambers) |
| **PlatformAdmin Workspace Quarantine** | Single-workspace or bulk (`Quarantine All Running`) containment that immediately locks analyst access (`423 Locked` on `/token`, `403 Forbidden` on `/authorize`) while holding the workspace for forensic review, release, or burn. | [Admin Workspace Quarantine](/actions/workspace-quarantine) |
| **Microsoft Sentinel Bidirectional SOAR** | Logic App playbooks with an API key, replay-protected HMAC-SHA256 webhooks for clients that can sign, sanitised Markdown Incident Comments, STIX 2.1 Threat Intelligence upload, Azure Monitor DCR audit streaming (`NineLivesAudit_CL`), and 6 KQL hunting rules. | [Microsoft Sentinel SOAR](/integrations/sentinel-soar) |
| **Tamper-Evident Audit Ledger** | Every security-relevant event is SHA-256 hash-chained in SQLite (`EntryHash = SHA256(... | PreviousHash)`), verifiable via UI/API/readiness probe (`/readyz`), and exportable in ArcSight/Sentinel CEF v0. | [Audit & Compliance](/actions/audit-and-compliance) |
| **Zero-JIT Chiseled Native AOT** | Single native Linux binary compiled with `.NET 11` (`PublishAot=true`, `StripSymbols=true`) running on `runtime-deps:11.0-resolute-chiseled` as non-root `UID 1654` (`read_only: true`, `cap_drop: [ALL]`, zero shell). | [System Architecture](/architecture/overview) |

## Enterprise Portal Design System

The NineLives Security Operations Portal was benchmarked against **10 leading enterprise operational platforms** (ServiceNow Next Experience, Jira Service Management / Confluence, Kasm Workspaces, Microsoft Sentinel, CrowdStrike Falcon, Cloudflare Zero Trust, Okta / Microsoft Entra, Cortex XSOAR, Datadog / Elastic Security, and VirusTotal Enterprise):

- **Full-bleed docked enterprise shell** with collapsible left navigation rail (`#FAFBFC`) and structured content canvas (`#F4F5F7`) with zero horizontal overflow from `320px` to `1440px+`.
- **Global `⌘K` / `Ctrl+K` Command Palette** searching sections, live cases, chambers, and RBAC-gated quick actions with full keyboard navigation (`↑`, `↓`, `Enter`, `Escape`).
- **Strict Content-Security-Policy compliance**: zero external CDNs, zero third-party web fonts (`font-src 'self'`), and zero `innerHTML` usage with dynamic data.

## End-to-End Investigation Lifecycle

1. **Authenticate** via Enterprise SAML 2.0 SSO (Microsoft Entra ID / Authentik) and receive an AES-256-GCM encrypted `__Host-ninelives_session` cookie scoped to your mapped RBAC roles.
2. **Intake or Ingest** a suspicious alert—either manually through **Phishing & IoC Triage** / **Artefact Triage**, or automatically via a **Microsoft Sentinel Logic App**.
3. **Enrich & Correlate** extracted IoCs against multi-engine threat intelligence in the **Interactive Observable Analyser (Cyberbro)** without exposing Cyberbro directly to the network.
4. **Detonate Safely** inside an ephemeral **Kasm Workspaces CE** browser (**Firefox**, **Chromium**, or **Tor Browser**) streamed via KasmVNC—completely isolated from corporate endpoints and internal networks.
5. **Contain if Needed**: `PlatformAdmin` can immediately **Quarantine** any suspect workspace (or all active workspaces), locking analyst access while preserving forensic metadata before **Releasing** or **Burning** the chamber.
6. **Close the Loop**: Inspect full telemetry in the **Case Inspector Drawer**, **Write Back to Sentinel** (Incident Comment + STIX 2.1 TI), **Burn Life** to destroy the sandbox, and verify/export the **SHA-256 Hash-Chained Audit Ledger**.

## Next Steps

- Deploy NineLives locally or in production: **[Quickstart & Deployment](/getting-started/quickstart)**
- Understand SSO, sessions, and fail-closed access: **[Authentication & Sessions](/getting-started/authentication)**
- Explore every role and permission: **[Roles & RBAC Matrix](/roles/)**
- Walk through every screen and action: **[Navigation, KPIs & ⌘K Palette](/actions/navigation-and-workspace)**

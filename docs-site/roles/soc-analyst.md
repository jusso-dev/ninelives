# SocAnalyst Role Guide (Triage, CTI & Artefacts)

<RoleBadges
  :roles="['SocAnalyst']"
  :permissions="['artifacts:analyze', 'audit:export', 'audit:read', 'cases:create', 'cases:read', 'cases:update', 'chambers:read', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:writeback']"
  label="Role:"
/>

**`SocAnalyst`** (Entra ID App Role: `NineLives.SocAnalyst` · Recommended Security Group: `SG-NineLives-SocAnalyst`) is designed for Tier 1 and Tier 2 SOC analysts performing phishing triage, observable threat intelligence enrichment (Cyberbro), in-memory static malware analysis, CEF audit export, and Microsoft Sentinel incident write-back—**without** the ability to launch, interactively open, quarantine, or burn remote browser detonation chambers.

## Workspace Screenshot (`SocAnalyst`)

<ScreenshotFigure
  src="/screenshots/10-role-soc-analyst.png"
  alt="NineLives SOC Console rendered for a SocAnalyst user"
  title="SocAnalyst Workspace — Phishing Triage, Artefact Analysis & Live Threat Intel"
  caption="SocAnalyst has full access to Live Threat Intel, Phishing & IoC Triage, Artefact Triage, Guided Demo, and Export CEF. Notice that inside Phishing & IoC Triage, the 'Launch Detonation Chamber' checkbox is intentionally hidden—along with the Kasm Profile Launcher Shelf, Admin Quarantine Bar, and Access Control Matrix."
  :roles="['SocAnalyst']"
/>

## Granted Permissions (11 of 19)

Includes all **3** `SocViewer` permissions (`cases:read`, `chambers:read`, `audit:read`) plus **8** active analyst permissions:

| Permission | What It Unlocks |
| :--- | :--- |
| `cases:create` | Create new investigation cases via **Phishing & IoC Triage** (`POST /api/v1/cases` without chamber launch) and run the **Interactive Guided Demo**. |
| `cases:update` | Take, assign and close cases, change their severity and add notes (`PATCH /api/v1/cases/{caseId}`). |
| `inspect:url` | Run SSRF-guarded pre-flight URL redirect-chain, DNS, TLS certificate, and punycode inspection (`POST /api/v1/inspect/url` or inline during case creation). |
| `enrich:cyberbro` | Submit observables in the **Interactive Observable Analyser**, click quick sample chips, pivot from extracted case IoCs (`Enrich`), and open the RBAC-gated embedded `/cyberbro` live workbench & history. |
| `artifacts:analyze` | Upload files up to **25 MiB** in **Artefact Triage** for in-memory SHA-256/SHA-1/MD5 hashing, magic-byte & extension-masquerading checks, Shannon entropy scoring, 29 YARA-style heuristic rules, IoC carving, and optional Cyberbro hash lookup. |
| `defender:hunt` | Search Defender XDR for who already met a case's indicators (`POST /api/v1/cases/{caseId}/defender/hunt`), and for copies of its emails (`POST /api/v1/cases/{caseId}/defender/emails`). |
| `audit:export` | Click **Export CEF** (`GET /api/v1/audit/export/cef`) in the Audit Ledger to download ArcSight/Sentinel CEF v0 formatted audit records. |
| `sentinel:writeback` | Click **Write Back to Sentinel** inside the Case Inspector Drawer (for Sentinel-linked cases) to post sanitised Markdown triage comments and push confirmed STIX 2.1 Threat Intelligence indicators. |

## Complete List of Allowed User Actions

In addition to every [`SocViewer`](/roles/soc-viewer) read-only action, `SocAnalyst` can perform:

1. **Interactive Guided Demo**
   - Click **Run Guided Demo** (`#startDemoBtn`) in the workspace header or launch it via `⌘K` to step through sample IoC triage, live preview launch, and audit verification.
2. **Live Threat Intel (Cyberbro Workbench)**
   - Use the **Launch Live Threat Intel** quick tile, click **Load Live Preview**, **History**, or **Open Fullscreen** (`/cyberbro`).
   - Paste raw observables (IPs, domains, URLs, SHA-256 hashes, CVEs) or click sample chips (`1.1.1.1`, `8.8.8.8`, `hxxps://example[.]com/oauth`, `CVE-2026-1337`) and submit **Analyse & Preview**.
   - In the **Case Inspector Drawer**, click **Enrich** next to an indicator to add the answers to the case, or **Open Live Threat Intel Report** to see the full report.
3. **Phishing & IoC Triage**
   - Enter Case Title, optional Target URL, and Raw Threat Text / Defanged IoCs / Email Headers.
   - Toggle **Inspect URL** and **Threat Intel Enrichment** (`Launch Detonation Chamber` is hidden and blocked server-side).
   - Submit **Run Triage**, inspect the resulting Verdict Card, click **Open Case**, or open **Raw Result (JSON)** to copy it.
4. **Static Malware Artefact Triage**
   - Select any suspicious file up to 25 MiB (`#sampleFile`), toggle **Look up file hashes and email links in threat intelligence**, and click **Analyse Artefact**.
   - Review the in-memory Verdict Card (Risk Score, detected file type, Shannon entropy, matched YARA rule count, carved IoCs) and copy the full JSON output.
5. **Microsoft Sentinel Write-Back & CEF Export**
   - Open any Sentinel-ingested case in the **Case Inspector Drawer** and click **Write Back to Sentinel**.
   - Click **Export CEF** in the **Audit Ledger** toolbar for offline SIEM archival or incident tickets.

## Explicitly Blocked Actions (HTTP `403 Forbidden`)

Separation of duties prevents `SocAnalyst` from provisioning or entering live detonation chambers or modifying platform containment/governance:

| Blocked Capability | Blocked Endpoint(s) | Server Response |
| :--- | :--- | :--- |
| Launching a chamber (standalone or via case triage) | `POST /api/v1/chambers/launch`, `POST /api/v1/cases` (`launchDetonationChamber: true`) | `403 Forbidden` |
| Minting chamber tokens or connecting to KasmVNC | `POST /api/v1/chambers/{id}/token`, `GET /api/v1/chambers/{id}/authorize` | `403 Forbidden` |
| Burning a detonation chamber | `POST /api/v1/chambers/{id}/burn` | `403 Forbidden` |
| Quarantining or releasing workspaces | `POST /api/v1/chambers/{id}/quarantine`, `/{id}/release` | `403 Forbidden` |
| Direct Sentinel incident ingestion | `POST /api/v1/sentinel/incidents/ingest` *(unless HMAC-signed)* | `403 Forbidden` |
| Viewing RBAC Matrix or DCR audit shipping | `GET /api/v1/rbac/matrix`, `POST /api/v1/audit/ship-sentinel` | `403 Forbidden` |

::: tip Escalating to Interactive Detonation
When a `SocAnalyst` confirms a suspicious phishing lure needs interactive browsing (e.g., to inspect multi-step OAuth consent or dynamic JavaScript), they create the case and hand off the Case ID to a [`DetonationOperator`](/roles/detonation-operator) (or `PlatformAdmin`) to provision and detonate a disposable Kasm CE browser chamber.
:::

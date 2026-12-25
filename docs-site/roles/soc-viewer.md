# SocViewer Role Guide (Read-Only)

<RoleBadges
  :roles="['SocViewer']"
  :permissions="['audit:read', 'cases:read', 'chambers:read']"
  label="Role:"
/>

**`SocViewer`** (Entra ID App Role: `NineLives.SocViewer` · Recommended Security Group: `SG-NineLives-SocViewer`) is NineLives' strict **read-only** oversight role designed for SOC managers, compliance auditors, executive observers, and onboarding analysts who need visibility into investigations, active sandboxes, and the hash-chained audit trail without any mutation or detonation privileges. The ledger cannot be exported, but a case that a viewer can read can also be saved as a STIX bundle.

## Workspace Screenshot (`SocViewer`)

<ScreenshotFigure
  src="/screenshots/09-role-soc-viewer.png"
  alt="NineLives SOC Console rendered for a SocViewer user"
  title="SocViewer Workspace — Strict Read-Only Control Plane"
  caption="Notice what is visible vs. hidden: left navigation shows only Overview & Launch, Detonation Chambers, Investigation Cases, and Audit Ledger. Live Threat Intel, Triage & Analysis, Run Guided Demo, Kasm Launcher Shelf, Admin Quarantine Bar, Export CEF, and Access Control are completely omitted. Running chambers display 'Read-only' and quarantined chambers display 'Quarantined (Admin Hold)'."
  :roles="['SocViewer']"
/>

## Granted Permissions (3 of 19)

| Permission | What It Unlocks |
| :--- | :--- |
| `cases:read` | View the Investigation Cases table, filter by keyword or verdict facet pills, open the **Case Inspector Drawer**, copy defanged IoCs, and copy full Case JSON. |
| `chambers:read` | View the Detonation Chambers table, filter by status (`Running`, `Quarantined`, `Burned`, `Failed`), monitor live TTL countdowns, and inspect quarantine reasons/metadata. |
| `audit:read` | Browse and filter the immutable SHA-256 **Audit Ledger**, expand rows to inspect cryptographic chain linkage & metadata, copy SHA-256 hashes, run **Verify Chain**, and read `/metrics` (when auth-gated). |

## Complete List of Allowed User Actions

1. **Navigation & Session Inspection**
   - Collapse/expand the left navigation rail (`#sidebarToggleBtn`).
   - Open the **Session Account Popover** (`#authPill`) to verify email, auth method, session ID, expiry, and the 3 granted permissions.
   - Open the **Global `⌘K` Command Palette** to jump to `Overview & Quick Launch`, `Detonation Chambers`, `Investigation Cases Queue`, `Audit Ledger`, search cases/chambers, run `Verify Audit Hash Chain`, or `Sync All Workspace Data`.
   - Click **Sync Workspace** (`#refreshAllBtn`) or **Sign Out** (`#logoutBtn`).
2. **Monitoring Detonation Chambers (Read-Only)**
   - Filter chambers by status (`All statuses`, `Running`, `Quarantined`, `Burned`, `Failed`) and click **Refresh**.
   - Observe chamber profile, target URL/hash, status badge, transport (`KasmVNC (Kasm CE)` or legacy WebRTC UDP port range), remaining TTL countdown, and quarantine notices.
   - Action column displays `Read-only` for `Running` chambers, `Quarantined (Admin Hold)` for `Quarantined` chambers, and the burn reason for `Burned` chambers.
3. **Inspecting Investigation Cases**
   - Search cases by Case ID, Title, Source, Verdict, or Creator (`#caseFilter`).
   - Filter by verdict via the dropdown or CrowdStrike-style facet pills (`All`, `Malicious`, `Suspicious`, `Benign`, `Unknown`).
   - Click any case row or **Inspect** to open the **Case Inspector Drawer** (`Overview`, `Activity`, `Indicators`, `Evidence`, `Response`, `Raw JSON`), copy Case JSON, and copy individual defanged IoCs.
4. **Compliance & Audit Ledger Verification**
   - Search the whole ledger by actor, role, address, action, resource or details (`#auditFilter`) and filter by outcome (`Success`, `Denied`, `Partial`, `Degraded`, `Failed`).
   - Click any audit row to expand `Auth Method`, `Source IP`, `Entry ID`, `Previous Hash`, full `Entry Hash (SHA-256)`, and `Event Metadata`.
   - Click any truncated hash button to copy the full 64-character SHA-256 hash.
   - Click **Verify Chain** (`GET /api/v1/audit/verify`) to cryptographically re-verify every row in SQLite.

## Explicitly Blocked Actions (HTTP `403 Forbidden`)

Both the UI and server strictly block `SocViewer` from all write, enrichment, export, detonation, and admin operations:

| Blocked Capability | Blocked Endpoint(s) | Server Response |
| :--- | :--- | :--- |
| Creating cases / Phishing triage | `POST /api/v1/cases`, `POST /api/v1/inspect/url` | `403 Forbidden` |
| Cyberbro CTI enrichment & Live Preview | `POST /api/v1/enrich/cyberbro`, `GET /cyberbro` | `403 Forbidden` |
| Static artefact analysis | `POST /api/v1/artifacts/analyze` | `403 Forbidden` |
| Launching, opening, or burning chambers | `POST /api/v1/chambers/launch`, `/{id}/token`, `/{id}/authorize`, `/{id}/burn` | `403 Forbidden` |
| Quarantining or releasing workspaces | `POST /api/v1/chambers/{id}/quarantine`, `/{id}/release` | `403 Forbidden` |
| Exporting CEF audit logs | `GET /api/v1/audit/export/cef` | `403 Forbidden` |
| Sentinel ingest or write-back | `POST /api/v1/sentinel/incidents/ingest`, `.../writeback` | `403 Forbidden` |
| Viewing RBAC Matrix or shipping DCR audit | `GET /api/v1/rbac/matrix`, `POST /api/v1/audit/ship-sentinel` | `403 Forbidden` |

::: info Default Fallback Role in Non-Fail-Closed Environments
When `Saml2:RequireMappedRole=false` (local dev only), unmapped SAML users fall back to `Saml2:DefaultRole`, which defaults to `SocViewer`. In production, always set `Saml2:RequireMappedRole=true` so unmapped users are rejected with `401 Unauthorized`.
:::

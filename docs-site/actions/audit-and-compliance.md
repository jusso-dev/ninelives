# Audit Ledger, Chain Verification, CEF Export & RBAC Governance

<RoleBadges
  :roles="['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['audit:read', 'audit:export', 'admin:audit_ship', 'admin:rbac_read']"
  label="Read/Verify (All) · CEF Export (Analyst+) · RBAC & DCR Ship (PlatformAdmin):"
/>

Every authentication, triage, enrichment, static analysis, chamber launch, quarantine, release, burn, and Sentinel write-back action in NineLives is recorded in an **immutable SHA-256 hash-chained SQLite audit ledger** (`#auditCard`).

<ScreenshotFigure
  src="/screenshots/06-audit-and-rbac.png"
  alt="Expandable SHA-256 hash-chained Audit Ledger showing expanded forensic fields"
  title="Audit Ledger — Click-to-Expand Cryptographic Linkage & Forensic Metadata"
  caption="Clicking any audit row expands Auth Method, Source IP, Entry ID, Previous Hash, full 64-character SHA-256 Entry Hash, and structured Event Metadata JSON. Clicking a truncated hash pill copies the full SHA-256 hash directly to clipboard."
  :roles="['All Authenticated']"
/>

## How Cryptographic Hash Chaining Works

Each row (`AuditEntry`) stores:
- `SequenceId` (monotonically increasing integer)
- `PreviousHash` (exact `EntryHash` of row `SequenceId - 1`, or the genesis seed for row `1`)
- `EntryHash = SHA256(SequenceId | EntryId | TimestampUtc | Actor | ActorRole | AuthMethod | SourceIp | Action | ResourceType | ResourceId | Outcome | DetailsJson | PreviousHash)`

If **any** field in **any** historical row is altered, deleted (including from the end of the ledger), or inserted out of order directly in SQLite:
- `GET /api/v1/audit/verify` immediately, and `GET /readyz` within 15 minutes, report `isValid: false` with `firstBrokenSequenceId` and `failureReason` (`GET /readyz` returns **HTTP `503 Service Unavailable`** so Kubernetes pulls the tampered replica from rotation).
- The topbar `#chainPill` switches to **`Audit Chain: TAMPER DETECTED`** (red) and the Executive KPI card displays **`Tamper Alert`**.
- The Sentinel KQL rule (**Audit Hash Chain Integrity Break**, `Critical`) detects chain breaks independently inside Log Analytics `NineLivesAudit_CL`.

## Audit Ledger Toolbar & Interactive Actions (`#auditCard`)

| Control | Element ID | Permission | Action |
| :--- | :--- | :--- | :--- |
| **Search the Whole Ledger** | `#auditFilter` | `audit:read` | Searches every entry, not only the ones shown, by actor, role, address, action, resource, outcome and details, for example a case ID. The line under the table says how many match, and **Load More** shows up to 1,000. |
| **Outcome Filter** | `#auditOutcomeFilter` | `audit:read` | Filter by `All outcomes`, `Success`, `Denied`, `Partial`, `Degraded`, or `Failed`. |
| **Verify Chain** | `#verifyAuditBtn` | `audit:read` | Re-fetches `/api/v1/audit` and runs cryptographic SHA-256 verification across every ledger entry; shows confirmation or tamper-alert toast. *(Also available via `⌘K → Verify Audit Hash Chain`.)* |
| **Export CEF** | `#exportCefBtn` | `audit:export` | Saves the whole ledger as a file, oldest entry first, through `GET /api/v1/audit/export/cef?complete=true` (hidden for `SocViewer` & `SoarAutomation`) in ArcSight / Microsoft Sentinel Common Event Format v0 (`CEF:0|NineLives|CyberSOAR|1.0|...`). |
| **Click Any Row** | `tbody#auditBody tr` | `audit:read` | Expands/collapses the forensic detail panel displaying `Auth Method`, `Source IP`, `Entry ID`, `Previous Hash`, `Entry Hash (SHA-256)`, and `Event Metadata`. |
| **Click Truncated Hash** | `button.hash-btn` | `audit:read` | Copies the full 64-character SHA-256 `EntryHash` to clipboard without collapsing the row. |

## Complete Catalogue of Audited Actions

| Category | Audit Action Name | Outcomes | Trigger |
| :--- | :--- | :--- | :--- |
| **Platform** | `platform.startup` | `Success` | NineLives API startup genesis/boot record. |
| **Auth / SAML** | `saml.authn_request.issued` | `Success` | `GET /saml/login` issued an SP-initiated `AuthnRequest`. |
| **Auth / SAML** | `saml.acs.authenticated` | `Success` | `POST /saml/acs` verified XMLDSig and issued session cookie. The details have the SHA-256 hash of the assertion's ID, because some providers use the ID to end the session. |
| **Auth / SAML** | `saml.acs.rejected` | `Denied` | Invalid XMLDSig, replay, XSW attempt, or fail-closed unmapped user. |
| **Auth / SAML** | `saml.slo.completed` | `Success` | SAML Single Logout ended a session. |
| **Auth / Session** | `auth.dev_login` | `Success` | Local dev bootstrap sign-in (`EnableDevBootstrapAuth=true`). |
| **Auth / Session** | `auth.logout` | `Success` | User signed out via `POST /api/v1/auth/logout`. |
| **Auth / Session** | `auth.permission.denied` | `Denied` | A signed-in user or API key asked for something that the role does not allow. |
| **Auth / Session** | `auth.api_key.rejected` | `Denied` | A request came with an API key that is not known. |
| **Cases & Triage** | `case.create` | `Success` | New `InvestigationCase` created manually or via Sentinel ingest. |
| **Cases & Triage** | `case.update` | `Success` | A case was assigned, annotated, closed or reopened, or its severity changed. |
| **Cases & Triage** | `case.export.stix` | `Success` | A case was saved as a STIX bundle. |
| **Phishing** | `phishing.inspect` | `Success` | A single URL was inspected with `POST /api/v1/inspect/url`. The links of a case are part of `case.create`. |
| **Phishing / SSRF** | `phishing.inspect.blocked_ssrf` | `Denied` | URL or redirect hop blocked by `ISsrfGuard` (RFC1918/IMDS/loopback), up to 10 for each case. For links that arrive in an email or a Sentinel incident, only attacks count: a link to your own intranet is no entry. |
| **Cases & Triage** | `case.export` | `Success` | Somebody downloaded the cases of the queue as a table, and how many. |
| **Cases & Triage** | `case.delete` | `Success` | Old closed cases were deleted, with their IDs, because `Storage__DeleteClosedCasesAfterDays` is set. |
| **Threat Intel** | `cyberbro.enrich` | `Success` / `Degraded` | IoCs submitted to Cyberbro with `POST /api/v1/enrich/cyberbro`. The lookup of a new case is part of `case.create`. |
| **Threat Intel** | `cyberbro.live_ui.open` | `Success` / `Degraded` | Analyst opened the start page of the RBAC-gated `/cyberbro` live workbench. |
| **Static Malware** | `sample.analyze` | `Success` | In-memory static artefact scan completed. |
| **Chambers** | `chamber.launch` | `Success` / `Failed` | Ephemeral Kasm CE or legacy Neko browser chamber provisioned, or a launch that failed after Kasm or Docker was asked, with the reason. |
| **Chambers** | `chamber.launch.blocked_ssrf` | `Denied` | A chamber was asked to open an address inside a network. |
| **Chambers** | `chamber.access_token.issued` | `Success` | Short-lived AES-256-GCM chamber token minted (`Open Chamber`). |
| **Chambers** | `chamber.access_token.denied` | `Denied` | Token request rejected because chamber is `Quarantined` (`423 Locked`). |
| **Chambers** | `chamber.authorize.denied` | `Denied` | Reverse-proxy `forward_auth` rejected unauthenticated, wrong-role, or `Quarantined` access. |
| **Quarantine** | `chamber.quarantine` | `Success` / `Degraded` | `PlatformAdmin` quarantined a workspace (`chambers:quarantine`). Written when access is locked. A second entry says when Kasm or Docker has ended the session as well, or did not confirm the hold. |
| **Quarantine** | `chamber.quarantine.released` | `Success` | `PlatformAdmin` released a quarantined workspace back to `Running`. |
| **Chambers** | `chamber.burn` | `Success` / `Failed` | Chamber destroyed via `Burn Life` or automatic TTL reaper. `launchedBy` names who started it, and `requestedBy` who asked for the end, also when the reaper had to finish it. |
| **Audit** | `audit.export` | `Success` | The ledger was exported as CEF. |
| **Defender** | `defender.hunt` | `Success` / `Failed` | A case's indicators were searched for in the tenant. |
| **Defender** | `defender.indicator.block` | `Success` / `Partial` / `Failed` | Indicators were blocked on managed devices. |
| **Defender** | `defender.indicator.unblock` | `Success` / `Partial` / `Failed` | Blocks were removed before their time, with the reason. |
| **Sentinel SOAR** | `sentinel.incident.ingest` | `Success` | An incident arrived and was triaged. |
| **Sentinel SOAR** | `sentinel.ingest.rejected` | `Denied` | Invalid HMAC signature, replayed webhook (`TM-05`), or missing `sentinel:ingest`. |
| **Sentinel SOAR** | `sentinel.writeback` | `Success` / `Partial` / `Failed` | Case comment & STIX 2.1 Threat Intelligence written back to Sentinel. |

Some actions can be caused by anyone who reaches the server: `saml.authn_request.issued`, `saml.acs.rejected`, `auth.api_key.rejected`, `sentinel.ingest.rejected` and `chamber.authorize.denied`. The same goes for `auth.permission.denied`, which a script can repeat. The ledger is never emptied, so a flood of them is recorded in part. The first 20 of a kind from one network or user in an hour are recorded, then number 100, 1,000 and so on, and the entry names its number. The access log of the reverse proxy has every request.

## Continuous Shipping to Microsoft Sentinel

With Sentinel and the audit data collection rule configured, NineLives sends every entry to `NineLivesAudit_CL` within about a minute, in order. The position is stored with the ledger and moves only when Azure accepts a batch, so an outage or restart delays entries but never skips one. After an interrupted upload an entry can arrive twice; the shipped KQL rules account for that. When you first enable it, the existing ledger is sent too.

`ninelives_audit_unshipped_entries` in `/metrics` shows how many are waiting, and `ninelives_audit_unshipped_seconds` for how long. A `PlatformAdmin` can send it at once with `POST /api/v1/audit/ship-sentinel` (`admin:audit_ship`).

## Access Control & Entra ID RBAC Matrix (`PlatformAdmin` Only)

Located under **Governance → Access Control** (`#rbacCard`, backed by `GET /api/v1/rbac/matrix`), this panel gives `PlatformAdmin` real-time visibility into the active identity policy:

<ScreenshotFigure
  src="/screenshots/19-rbac-governance-matrix.png"
  alt="PlatformAdmin Enterprise RBAC and Entra ID Mapping Matrix panel"
  title="Access Control — Searchable Enterprise RBAC & Entra ID Mapping Matrix"
  caption="Displays RequireMappedRole fail-closed state, DefaultRole, AppRolePrefix, mapped Entra ID Security Group count, live search filter (#rbacFilter), and all five role definitions with Entra App Role values and permission chips."
  :roles="['PlatformAdmin']"
/>

Type any keyword in **Filter role or permission...** (`#rbacFilter`)—such as `quarantine`, `sentinel`, `DetonationOperator`, or `audit:export`—to filter the matrix instantaneously.

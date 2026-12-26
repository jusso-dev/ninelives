# PlatformAdmin Role Guide (Full Platform Governance)

<RoleBadges
  :roles="['PlatformAdmin']"
  :permissions="['admin:audit_ship', 'admin:rbac_read', 'artifacts:analyze', 'audit:export', 'audit:read', 'cases:create', 'cases:read', 'cases:update', 'chambers:access', 'chambers:burn', 'chambers:launch', 'chambers:quarantine', 'chambers:read', 'defender:block', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:ingest', 'sentinel:writeback']"
  label="Role:"
/>

**`PlatformAdmin`** (Entra ID App Role: `NineLives.PlatformAdmin` · Recommended Security Group: `SG-NineLives-PlatformAdmin`) holds **all 19 permissions** in `NineLivesPermissions.All`. It combines unrestricted SOC analysis and interactive browser detonation with **four exclusive capabilities**:

1. **Workspace Quarantine & Bulk Containment (`chambers:quarantine`)**
2. **Enterprise RBAC & Entra ID Governance Matrix (`admin:rbac_read`)**
3. **On-Demand Sentinel DCR Audit Ledger Shipping (`admin:audit_ship`)**
4. **Blocking Indicators and Removing Emails in Microsoft Defender (`defender:block`)**

## Workspace Screenshots (`PlatformAdmin`)

<ScreenshotFigure
  src="/screenshots/03-kasm-chambers-and-cases.png"
  alt="PlatformAdmin Detonation Chambers view with amber Workspace Quarantine & Containment bar"
  title="PlatformAdmin Exclusive Control — Workspace Quarantine & Containment Bar"
  caption="Only PlatformAdmin sees the amber-bordered Workspace Quarantine & Containment bar ('Quarantine All Running' + custom reason input), per-row 'Quarantine' buttons on Running chambers, and 'Release' buttons on Quarantined chambers."
  :roles="['PlatformAdmin']"
/>

<ScreenshotFigure
  src="/screenshots/19-rbac-governance-matrix.png"
  alt="PlatformAdmin Enterprise RBAC and Entra ID Mapping Matrix"
  title="PlatformAdmin Exclusive Panel — Enterprise RBAC & Entra ID Mapping Matrix"
  caption="Visible only to PlatformAdmin under Governance → Access Control. Displays RequireMappedRole fail-closed state, DefaultRole, AppRolePrefix, count of mapped Entra ID groups, live search filter, and every role's App Role value, description, and granted permissions."
  :roles="['PlatformAdmin']"
/>

## Exclusive Administrative Capabilities

### 1. Single-Workspace & Bulk Quarantine Containment (`chambers:quarantine`)
When an active detonation chamber exhibits anomalous egress, suspected container misbehaviour, or requires forensic preservation:
- Enter a containment reason in the **Workspace Quarantine & Containment** bar (`#quarantineReasonInput`, default: `"Suspected egress policy breach or forensic hold"`).
- Click **Quarantine** on an individual `Running` chamber row (`POST /api/v1/chambers/{chamberId}/quarantine`), or click **Quarantine All Running** (`#quarantineAllBtn`) to freeze every active workspace simultaneously.
- **Immediate Effect**:
  - Status changes to `Quarantined` with `quarantinedBy`, `quarantinedAtUtc`, and `quarantineReason` persisted in SQLite.
  - `POST /api/v1/chambers/{chamberId}/token` immediately returns **`423 Locked`** and audits `chamber.access_token.denied`.
  - `GET /api/v1/chambers/{chamberId}/authorize` (`forward_auth`) immediately returns **`403 Forbidden`** and audits `chamber.authorize.denied`.
  - Optional hard termination: pass `"terminateUpstreamSession": true` via API to destroy the upstream Kasm CE session immediately while holding the chamber record in `Quarantined` state (in legacy Docker/Neko mode, NineLives pauses the container via Docker `POST /containers/{id}/pause`).
  - Quarantined workspaces remain counted against `MaxConcurrentChambers` and are still automatically reaped by `ChamberReaperService` on TTL expiry.
- **Resolution**: Click **Release** (`POST /api/v1/chambers/{chamberId}/release`) to restore analyst access if TTL has not expired, or click **Burn Life** (`POST /api/v1/chambers/{chamberId}/burn`) to permanently destroy the session.

See the dedicated **[Admin Workspace Quarantine Guide](/actions/workspace-quarantine)** for full workflow details and API examples.

### 2. Enterprise RBAC & Entra ID Mapping Matrix (`admin:rbac_read`)
Navigate to **Governance → Access Control** (`#rbacCard`, backed by `GET /api/v1/rbac/matrix`) to audit live identity configuration:
- The sentence at the top says what happens to somebody without a role. In production, it has to say that they cannot sign in.
- The table shows what each role may do. Who has a role is decided in Entra ID.
- Use the live search bar (`#rbacFilter`) to filter roles, Entra ID App Role values, descriptions, or specific permissions (e.g., type `quarantine` or `sentinel` to see exactly which roles hold matching permissions).

### 3. On-Demand Azure Monitor DCR Audit Shipping (`admin:audit_ship`)
Send every SHA-256 hash-chained audit entry that Sentinel does not have yet to Microsoft Sentinel's custom `NineLivesAudit_CL` table via Azure Monitor Logs Ingestion API:

```bash
curl -sS -X POST "https://soar.example.com/api/v1/audit/ship-sentinel" \
  -H "X-Requested-With: NineLives" \
  -b cookies.txt | jq
```

Returns `{ "shipped": "true", "entryCount": "200" }`, with both values as text, when `Sentinel:Enabled=true` and `DceEndpoint`/`DcrImmutableId` are configured.

### 4. Multi-Group Union & Unrestricted Triage/Detonation
`PlatformAdmin` users can also perform every action available to `SocViewer`, `SocAnalyst`, and `DetonationOperator`, plus directly invoke `POST /api/v1/sentinel/incidents/ingest` for testing or emergency manual replay without needing an HMAC signature.

::: warning Operational Security Best Practice
Assign `PlatformAdmin` via **Microsoft Entra ID Privileged Identity Management (PIM)** with Just-In-Time elevation and MFA Conditional Access rather than permanent standing assignments. Day-to-day SOC analysts should use `SocAnalyst` or `DetonationOperator`.
:::

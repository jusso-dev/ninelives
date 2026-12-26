# PlatformAdmin Role Guide (Full Platform Governance)

<RoleBadges
  :roles="['PlatformAdmin']"
  :permissions="['admin:audit_ship', 'admin:rbac_read', 'admin:sessions', 'admin:system', 'artifacts:analyze', 'audit:export', 'audit:read', 'cases:create', 'cases:delete', 'cases:read', 'cases:update', 'chambers:access', 'chambers:burn', 'chambers:launch', 'chambers:quarantine', 'chambers:read', 'defender:block', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:ingest', 'sentinel:writeback']"
  label="Role:"
/>

**`PlatformAdmin`** (Entra ID App Role: `NineLives.PlatformAdmin` · Recommended Security Group: `SG-NineLives-PlatformAdmin`) holds **all 22 permissions** in `NineLivesPermissions.All`. It combines unrestricted SOC analysis and interactive browser detonation with **seven exclusive capabilities**:

1. **Workspace Quarantine & Bulk Containment (`chambers:quarantine`)**
2. **Enterprise RBAC & Entra ID Governance Matrix (`admin:rbac_read`)**
3. **On-Demand Sentinel DCR Audit Ledger Shipping (`admin:audit_ship`)**
4. **Blocking Indicators and Removing Emails in Microsoft Defender (`defender:block`)**
5. **Ending the Sessions of a Person (`admin:sessions`)**
6. **Seeing Whether Everything Works (`admin:system`)**
7. **Deleting a Case (`cases:delete`)**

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
  - Quarantined workspaces remain counted against `MaxConcurrentChambers` and `ChamberReaperService` burns them after 24 hours (`QuarantineHoldHours`).
- **Resolution**: Click **Release** (`POST /api/v1/chambers/{chamberId}/release`) to restore analyst access, or click **Burn Life** (`POST /api/v1/chambers/{chamberId}/burn`) to permanently destroy the session.

See the dedicated **[Admin Workspace Quarantine Guide](/actions/workspace-quarantine)** for full workflow details and API examples.

### 2. Enterprise RBAC & Entra ID Mapping Matrix (`admin:rbac_read`)
Navigate to **Governance → Access Control** (`#rbacCard`, backed by `GET /api/v1/rbac/matrix`) to audit live identity configuration:
- **Signed in** lists everybody whose session can still be used, with their role.
- **Who gets a role** says what happens to somebody without a role, and lists the groups that you have mapped. In production, it has to say that people without a role cannot sign in.
- **What a role may do** is a table of all permissions. Who has a role is decided in Entra ID.
- Use the live search bar (`#rbacFilter`) to filter roles, Entra ID App Role values, descriptions, or specific permissions (e.g., type `quarantine` or `sentinel` to see exactly which roles hold matching permissions).

### Does everything work?
**System** answers this without a look at the log:

- **Connections** shows what Entra ID, Sentinel, Defender, Kasm and Cyberbro answered last. A red number in the menu counts those that fail, for example because a client secret has expired.
- **Check Connections** tries each of them once. It only reads, so nothing is searched, blocked or launched. It names what is missing: a role on the Sentinel workspace, a permission without consent, or a browser that Kasm does not have.
- **Settings to correct** repeats the warnings from the start, for example about a setting with a typing error.
- **Settings in force** says how long cases and sessions are kept, which domains are yours, and when the certificate for the sign-in ends.

For an alert when nobody is looking, use [the metrics](/getting-started/operations#monitoring).

### When somebody leaves, or loses a role
NineLives asks Entra ID at sign-in only. A session keeps its roles until it ends, 8 hours after the sign-in unless you change `SECURITY_SESSION_TTL_MINUTES`, also when the account was disabled in the meantime.

1. Disable the account in Entra ID, or take the group or app role away.
2. In **Access control**, choose **End Sessions** next to the person. All of their browsers are signed out at once. The ledger records it as `session.end`.
3. Give their open cases to somebody else, and [burn their chambers](/actions/detonation-chambers). A chamber that is open in a browser goes on until its time is over.

An API key belongs to nobody. If the person knew one, [replace it](/getting-started/operations#rotating-secrets).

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
Assign `PlatformAdmin` via **Microsoft Entra ID Privileged Identity Management (PIM)** with Just-In-Time elevation and MFA Conditional Access rather than permanent standing assignments. Set `SECURITY_ADMIN_SESSION_TTL_MINUTES` to the length of an activation, for example 60. Otherwise a session keeps the role for hours after the activation has ended. Day-to-day SOC analysts should use `SocAnalyst` or `DetonationOperator`.
:::

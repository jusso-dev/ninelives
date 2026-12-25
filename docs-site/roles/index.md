---
aside: false
---

# Roles & RBAC Governance Matrix

NineLives enforces least-privilege access control across **five built-in roles** (`NineLivesRoles`) and **19 granular permissions** (`NineLivesPermissions`) evaluated consistently across both the web control plane UI and every backend Minimal API endpoint.

## Interactive Role Permission Matrix

Filter by permission name, API endpoint, capability keyword, or click any role button below to isolate its exact permissions. Click any role pill in the table header to jump to its exhaustive role guide.

<RolePermissionMatrix />

## Role Summary & Microsoft Entra ID Mapping

| Role | Entra ID App Role Value | Recommended Security Group | Permission Count | Primary Responsibility |
| :--- | :--- | :--- | :---: | :--- |
| **[SocViewer](/roles/soc-viewer)** | `NineLives.SocViewer` | `SG-NineLives-SocViewer` | **3** | Strict read-only monitoring of cases, chambers, and hash-chained audit ledger. |
| **[SocAnalyst](/roles/soc-analyst)** | `NineLives.SocAnalyst` | `SG-NineLives-SocAnalyst` | **11** | Case intake, SSRF-safe phishing inspection, Cyberbro CTI enrichment, static artefact triage, CEF export, Sentinel write-back. |
| **[DetonationOperator](/roles/detonation-operator)** | `NineLives.DetonationOperator` | `SG-NineLives-DetonationOperator` | **14** | All `SocAnalyst` capabilities plus launching, interactively accessing (KasmVNC), and burning ephemeral browser sandboxes. |
| **[SoarAutomation](/roles/soar-automation)** | `NineLives.SoarAutomation` | *HMAC / Scoped API Key* | **13** | Headless SOAR identity for Microsoft Sentinel incident ingestion, enrichment, and chamber lifecycle—**no interactive KasmVNC access**. |
| **[PlatformAdmin](/roles/platform-admin)** | `NineLives.PlatformAdmin` | `SG-NineLives-PlatformAdmin` | **19** | Full platform governance: exclusive **Workspace Quarantine / Release**, searchable RBAC Matrix, Sentinel DCR audit shipping, and unrestricted operations. |

## How Roles Resolve at Sign-In

During SAML 2.0 assertion validation (`Saml2ServiceProvider`), NineLives extracts claims from `Saml2:RoleAttributeNames` (`groups`, `roles`, `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`, `.../claims/role`, etc.) and evaluates **all three** enterprise patterns:

1. **Explicit `GroupToRoleMap`**: Maps Microsoft Entra ID Security Group Object GUIDs (e.g., `44444444-4444-4444-4444-444444444444 → PlatformAdmin`) or group names (`SOC-Analysts → SocAnalyst`).
2. **Entra ID App Roles (`AppRolePrefix`, default `NineLives.`)**: Automatically strips the prefix and maps `NineLives.DetonationOperator → DetonationOperator` (case-insensitive).
3. **Direct Valid Role Claim**: Maps direct role names matching `NineLivesRoles.All` (e.g., `SocAnalyst`).

### Multi-Role Union Resolution
If a user belongs to multiple mapped Entra ID groups or App Roles (for example both `SG-NineLives-SocAnalyst` and `SG-NineLives-PlatformAdmin`), NineLives assigns **all matched roles** and resolves the **deduplicated union** of all their permissions. All active roles appear in the topbar identity pill and Session Account Popover.

### Fail-Closed Mode (`Saml2:RequireMappedRole=true`)
In production, set `Saml2__RequireMappedRole=true`. Any IdP-authenticated user with **zero** matching groups, `NineLives.*` App Roles, or direct role claims is immediately **rejected with HTTP `401 Unauthorized`** (`SamlValidationFailed`) rather than silently falling back to `DefaultRole` (`SocViewer`).

## UI Surface Visibility Matrix by Role

Every control plane deck, sidebar item, action button, and `⌘K` Command Palette entry is dynamically gated by the session's resolved permissions (`applyRolePermissions()` in `app.js`):

| UI Surface / Control | Required Permission | `SocViewer` | `SocAnalyst` | `DetonationOperator` | `SoarAutomation` | `PlatformAdmin` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Topbar Telemetry (`Audit Chain`, `Active Lives`, Account Popover, Sign Out)** | Authenticated | Visible | Visible | Visible | Visible | Visible |
| **Global `⌘K` Command Palette** *(filtered to allowed items)* | Authenticated | Visible | Visible | Visible | Visible | Visible |
| **Executive KPI Summary Strip** | Authenticated | Visible | Visible | Visible | Visible | Visible |
| **Sync Workspace Button** | Authenticated | Visible | Visible | Visible | Visible | Visible |
| **Run Guided Demo Button & Banner** | `cases:create` or `enrich:cyberbro` | Hidden | Visible | Visible | Visible | Visible |
| **Quick Tile: Launch Live Threat Intel** | `enrich:cyberbro` | Hidden | Visible | Visible | Visible | Visible |
| **Quick Tile: Inspect Suspicious URL** | `cases:create` | Hidden | Visible | Visible | Visible | Visible |
| **Quick Tile: Scan Suspicious File** | `artifacts:analyze` | Hidden | Visible | Visible | Visible | Visible |
| **Quick Tile: Manage Detonation Chambers** | `chambers:read` | Visible | Visible | Visible | Visible | Visible |
| **Live Threat Intel Deck & Embedded `/cyberbro` Preview** | `enrich:cyberbro` | Hidden | Visible | Visible | Visible | Visible |
| **Phishing & IoC Triage Form** | `cases:create` | Hidden | Visible | Visible | Visible | Visible |
| **Checkbox: Launch Detonation Chamber (inside Triage)** | `chambers:launch` | Hidden | Hidden | Visible | Visible | Visible |
| **Static Artefact Triage Form (25 MiB)** | `artifacts:analyze` | Hidden | Visible | Visible | Visible | Visible |
| **Detonation Chambers Table & Status Filter** | `chambers:read` | Visible | Visible | Visible | Visible | Visible |
| **Kasm CE Browser Profile Launcher Shelf & Custom Launch** | `chambers:launch` | Hidden | Hidden | Visible | Visible | Visible |
| **Case Inspector Action: `Open Isolated`** *(links)* | `chambers:launch` | Hidden | Hidden | Visible | Visible | Visible |
| **Chamber Row Button: `Open Chamber`** | `chambers:access` | Hidden | Hidden | Visible | **Hidden** | Visible |
| **Chamber Row Button: `Burn Life`** | `chambers:burn` | Hidden | Hidden | Visible | Visible | Visible |
| **Admin Workspace Quarantine Bar (`Quarantine All Running`)** | `chambers:quarantine` | Hidden | Hidden | Hidden | Hidden | **Visible** |
| **Chamber Row Buttons: `Quarantine` & `Release`** | `chambers:quarantine` | Hidden | Hidden | Hidden | Hidden | **Visible** |
| **Investigation Cases Table, Facet Pills & 4-Tab Case Inspector** | `cases:read` | Visible | Visible | Visible | Visible | Visible |
| **Case Inspector Action: `Enrich` IoC Pivot & `Open Live Report`** | `enrich:cyberbro` | Hidden | Visible | Visible | Visible | Visible |
| **Case Inspector Action: `Write Back to Sentinel`** *(when linked)* | `sentinel:writeback` | Hidden | Visible | Visible | Visible | Visible |
| **Audit Ledger, Expandable Forensic Rows & `Verify Chain`** | `audit:read` | Visible | Visible | Visible | Visible | Visible |
| **Audit Ledger Button: `Export CEF`** | `audit:export` | Hidden | Visible | Visible | Hidden | Visible |
| **Access Control / Enterprise RBAC Matrix Card** | `admin:rbac_read` | Hidden | Hidden | Hidden | Hidden | **Visible** |

::: tip Defence in Depth
Hiding UI controls is purely a usability measure. Every single REST API route independently enforces `RequirePermission(...)` on the server and returns **HTTP `403 Forbidden`** with an explicit message (e.g., `Insufficient permissions for role 'SocAnalyst'. Required permission: 'chambers:launch'`) whenever an unauthorised caller invokes it directly.
:::

## Dive Into Each Role Guide

- **[SocViewer](/roles/soc-viewer)** — Strict read-only auditor / SOC observer
- **[SocAnalyst](/roles/soc-analyst)** — Tier 1/2 phishing, IoC, CTI, and static malware triage analyst
- **[DetonationOperator](/roles/detonation-operator)** — Tier 2/3 interactive browser detonation operator
- **[SoarAutomation](/roles/soar-automation)** — Headless Microsoft Sentinel Logic App & automation workload identity
- **[PlatformAdmin](/roles/platform-admin)** — Security platform administrator & containment controller

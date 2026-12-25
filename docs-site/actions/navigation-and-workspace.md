# Navigation, KPIs, Command Palette & Responsive Shell

<RoleBadges
  :roles="['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  label="Available To:"
/>

The NineLives Security Operations Portal uses a full-bleed enterprise control-plane shell modeled after ServiceNow Next Experience, Jira Service Management, Cloudflare Zero Trust, and Okta Admin Centre. Every navigation control, shortcut, and telemetry indicator is documented below.

<ScreenshotFigure
  src="/screenshots/02-control-plane-overview.png"
  alt="Operations Control Plane Overview showing topbar, docked sidebar, KPI strip, Quick Workflows, and Live Threat Intel"
  title="Operations Control Plane — Topbar, Docked Rail, KPI Strip & Quick Workflows"
  caption="Full authenticated layout for PlatformAdmin showing the flush top chrome, collapsible left navigation rail with live counts, contextual breadcrumbs, Sync Workspace, Run Guided Demo, 4-card KPI Strip, and Quick Workflows launcher."
  :roles="['PlatformAdmin']"
/>

## Top Navigation Chrome (`header.topbar`)

| Control | Element ID | Behaviour |
| :--- | :--- | :--- |
| **Sidebar Toggle** | `#sidebarToggleBtn` | Collapses or expands the left navigation rail (`is-sidebar-collapsed`), updating `aria-expanded` to maximise canvas space on dense tables. |
| **Brand Wordmark** | `.brand` | Displays the NineLives shield logo (`/logo.png`) and suite label (`NineLives \| Security Operations`). |
| **Command Palette Trigger** | `#cmdPaletteBtn` | Opens the Global Command Palette (`Search cases, chambers, or jump...` + `⌘K` badge). |
| **Audit Chain Health Pill** | `#chainPill` | Live cryptographic verification status (`Audit Chain: Verified (N)` in green or `Audit Chain: TAMPER DETECTED` in red). |
| **Active Lives Pill** | `#chamberPill` | Live active chamber count fetched from `GET /healthz` (`Active Lives: N`). |
| **Session Identity Pill** | `#authPill` | Shows `email (Role1, Role2)`. Clicking opens the **[Session Account Popover](/getting-started/authentication#inspecting-your-active-session-account-popover)** displaying Auth Method, Session ID, Roles, Expiry (UTC), and all Granted Permissions. |
| **Sign Out Button** | `#logoutBtn` | Immediately calls `POST /api/v1/auth/logout`, clears cookies and all in-memory UI state, and returns to the Zero-Leak SSO Gate. |

## Collapsible Docked Left Rail (`#sideNav`)

The left rail groups workspace sections into three categories with live item counters (`#navChambersCount`, `#navCasesCount`, `#navAuditCount`) and automatically hides sections your role lacks permission to access:

| Group | Nav Link | Target Section | Visibility Condition |
| :--- | :--- | :--- | :--- |
| **Workspace** | Overview & Launch | `#quickStartHub` | All authenticated users |
| **Workspace** | Live Threat Intel | `#cyberbroCard` | `enrich:cyberbro` |
| **Workspace** | Triage & Analysis | `#analystFormsGrid` | `cases:create` or `artifacts:analyze` |
| **Operations** | Detonation Chambers *(count)* | `#chambersCard` | `chambers:read` |
| **Operations** | Investigation Cases *(count)* | `#casesCard` | `cases:read` |
| **Governance** | Audit Ledger *(count)* | `#auditCard` | `audit:read` |
| **Governance** | Access Control | `#rbacCard` | `admin:rbac_read` (`PlatformAdmin` only) |

Clicking any link smoothly scrolls to the section, updates the active indicator, and updates the contextual breadcrumb (`#activeBreadcrumb`).

## Workspace Header & Executive KPI Strip

- **Contextual Breadcrumbs**: Shows `Security Operations / <Active Section>` (e.g., `Control Plane Overview`, `Detonation Chambers`, `Audit Ledger`).
- **Sync Workspace (`#refreshAllBtn`)**: Refreshes `/healthz`, cases, chambers, audit ledger, and RBAC matrix (for `PlatformAdmin`) in parallel and confirms with a `Workspace synchronised.` toast.
- **Run Guided Demo (`#startDemoBtn`)**: Launches the 3-step interactive walkthrough banner (visible when holding `cases:create` or `enrich:cyberbro`).
- **4-Card Executive KPI Strip (`#kpiStrip`)**:
  1. **Active Chambers**: Running count + subtitle (`X quarantined · Y total provisioned` when quarantined workspaces exist).
  2. **Investigation Cases**: Cases that are not closed + subtitle (`N malicious or suspicious`).
  3. **Audit Ledger Integrity**: `Verified` (green) with chained entry count, or `Tamper Alert` (red) with failure reason.
  4. **Session Access Scope**: Active role(s) + exact granted permission count (e.g., `11 granted permissions`).

## Quick Workflows Hub (`#quickStartHub`)

Four role-aware action tiles jump straight to core workflows and automatically focus the primary input:

| Tile | Permission Required | Action Performed |
| :--- | :--- | :--- |
| **Launch Live Threat Intel** | `enrich:cyberbro` | Opens `/cyberbro` inside the embedded live preview iframe, scrolls to Live Threat Intel, and focuses `#quickIntelInput`. |
| **Inspect Suspicious URL** | `cases:create` | Scrolls to Phishing & IoC Triage and focuses `#caseTitle`. |
| **Scan Suspicious File** | `artifacts:analyze` | Scrolls to Static Artefact Triage and focuses `#sampleFile`. |
| **Manage Detonation Chambers** | `chambers:read` | Scrolls to Detonation Chambers. |

## Global Command Palette (`⌘K` / `Ctrl+K`)

Press **`⌘K`** (macOS) or **`Ctrl+K`** (Windows/Linux)—or click the topbar search button—from anywhere in the authenticated portal to open the Jira/Atlassian-style **Global Command Palette** (`#cmdModal`).

<ScreenshotFigure
  src="/screenshots/05-command-palette.png"
  alt="NineLives Global Command Palette modal opened with Cmd+K"
  title="Global Command Palette (⌘K / Ctrl+K) — RBAC-Scoped Sections, Actions, Cases & Chambers"
  caption="Filters as you type across Navigation sections, Quick Actions (including Kasm profile launches, Verify Audit Hash Chain, Sync All Workspace Data, and Guided Demo), up to 12 cases of the current list, and up to 8 Detonation Chambers—strictly scoped to your role's permissions."
  :roles="['All Authenticated']"
/>

### Command Palette Groups & Keyboard Shortcuts

| Group | Included Entries (RBAC-Filtered) |
| :--- | :--- |
| **Navigation** | Jump to any section permitted for your role (`Overview`, `Live Threat Intel`, `Phishing & Malware Triage`, `Detonation Chambers`, `Investigation Cases Queue`, `Audit Ledger`, `Access Control & RBAC Matrix`). |
| **Quick Actions** | `Verify Audit Hash Chain`, `Sync All Workspace Data`, `Launch Isolated Firefox Chamber`, `Launch Isolated Chromium Chamber`, `Launch Isolated Tor Browser Chamber`, `Run Guided Demo Walkthrough`. |
| **Investigation Cases** | The first 12 cases of the list as it is filtered now (`CASE-ID: Title` with verdict & risk score) — selecting opens the **Case Inspector Drawer** immediately. |
| **Detonation Chambers** | Up to 8 recent chambers (`chm-id (Profile)` with status) — selecting jumps directly to **Detonation Chambers**. |

### Keyboard Reference

| Shortcut | Scope | Action |
| :--- | :--- | :--- |
| `⌘K` / `Ctrl+K` | Global (authenticated) | Toggle Global Command Palette open/closed. |
| `↓` / `↑` | Command Palette | Move selection highlight down or up (wraps smoothly). |
| `Enter` | Command Palette | Execute the currently highlighted command or open the selected case. |
| `Escape` | Global | Dismiss Command Palette, Case Inspector Drawer, and Session Account Popover. |

## Toast Notifications & Responsive Mobile Layout

- **Accessible Toasts (`#toastRegion`, `aria-live="polite"`)**: Non-blocking status toasts confirm actions (`ok`, `info`, `warn`, `danger`) and automatically dismiss after 4 seconds.
- **Responsive Design (`320px` – `1440px+`)**: The docked shell collapses cleanly on tablets and phones with zero horizontal overflow (continuously verified in Playwright E2E `Journey 8` across `320px`, `375px`, `414px`, `768px`, and `1280px`).

<ScreenshotFigure
  src="/screenshots/20-mobile-responsive-view.png"
  alt="NineLives SOC Console rendered on a 390px mobile viewport with zero horizontal overflow"
  title="Mobile & Tablet Responsive Layout (390×844)"
  caption="Responsive layout verified across 320px to 1440px+ viewports: stacked KPI summary cards, accessible topbar controls, and zero horizontal overflow."
  :roles="['All Authenticated']"
/>

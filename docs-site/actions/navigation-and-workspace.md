# Finding your way in the console

<RoleBadges
  :roles="['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  label="Available To:"
/>

<ScreenshotFigure
  src="/screenshots/02-control-plane-overview.png"
  alt="The overview with the cases that are assigned to the user, the unassigned ones, and the latest activity"
  title="Overview"
  caption="Your cases come first, then those that nobody has taken yet."
  :roles="['PlatformAdmin']"
/>

## Workspaces

The menu on the left opens a workspace. It only shows those that your role can use.

| Workspace | What it is for | Permission |
| :--- | :--- | :--- |
| **Overview** | What others have changed in your cases, your cases, unassigned cases with the most urgent first, who has how many, the latest activity and, for those who can open them, the chambers that run now. Review [unconfirmed workspaces](/actions/detonation-chambers#unconfirmed-workspaces) by count and oldest age. Several open reports of the same email are one row. | Everybody |
| **[Cases](/actions/investigation-cases)** | The queue, with filters and an export. | `cases:read` |
| **[Triage](/actions/phishing-triage)** | Check an email or a file, or a link or text. Each becomes a case. | `cases:create` or `artifacts:analyze` |
| **[Threat intelligence](/actions/live-threat-intel)** | Look up an address, a domain, a link or a hash. | `enrich:cyberbro` |
| **[Detonation chambers](/actions/detonation-chambers)** | Disposable browsers: start, open, quarantine and burn them. | `chambers:read` |
| **[Reports](/actions/reports)** | What became of the cases of a month or another period, to print or to improve the rules. | `cases:read` |
| **[Audit ledger](/actions/audit-and-compliance)** | Who did what, with search, verification and export. | `audit:read` |
| **System** | Whether the connections to other services work, warnings about settings, and the settings in force. | `admin:system` |
| **Access control** | Who is signed in, which group gives which role, and what each role may do. | `admin:rbac_read` |

The colours are light or dark, as your system says. To choose one yourself, open the menu under your address at the top right. The browser remembers it.

## Addresses

Each view has an address: the workspace, its filters, the open case and its tab. You can send it to a colleague, keep it as a bookmark, or reload the page.

- `/#casesCard?status=Closed&verdict=Malicious` shows the closed cases with a malicious verdict.
- `/cases/CASE-20261226-3F70555A#evidence` opens a case on the tab with its evidence.

"Back" closes a case and leads to where you opened it. Whoever has no session signs in first and then gets to the case.

## The bar at the top

- **Search or jump to…** opens the command palette.
- The button with your address opens your session: roles, permissions, when it ends, the guided tour, and **Sign Out**.
- A warning appears only when something is wrong: the audit ledger was changed by something else or could not be checked, or NineLives does not answer.

## Command palette

Press **⌘K** or **Ctrl+K** to go to a workspace, start something, open a case, or go to the list of chambers. You only find what your role can use. The palette lists the cases of the current list. **Search all cases for "…"** looks through every case.

<ScreenshotFigure
  src="/screenshots/05-command-palette.png"
  alt="The command palette with matching workspaces and cases"
  title="Command palette"
  caption="Type a part of a title, a case number or the name of a workspace."
  :roles="['All Authenticated']"
/>

| Key | What it does |
| :--- | :--- |
| `⌘K` or `Ctrl+K` | Opens and closes the palette. |
| `↑` `↓`, then `Enter` | Chooses a result. |
| `←` `→` | Moves between the tabs of an open case. |
| `Escape` | Closes the palette, or else the open case. |

## On a phone

The menu becomes a row at the top. The queue shows the title, the verdict and the assignee of each case, and a case fills the screen.

<ScreenshotFigure
  src="/screenshots/20-mobile-responsive-view.png"
  alt="The overview on a phone"
  title="On a phone"
  caption="The layout is checked from 320 px on with every change."
  :roles="['All Authenticated']"
/>

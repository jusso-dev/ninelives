# Design: NineLives Enterprise Security Operations Portal

An enterprise control-plane design system benchmarked against **10 leading enterprise operational portals, SOC consoles, and browser-isolation platforms**, engineered for high information density, calm visual hierarchy, long analyst shifts, and strict Content-Security-Policy compliance.

## 10-Product Enterprise UI Benchmark & Adaptations

| Reference Product | Adopted Enterprise UI Pattern | NineLives Implementation |
| :--- | :--- | :--- |
| **ServiceNow Next Experience (Polaris)** | Unified top chrome, contextual workspace sub-header, collapsible left rail, and tabbed right-hand record inspector. | Collapsible docked sidebar (`#sidebarToggleBtn`), contextual workspace header with breadcrumbs, and 6-tab slide-over Case Inspector (`Overview`, `Activity`, `Indicators`, `Evidence & Sandboxes`, `Exposure & Response`, `Raw JSON`). |
| **Jira Service Management / Confluence** | Global `⌘K` / `Ctrl+K` Command Palette in top navigation bar and breadcrumb context trails. | Global search and command palette (`#cmdPaletteBtn` / `⌘K`) searching sections, live cases, chambers, and RBAC-gated actions with keyboard navigation. |
| **Kasm Workspaces** | Profile card launcher grid for disposable browser workspaces, active session countdown visibility, and administrator session containment. | One-click Kasm CE Browser Profile Launcher Shelf (`Firefox Isolated`, `Chromium Isolated`, `Tor Browser Isolated`), live remaining TTL countdowns, and a dedicated `PlatformAdmin` Workspace Quarantine bar with single-workspace and bulk containment actions (`Quarantine`, `Release`, `Burn Life`). |
| **Microsoft Sentinel / Defender XDR** | Incident queue with visual risk-score bars, entity counts, and slide-over blade with Sentinel write-back. | Inline Risk Score progress meters (`0 to 100`), IoC count badges, and contextual Sentinel write-back action inside the Case Inspector. |
| **CrowdStrike Falcon Console** | Fast one-click inline verdict/severity facet filter pills with live counts. | Synchronised verdict facet strip (`All`, `Malicious`, `Suspicious`, `Benign`, `Unknown`) with live counts above the Investigation Cases table. |
| **Cloudflare Zero Trust / One** | Full-bleed docked enterprise app shell (flush top bar, full-height left navigation rail, and structured content canvas). | Full-bleed CSS grid shell (`.app-shell`) with sticky full-height `.side-rail` (`#FAFBFC`) and structured content canvas collapsing cleanly on mobile and tablet viewports. |
| **Okta / Microsoft Entra Admin Centre** | Topbar session identity popover and searchable RBAC role/permission governance matrix. | Interactive Account Popover (`#accountPopover`) showing display name, auth method, session ID, expiry, roles, and granted permissions, plus a live search filter (`#rbacFilter`) on the RBAC Matrix. |
| **Splunk SOAR / Cortex XSOAR** | Structured triage summary cards paired with copyable telemetry payloads. | Visual verdict, risk meter, and IoC count cards above copyable JSON panels for both Phishing Triage and Static Artefact Analysis. |
| **Datadog / Elastic Security (Kibana)** | Expandable audit/event log rows revealing full cryptographic and forensic fields on click. | Click-to-expand Audit Ledger rows surfacing `Auth Method`, `Source IP`, `Entry ID`, `Previous Hash`, full `SHA-256 Entry Hash`, and `Event Metadata`. |
| **VirusTotal Enterprise / Any.Run** | Front-and-centre observable lookup bar with quick sample chips and full-bleed interactive preview. | Quick sample observable chips (`1.1.1.1`, `8.8.8.8`, sample URL, CVE) paired with the embedded RBAC-gated Cyberbro preview frame. |

## Visual Direction
- **Enterprise Control Plane**: Crisp neutral light surfaces, high-contrast slate typography, structured 1px borders, subtle elevation, and quiet status-dot telemetry.
- **Zero visual noise**: No dark cyberpunk neon blooms, glowing borders, background grid patterns, loud coloured header pills, duplicated brand logos, slash-prefixed kickers, or ornamental brackets.
- **Role-scoped admin containment**: `PlatformAdmin` users see a restrained slate containment bar with an amber left accent border above the Detonation Chambers table to quarantine individual or all active Kasm workspaces with an audited reason, while non-admin roles never see administrative controls.

## Colour System (OKLCH Enterprise Neutral & Cobalt Tokens)
- `--color-canvas`: `oklch(96.8% 0.004 250)` (`#F4F5F7`: calm neutral portal backdrop)
- `--color-surface`: `oklch(100% 0 0)` (`#FFFFFF`: cards, drawers, topbar, modals)
- `--color-surface-subtle`: `oklch(98.4% 0.003 250)` (`#FAFBFC`: docked sidebar, table headers, wells)
- `--color-surface-muted`: `oklch(95.2% 0.005 250)` (`#F1F2F4`: interactive hover fill)
- `--color-ink`: `oklch(26.5% 0.032 256)` (`#172B4D`: primary headings and body text)
- `--color-ink-secondary`: `oklch(42.5% 0.028 256)` (`#44546F`: secondary copy and labels)
- `--color-muted`: `oklch(52.5% 0.022 254)` (`#626F86`: metadata and helper captions)
- `--color-border`: `oklch(89.5% 0.008 250)` (`#DFE1E6`: standard structural rules)
- `--color-border-strong`: `oklch(79.5% 0.014 252)` (`#C1C7D0`: inputs and emphasis borders)
- `--color-accent`: `oklch(51.0% 0.185 256)` (`#0C66E4`: enterprise cobalt primary action)
- `--color-accent-hover`: `oklch(44.5% 0.175 256)` (`#0055CC`: primary hover)
- `--color-accent-soft`: `oklch(95.2% 0.024 252)` (`#E9F2FF`: active nav and callout fill)
- `--color-ok`: `oklch(46.0% 0.125 154)` (`#1F845A`: subtle status dots only)
- `--color-warn`: `oklch(48.0% 0.130 62)` (`#974F0C`: suspicious, warning, and quarantine status)
- `--color-danger`: `oklch(49.0% 0.185 25)` (`#AE2E24`: malicious, failed, and tamper alerts)
- `--color-focus`: `oklch(58.0% 0.175 254)` (`#388BFF`: crisp 2px focus ring)

## Typography & Accessibility (Strict CSP `font-src 'self'`)
- UI & Headings: `-apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", Roboto, "Helvetica Neue", Arial, sans-serif`
- Technical / Monospace (strictly for IDs, SHA-256 hashes, IPs, UDP ranges, timestamps, JSON): `"SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace`
- Full keyboard accessibility (`⌘K`/`Ctrl+K` palette, `Escape` modal/drawer/popover dismiss, `2px` `:focus-visible` rings, `aria-live="polite"` toasts, and `@media (prefers-reduced-motion: reduce)`).
- Zero external CDN assets, zero `innerHTML` with dynamic data, zero horizontal overflow across `320px` to `1440px+`.

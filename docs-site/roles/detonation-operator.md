# DetonationOperator Role Guide (Interactive Sandboxes)

<RoleBadges
  :roles="['DetonationOperator']"
  :permissions="['artifacts:analyze', 'audit:export', 'audit:read', 'cases:create', 'cases:read', 'cases:update', 'chambers:access', 'chambers:burn', 'chambers:launch', 'chambers:read', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:writeback']"
  label="Role:"
/>

**`DetonationOperator`** (Entra ID App Role: `NineLives.DetonationOperator` · Recommended Security Group: `SG-NineLives-DetonationOperator`) is NineLives' full operational SOC responder role. It combines **all 11 `SocAnalyst` permissions** with **3 interactive detonation chamber lifecycle permissions** (`chambers:launch`, `chambers:access`, `chambers:burn`) to provision, interactively browse inside, and destroy disposable **Kasm Workspaces CE** (or legacy Neko) browser sandboxes.

## Workspace Screenshot (`DetonationOperator`)

<ScreenshotFigure
  src="/screenshots/11-role-detonation-operator.png"
  alt="NineLives Detonation Chambers view rendered for a DetonationOperator user"
  title="DetonationOperator Workspace — Kasm CE Profile Launcher, Open Chamber & Burn Life"
  caption="DetonationOperator sees the 'Launch Detonation Chamber' toggle in Phishing Triage, the one-click Kasm CE Browser Profile Launcher Shelf (Firefox, Chromium, Tor Browser), the 'Custom Launch' button, and 'Open Chamber' + 'Burn Life' row actions. Notice that the amber PlatformAdmin Workspace Quarantine Bar, per-row 'Quarantine'/'Release' buttons, and 'Access Control' nav link remain hidden—and quarantined chambers cannot be opened."
  :roles="['DetonationOperator']"
/>

## Granted Permissions (14 of 19)

Includes all **11** `SocAnalyst` permissions plus **3** detonation chamber permissions:

| Permission | What It Unlocks |
| :--- | :--- |
| `chambers:launch` | Provision disposable Kasm CE (or legacy Neko) browser sessions via: (1) the **Kasm CE Profile Launcher Shelf** (`Firefox`, `Chromium`, `TorBrowser`), (2) the **Custom Launch** inline form (`#standaloneChamberForm`), (3) checking **Launch Detonation Chamber** inside **Phishing & IoC Triage**, (4) **`⌘K` Command Palette** quick-launch actions, or (5) **Open Isolated** next to a link of a case. |
| `chambers:access` | Click **Open Chamber** on any `Running` chamber to mint a short-lived **AES-256-GCM ephemeral access token** (`POST /api/v1/chambers/{id}/token`, max 5 min or remaining chamber TTL), receive a scoped `HttpOnly` chamber cookie, pass reverse-proxy `forward_auth` (`GET /api/v1/chambers/{id}/authorize`), and open the live KasmVNC browser session in a new tab. |
| `chambers:burn` | Click **Burn Life** (`POST /api/v1/chambers/{id}/burn`) on any `Running` or `Quarantined` chamber to immediately call Kasm CE `destroy_kasm` (`force: true`)—or force-remove the legacy container—destroying all ephemeral browser state and logging `chamber.burn`. |

## Complete List of Additional Actions Beyond `SocAnalyst`

1. **One-Click Clean-Room Browser Launch (Kasm Launcher Shelf)**
   - In **Detonation Chambers**, click **Launch Firefox**, **Launch Chromium**, or **Launch Tor** to provision an instant clean-room chamber (`caseId: CASE-CLEANROOM`, 15-minute TTL).
   - Or trigger any of the three profiles straight from the **`⌘K` Command Palette**.
2. **Custom Detonation Chamber Launch**
   - Click **Custom Launch** (`#toggleLaunchChamberBtn`) to expand the inline provisioning form: specify **Case Reference**, optional **Target URL** (SSRF-validated and stripped of control characters), **Browser Profile**, and **TTL (1–60 minutes)**, then click **Provision**.
3. **Inline Detonation During Phishing Triage**
   - In **Phishing & IoC Triage**, check **Launch Detonation Chamber** (`#launchNeko`), choose **Browser Profile** and **TTL (min)**, and click **Run Triage** to create the case, enrich IoCs, and provision a linked chamber in one atomic workflow.
4. **Interactive Remote Browsing via KasmVNC**
   - Click **Open Chamber** on any `Running` chamber row. NineLives mints an ephemeral access token (preserving Kasm's `#/connect/kasm/...` SPA URL fragment), audits `chamber.access_token.issued`, and opens the isolated browser tab.
   - Use KasmVNC's side Control Panel to adjust streaming quality, fullscreen mode, or clipboard sharing—never exposing your corporate endpoint.
5. **Single-Click Disposal ("Burn Life")**
   - As soon as triage finishes, click **Burn Life** to destroy the workspace immediately rather than waiting for the `ChamberReaperService` TTL expiry.

## Behaviour When a Workspace Is Quarantined by `PlatformAdmin`

If a `PlatformAdmin` quarantines a running chamber during an active investigation:
- The chamber status transitions to **`Quarantined`** and displays the admin's quarantine reason and email in the table.
- The **Open Chamber** button disappears immediately.
- Any attempt to mint a token via `POST /api/v1/chambers/{id}/token` fails with **HTTP `423 Locked`** and logs `chamber.access_token.denied`.
- Any reverse-proxy `forward_auth` check via `GET /api/v1/chambers/{id}/authorize` fails with **HTTP `403 Forbidden`** and logs `chamber.authorize.denied`.
- `DetonationOperator` **cannot** release a quarantined workspace (`403 Forbidden`), but retains **Burn Life** (`chambers:burn`) if emergency destruction is authorised.

## Explicitly Blocked Actions (HTTP `403 Forbidden`)

| Blocked Capability | Blocked Endpoint(s) | Server Response |
| :--- | :--- | :--- |
| Quarantining or releasing workspaces | `POST /api/v1/chambers/{id}/quarantine`, `/{id}/release` | `403 Forbidden` |
| Viewing Enterprise RBAC & Entra ID Matrix | `GET /api/v1/rbac/matrix` | `403 Forbidden` |
| Triggering Sentinel DCR audit shipping | `POST /api/v1/audit/ship-sentinel` | `403 Forbidden` |
| Direct Sentinel incident ingestion (without HMAC) | `POST /api/v1/sentinel/incidents/ingest` | `403 Forbidden` |

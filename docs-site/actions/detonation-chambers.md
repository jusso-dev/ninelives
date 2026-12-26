# Detonation Chambers (Kasm Workspaces CE & Live Sandboxes)

<RoleBadges
  :roles="['DetonationOperator', 'PlatformAdmin', 'SoarAutomation', 'SocViewer', 'SocAnalyst']"
  :permissions="['chambers:read', 'chambers:launch', 'chambers:access', 'chambers:burn']"
  label="Roles (Scoped):"
/>

The **Detonation Chambers** deck (`#chambersCard`) orchestrates disposable, network-isolated remote browser sandboxes powered by **Kasm Workspaces Community Edition** (primary backend over HTTPS/KasmVNC) or an optional legacy Docker/`m1k1o/neko` fallback (`Kasm:Enabled=false`).

## Role Breakdown on Detonation Chambers

| Action | Required Permission | Allowed Roles |
| :--- | :--- | :--- |
| View chambers, filter by status, monitor TTLs | `chambers:read` | All 5 roles (`SocViewer`+) |
| Launch via Kasm Profile Shelf, Open Link in Chamber, or Triage | `chambers:launch` | `DetonationOperator`, `SoarAutomation`, `PlatformAdmin` |
| Click **Open Chamber** (mint token & browse via KasmVNC) | `chambers:access` | `DetonationOperator`, `PlatformAdmin` *(intentionally omitted from `SoarAutomation`)* |
| Click **Burn Life** (immediately destroy chamber) | `chambers:burn` | `DetonationOperator`, `SoarAutomation`, `PlatformAdmin` |
| **Quarantine**, **Quarantine All Running**, **Release** | `chambers:quarantine` | `PlatformAdmin` only ([see Quarantine Guide](/actions/workspace-quarantine)) |

## 1. One-Click Kasm CE Browser Profile Launcher Shelf

Roles holding `chambers:launch` see the Kasm-inspired **3-card Browser Profile Launcher Shelf** (`#kasmLauncherShelf`) for instant clean-room sessions (`caseId: CASE-ADHOC`, 15-minute TTL):

| Profile Card | Profile Enum | Typical SOC Use Case |
| :--- | :--- | :--- |
| **Firefox Isolated** | `Firefox` | General phishing links, anti-fingerprint browsing, and credential-harvest inspection. |
| **Chromium Isolated** | `Chromium` | JavaScript-heavy lures, OAuth consent flows, Brave/Chromium rendering, and DevTools capture. |
| **Tor Browser Isolated** | `TorBrowser` | Onion-routed attribution checks and hostile threat-actor infrastructure reconnaissance. |

You can also launch any of the three profiles instantly from anywhere using **`⌘K`** → `Launch Isolated Firefox/Chromium/Tor Browser Chamber`.

From a case, click **Open Isolated** next to a link under **Indicators**. That fills in the custom launch form below with the case and the link. A role that cannot launch chambers sees whom to ask instead.

## 2. Open Link in Chamber Inline Drawer (`#standaloneChamberFormWrap`)

Need to bind a chamber to a specific `CaseId`, pre-load a `TargetUrl`, or set a custom TTL (`1–60` minutes)? Click **Open Link in Chamber** (`#toggleLaunchChamberBtn`) in the Detonation Chambers toolbar:

<ScreenshotFigure
  src="/screenshots/16-custom-chamber-launch.png"
  alt="Custom Detonation Chamber Launch inline drawer expanded above the chambers table"
  title="Custom Detonation Chamber Launch Drawer"
  caption="Clicking 'Open Link in Chamber' reveals the inline form to specify Case Reference, optional SSRF-guarded Target URL, Browser Profile (Firefox / Chromium / TorBrowser), and custom TTL (1–60 min), then click 'Provision'."
  :roles="['DetonationOperator', 'PlatformAdmin']"
/>

1. Enter **Case Reference** (default `CASE-ADHOC`, or paste a real `CASE-...` ID).
2. Optionally enter **Target URL**, also a defanged one (validated against `ISsrfGuard` and stripped of control/newline characters to prevent env-var injection `TM-03`).
3. Choose **Profile** (`Firefox`, `Chromium`, `TorBrowser`) and **TTL (min)** (`1–60`, clamped to `Kasm:MaxTtlMinutes`).
4. Click **Provision** (`POST /api/v1/chambers/launch`). NineLives auto-discovers enabled Kasm CE images via `POST /api/public/get_images`, requests a new session via `POST /api/public/request_kasm`, polls `POST /api/public/get_kasm_status` until `operational_status == running`, checks `MaxConcurrentChambers` (default `5` to align with Kasm CE), and appends `chamber.launch` to the audit ledger. The history of the case names who started, opened and burned which browser. To start one is not to look at the page, so a report about the case says both.

## 3. Filtering, Live TTLs & Chamber Lifecycle States

Use the status dropdown (`#chamberStatusFilter`) to filter by `All statuses`, `Provisioning`, `Running`, `Quarantined`, `Burned`, or `Failed`, and click **Refresh** (`#refreshChambersBtn`) at any time.

| Chamber Status | Meaning & Behaviour |
| :--- | :--- |
| **`Provisioning`** | The session is starting. Counts against the quota and can be burned, which also ends the wait of whoever launched it. If NineLives restarts meanwhile, the session is ended within a few minutes. |
| **`Running`** | Active sandbox counting against concurrency quota; the time that is left counts down (`Xm Ys remaining`), and whoever has started or opened it is warned two minutes before the end, on the page and in the title of its tab. **Open Chamber**, **+15 Minutes** (up to `Kasm:MaxTtlMinutes` from now, and 8 hours in all), **Quarantine** (`PlatformAdmin`), and **Burn Life** available. |
| **`Quarantined`** | Frozen by `PlatformAdmin`; shows until when it is kept, by whom and why; **Open Chamber** removed (`423 Locked` / `403 Forbidden`); **Release** (`PlatformAdmin`) and **Burn Life** available. |
| **`Terminating`** | The session is being ended, or Kasm has not confirmed that yet. Access is blocked before Kasm is asked, and NineLives retries every 30 seconds. |
| **`Burned`** | Destroyed via **Burn Life** or automatic TTL reaper (`ChamberReaperService`); zero persistent container state. The row says when it ended, how long it ran, why, and by whom. |
| **`Failed`** | The session did not start, or not within `Kasm__PollReadyTimeoutSeconds`. The row says why. When Kasm did not answer, it can have started a session that NineLives has no ID for. The reason then says what to look for in Kasm, see [below](#a-session-that-only-kasm-knows). |

Each row also names who started the chamber, who has opened it, and its case. **Burn Life** ends your own chamber at once. For the chamber of a colleague, or one that is quarantined, it asks first, because nothing in the browser can be brought back.

::: warning A chamber opens links, not files
NineLives does not keep the files that it analyses, so it cannot put one into a chamber. It reads them without running them, see [files](/actions/artifact-analysis). `sampleSha256` in the API only notes which file a chamber is about. To open a file, upload it to your own sandbox, or use the file transfer of Kasm if your workspace allows it.
:::

## 4. Opening a Live Kasm Workspaces CE Browser Session (`Open Chamber`)

Clicking **Open Chamber** (`[data-testid="open-chamber-btn"]`) on a `Running` chamber performs a secure, zero-trust handoff:

1. Calls `POST /api/v1/chambers/{chamberId}/token`.
2. NineLives verifies the caller holds `chambers:access` and confirms the chamber is `Running` (not `Quarantined` or `Burned`).
3. Mints a short-lived **AES-256-GCM ephemeral chamber token** (valid for at most **5 minutes** or until chamber TTL expiry, whichever comes first), sets a scoped `HttpOnly; Secure` cookie (`__Host-ninelives_chamber`), preserves Kasm's SPA `#/connect/kasm/...` URL fragment, and logs `chamber.access_token.issued`.
4. Opens the isolated KasmVNC browser session in a new browser tab (`noopener,noreferrer`).
5. Behind Caddy / WAF, `forward_auth` validates every chamber path against `GET /api/v1/chambers/{chamberId}/authorize` (`TM-01`) before forwarding frames.

### Live Kasm Workspaces CE Sessions in Action

<ScreenshotFigure
  src="/screenshots/07-live-kasm-firefox-workspace.png"
  alt="Live Kasm Workspaces CE Anti-Fingerprint Firefox session with KasmVNC Control Panel open"
  title="Live Kasm Workspaces CE — Anti-Fingerprint Firefox Session & KasmVNC Control Panel"
  caption="Real disposable Firefox workspace streamed over HTTPS/KasmVNC showing the left-side KasmVNC Control Panel (Sound, Fullscreen, Clipboard sharing, Download/Upload policy controls, Displays, Streaming Quality, and Delete Session) inspecting MITRE ATT&CK T1566."
  :roles="['DetonationOperator', 'PlatformAdmin']"
/>

<ScreenshotFigure
  src="/screenshots/08-live-kasm-brave-threat-intel.png"
  alt="Live Kasm Workspaces CE Isolated Brave Chromium workspace browsing CISA KEV"
  title="Live Kasm Workspaces CE — Isolated Chromium/Brave Workspace (CISA KEV Triage)"
  caption="Real disposable Chromium/Brave workspace streamed over KasmVNC—completely decoupled from the analyst's corporate workstation, credentials, and internal network."
  :roles="['DetonationOperator', 'PlatformAdmin']"
/>

### Chambers of the Neko backend

Neko opens in the same way. The link signs you in to the page of the chamber, and the browser in it has already opened the target. Its traffic goes through the egress proxy, and it cannot resolve names by itself. The ad blocker of the Neko image is left out, because it would hide what a hostile page does.

These chambers have the address of the console, so NineLives treats them as hostile. Caddy passes them no cookies, and of their answers only the headers that a page needs. It lets their page talk only to its own path, and refuses redirects. A hostile page can still sign you out of the console, but not act as you. If you use another proxy, it has to do the same for `/chambers/*`; the rules are in `deploy/caddy/Caddyfile`.

## 5. Burning a Life (`Burn Life`) & Automatic TTL Reaping

- **One-Click Disposal**: Click **Burn Life** (`[data-testid="burn-chamber-btn"]`) to call `POST /api/v1/chambers/{chamberId}/burn`. NineLives invokes Kasm CE `POST /api/public/destroy_kasm` (`force: true`)—or force-removes the legacy container—destroying all memory, cookies, downloads, and filesystem state, and appends a `chamber.burn` audit entry.
- **Automatic TTL Reaper (`ChamberReaperService`)**: A background hosted service continuously monitors `ExpiresAtUtc` across all `Running` and `Quarantined` chambers and automatically burns any expired session so forgotten sandboxes never linger. It also notices within a minute or so that a session has already ended, for example because somebody deleted it in Kasm, and gives its place to the next one. This needs the permission `Sessions View` for the API key of Kasm.

### A session that only Kasm knows

When Kasm does not answer the request for a session, NineLives cannot know whether it runs. The chamber is `Failed`, and its reason and the ledger name the environment variable `NINELIVES_CHAMBER_ID` of the session to look for. Delete it in Kasm. Otherwise Kasm ends a session by itself when nobody has been connected for an hour, unless the group setting `keepalive_expiration` says something else.

Containers of the Neko backend have a name that NineLives knows beforehand, so it ends these itself.

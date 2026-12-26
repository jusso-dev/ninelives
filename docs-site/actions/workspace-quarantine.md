# Admin Workspace Quarantine & Containment

<RoleBadges
  :roles="['PlatformAdmin']"
  :permissions="['chambers:quarantine']"
  label="Exclusive Role:"
/>

NineLives provides dedicated **`PlatformAdmin`-exclusive workspace quarantine controls** (`chambers:quarantine`) so security administrators can immediately contain a suspected compromised, exfiltrating, or misbehaving detonation chamber without disrupting the rest of the SOC.

<ScreenshotFigure
  src="/screenshots/03-kasm-chambers-and-cases.png"
  alt="PlatformAdmin Workspace Quarantine & Containment bar and Quarantined chamber row"
  title="PlatformAdmin Workspace Quarantine & Containment Controls"
  caption="The amber-bordered PlatformAdmin containment bar sits directly above the Kasm Profile Launcher Shelf, allowing single-workspace 'Quarantine' or bulk 'Quarantine All Running' with a custom audited reason. Quarantined rows display the reason, quarantining admin, 'Access locked' countdown, and 'Release' / 'Burn Life' actions."
  :roles="['PlatformAdmin']"
/>

## When to Use Workspace Quarantine

- **Egress Anomaly / Policy Breach**: Squid 6 or Azure Firewall logs unexpected C2 beaconing or high-volume outbound transfer from an active chamber.
- **Forensic Preservation**: You need to lock analyst KasmVNC access immediately while reviewing egress logs, case metadata, or container state before deciding whether to release or destroy.
- **Emergency SOC Freeze**: An active incident requires pausing all running interactive detonation workspaces across the entire platform in one click (**Quarantine All Running**).

::: warning A quarantined session is kept for 24 hours
Its own time stands still, so evidence is not destroyed when the 15 minutes of the chamber are over. After 24 hours, NineLives burns it. Change this with `KASM_QUARANTINE_HOLD_HOURS`. The session takes one of the [places](/reference/configuration), so burn it as soon as you have what you need.

Kasm ends a session to which nobody is connected after an hour. NineLives tells Kasm every five minutes that it is still needed. It cannot do that when the group setting `session_time_limit` is set in Kasm, because this one counts however long the session is needed.
:::

::: tip What quarantine cuts off
Kasm streams directly between the analyst's browser and the Kasm server. Quarantine blocks new access through NineLives and asks Kasm for a new session link, which per Kasm's API documentation invalidates links handed out earlier. To be certain an open stream has ended, also terminate the upstream session (step 3).
:::

## Step-by-Step Containment Actions

### 1. Quarantine a Single Running Workspace
1. Navigate to **Operations → Detonation Chambers** (`#chambersCard`).
2. Enter a reason in the **Workspace Quarantine & Containment** bar input (`#quarantineReasonInput`, e.g., `Suspected anomalous egress during live detonation review`).
3. Click **Quarantine** (`[data-testid="quarantine-chamber-btn"]`) on the target `Running` chamber row.
4. The portal calls `POST /api/v1/chambers/{chamberId}/quarantine` with `{ reason, terminateUpstreamSession: false }`.

### 2. Bulk Quarantine All Running Workspaces
1. Enter the shared containment reason in `#quarantineReasonInput`.
2. Click **Quarantine All Running** (`#quarantineAllBtn`). *(Automatically disabled when 0 chambers are `Running`.)*
3. NineLives quarantines every `Running` workspace in parallel and displays a warning toast confirming how many workspaces were locked.

### 3. Optional Hard Upstream Termination (API)
By default, UI quarantine places a **forensic hold** (`terminateUpstreamSession: false`): analyst access is locked out immediately while the chamber record and upstream container state (paused via Docker `pause` in legacy Neko mode) are preserved for inspection.

To both quarantine **and** immediately kill the upstream Kasm CE container via API:

```bash
curl -sS -X POST "https://soar.example.com/api/v1/chambers/chm-3459ebcb8a10/quarantine" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: NineLives" \
  -b cookies.txt \
  -d '{
    "reason": "Confirmed C2 staging detected — upstream session terminated",
    "terminateUpstreamSession": true
  }' | jq
```

If Kasm or Docker does not confirm the hold, the workspace is still locked in NineLives, but the session itself may keep running. The row then shows a red `quarantineWarning`, and the ledger records the outcome `Degraded`. NineLives asks again every 30 seconds and removes the warning when it was confirmed. Burn the workspace to end the session.

The response reports `upstreamTerminated: true` once Kasm confirms. You can send this request for a workspace that is already quarantined. A terminated workspace cannot be released, only burned.

### 4. Release a Quarantined Workspace Back to `Running`
If forensic review clears the workspace:
1. Click **Release** (`[data-testid="release-chamber-btn"]`) on the `Quarantined` row (`POST /api/v1/chambers/{chamberId}/release`).
2. Status transitions back to **`Running`**, its time goes on where it stopped, the **Open Chamber** button reappears for authorised operators, and `chamber.quarantine.released` is logged to the hash-chained audit ledger.
3. *(If the chamber is no longer in `Quarantined` status, the API returns **`409 Conflict` (`InvalidChamberState`)**.)*

### 5. Permanently Dispose From Quarantine (`Burn Life`)
If forensic review confirms malicious or compromised behaviour, click **Burn Life** (`POST /api/v1/chambers/{chamberId}/burn`) on the quarantined row to permanently destroy the container and record `chamber.burn`.

If Kasm cannot confirm the destruction, the API returns `502`, the chamber shows **`Terminating`**, access stays blocked, and the reaper retries every 30 seconds until the session is gone. It is never reported as burned while it may still be running.

## Enforcement Guarantees While Quarantined

| Enforcement Layer | Behaviour During `Quarantined` Status | HTTP Status | Audit Action Logged |
| :--- | :--- | :---: | :--- |
| **Ephemeral Token Minting** (`POST /api/v1/chambers/{id}/token`) | Blocked for **all** roles (including `PlatformAdmin` and `DetonationOperator`) until released. | `423 Locked` | `chamber.access_token.denied` |
| **Reverse-Proxy `forward_auth`** (`GET /api/v1/chambers/{id}/authorize`) | Denies every existing or new session cookie / chamber token immediately. | `403 Forbidden` | `chamber.authorize.denied` |
| **SOC Console UI** | Removes **Open Chamber** button; displays amber `Quarantined` badge, `quarantineReason`, `quarantinedBy`, and when it will be destroyed. | — | — |
| **Concurrency Quota & TTL Reaper** | Quarantined chambers still count toward `MaxConcurrentChambers` and `ChamberReaperService` burns them after `QuarantineHoldHours` (24). | — | `chamber.burn` (then) |
| **Prometheus Telemetry** (`GET /metrics`) | Tracked live in `ninelives_quarantined_chambers` gauge. | `200 OK` | — |
| **Non-Admin Quarantine/Release Attempts** | `SocViewer`, `SocAnalyst`, `DetonationOperator`, and `SoarAutomation` are strictly blocked. | `403 Forbidden` | — |

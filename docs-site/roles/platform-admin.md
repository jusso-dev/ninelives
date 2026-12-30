# PlatformAdmin

<RoleBadges
  :roles="['PlatformAdmin']"
  :permissions="['admin:audit_ship', 'admin:rbac_read', 'admin:sessions', 'admin:system', 'artifacts:analyze', 'audit:export', 'audit:read', 'cases:create', 'cases:delete', 'cases:read', 'cases:update', 'chambers:access', 'chambers:burn', 'chambers:launch', 'chambers:quarantine', 'chambers:read', 'defender:block', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:ingest', 'sentinel:writeback']"
  label="Role:"
/>

For whoever runs NineLives, and for whoever has to stop something for the whole organisation. The role has all 22 permissions. Seven of them belong to nobody else:

| You want to | Where |
| :--- | :--- |
| Lock a browser and keep it as evidence | [Detonation chambers](#lock-a-chamber-or-all-of-them) |
| Block an indicator on every device, remove an email from all mailboxes, and undo both | **Response** in a case, see [Defender](/integrations/defender) |
| Delete a case for good | **Overview** (below **Details**) in a case, see [Cases](/actions/investigation-cases) |
| See whether every connection works | [System](#does-everything-work) |
| See who is signed in and who gets which role | [Access control](#who-has-access) |
| Sign somebody out everywhere | [Access control](#when-somebody-leaves-or-loses-a-role) |
| Send the audit ledger to Sentinel now | [An API call](#send-the-audit-ledger-to-sentinel-now) |

::: warning Do not work with this role every day
Give it through **Microsoft Entra ID Privileged Identity Management (PIM)**, for a limited time and with MFA. Set `SECURITY_ADMIN_SESSION_TTL_MINUTES` to the length of an activation, for example 60. Otherwise a session keeps the role for hours after the activation has ended. For cases, use `SocAnalyst` or `DetonationOperator`.
:::

## Lock a chamber, or all of them

<ScreenshotFigure
  src="/screenshots/03-kasm-chambers-and-cases.png"
  alt="Detonation chambers with the controls for a quarantine"
  title="Only a PlatformAdmin can quarantine"
  caption="Enter a reason, and quarantine one chamber or all that run."
  :roles="['PlatformAdmin']"
/>

When something is wrong with a running browser, or it has to be kept as evidence, choose **Quarantine**, or **Quarantine All Running…**, and enter a reason. Nobody can open it from then on. Its time stands still, and it is kept for 24 hours. **Release** gives it back, and **Burn Life** ends it. [Workspace quarantine](/actions/workspace-quarantine) has the details, also for the API.

## Who has access

<ScreenshotFigure
  src="/screenshots/19-rbac-governance-matrix.png"
  alt="Access control with the people who are signed in, the keys, the groups and the roles"
  title="Access control"
  caption="Who is signed in, which keys let a script in, which group gives which role, and what each role may do."
  :roles="['PlatformAdmin']"
/>

**Access control** has four parts:

- **Signed in** lists everybody whose session can still be used, with their role.
- **Keys and tokens** lists every configured API key, token and signed webhook, with its roles, permission limits, and when it was last used since startup (never showing secrets).
- **Who gets a role** says what happens to somebody without a role, and lists the groups that you have mapped. In production, it has to say that people without a role cannot sign in.
- **What a role may do** is a table of all permissions, with a search. Who has a role is decided in Entra ID.

## Does everything work?
**System** answers this without a look at the log:

- **Connections** shows what Entra ID, Sentinel, Defender, Kasm (or Docker + **Neko chamber firewall** when using the legacy Neko backend), Cyberbro, Microsoft Teams, and any configured **Outbound proxy** answered last. A red number in the menu counts those that fail, for example because a client secret has expired, an outbound proxy returned `HTTP 407 Proxy Authentication Required` or went offline, or Neko host firewall rules are missing. Failing watched connections (Entra ID, Sentinel, Defender, Kasm, Cyberbro, and Outbound proxy) are automatically retried every 2 minutes by the background connection watch and clear on their own once the service recovers (Docker, Neko chamber firewall, and Teams are checked on demand via **Check Connections** / **Send Test Message** or normal use).
- **Check Connections** tries each enabled service once. It only reads (except when legacy Neko is live, where it runs a 2-second self-cleaning firewall probe container on `ninelives_detonation_net`), and names what is missing: a role on the Sentinel workspace, a permission without consent, a browser that Kasm does not have, an outbound proxy requiring sign-in (`HTTP 407`), or missing `INPUT`/`DOCKER-USER` firewall rules.
- **Send Test Message** (visible when `Notifications__WebhookUrl` is configured) sends a test card to Microsoft Teams and reports whether the workflow accepted it.
- **Where cases come from** shows each API key or signed webhook that can create cases, how many cases it brought in over the last 7 days, and warns when a previously active playbook has been quiet for 3 days.
- **Settings to correct** repeats the warnings from the start, for example about a setting with a typing error, invalid `Security:AllowedOutboundWebPorts` entries, bad `OUTBOUND_PROXY_URL`, or missing Neko chamber firewall rules.
- **Settings in force** says how long cases and sessions are kept, which domains are yours, which outbound web ports are allowed, and when the certificate for the sign-in ends.
- **Background jobs** lists every internal scheduled job running inside NineLives (30-second chamber expiry/teardown reaper, 2-minute connection recovery watch, 5-minute/15-minute audit ledger integrity watch, 6-hour closed-case retention sweep, 1-minute Sentinel audit shipping, and Teams alert queue) with its current state.
- **Secrets and credentials** lists every secret/credential slot NineLives uses (session encryption key, API keys, SAML IdP signing certificate, metrics token, firewall block-list token, Kasm credentials, Azure Entra/Sentinel/Defender auth, Sentinel webhook HMAC secret, Teams webhook) and whether each is configured — showing the environment variable name and never exposing any secret value.

For an alert when nobody is looking, use [the metrics](/getting-started/operations#monitoring).

## Taking over an installation (no handover)

If you inherit a running NineLives deployment from a colleague who left with no handover notes, use this 5-step inventory from the console and host:

1. **Inventory every API key, token, and human access path in Access control:**
   - **Signed in:** review active browser sessions and end any that belong to departed staff.
   - **Keys and tokens:** list every configured API key, `MetricsToken`, `BlockListToken`, and `WebhookHmacSecret`, with its roles, permission limits, and `Last used (UTC)`. Any key the former administrator knew should be rotated ([Rotating secrets](/getting-started/operations#rotating-secrets)).
   - **Who gets a role:** confirm `RequireMappedRole` is enabled and check every mapped Entra ID group.
2. **Inventory every secret, setting, and internal background job in System:**
   - **Secrets and credentials:** see at a glance which secret slots are populated and their exact `.env` variable names (then locate the actual `.env` file or secret store on the Docker host).
   - **Settings in force:** verify `Your domains`, `Outbound proxy`, `Allowed outbound web ports`, `Closed cases` retention, `Sessions` TTL, and `Certificate of the identity provider` expiry date.
   - **Background jobs:** verify which internal loops are active (chamber reaper, connection watch, ledger integrity watch, retention sweep, Sentinel audit shipper, Teams alert queue).
   - **Connections:** click **Check Connections** to verify live credentials and reachability across every enabled integration.
3. **Find every external scheduled job feeding NineLives:**
   - **System → Where cases come from** shows every active Sentinel Logic App playbook or script creating cases. In Azure Portal, inspect the corresponding Logic Apps (`NineLives-Reported-Email`, `NineLives-AutoTriage-Phishing`, `NineLives-Malware-Detonation`) and their Key Vault secret references.
   - On the Docker host, check `crontab -l` / `systemctl list-timers` for scheduled `--backup -` jobs (see [Backup](/getting-started/operations#backup)).
4. **Compare startup history in Audit ledger:**
   - Search **Audit ledger** for `platform.startup` to see the exact non-secret configuration snapshot from every boot and spot recent changes.
5. **Verify backups and restore path:**
   - Run a live backup check into a private temporary file that is always cleaned up on exit (and confirm where encrypted backups are stored off-host):
     ```bash
     (umask 077 && tmp="$(mktemp /tmp/ninelives-check.XXXXXX.db)" && trap 'rm -f "$tmp"' EXIT && \
       docker compose exec -T ninelives-api /app/NineLives.Api --backup - > "$tmp" && \
       sqlite3 "$tmp" 'PRAGMA integrity_check;')
     ```

## When somebody leaves, or loses a role
NineLives asks Entra ID at sign-in only. A session keeps its roles until it ends, 8 hours after the sign-in unless you change `SECURITY_SESSION_TTL_MINUTES`, also when the account was disabled in the meantime.

1. Disable the account in Entra ID, or take the group or app role away.
2. In **Access control**, choose **End Sessions** next to the person and confirm. NineLives immediately:
   - revokes all of their browser sessions across every tab and device;
   - invalidates any chamber access tokens and cookies issued to them before that moment (persisted across restarts and backups);
   - destroys every `Running` or `Provisioning` detonation chamber they launched or opened concurrently (`destroy_kasm` in Kasm or forced container removal in Neko), cutting off any browser tab that is still streaming immediately. Chambers already `Quarantined` for forensic review are left quarantined (still locked from access). If Kasm or Docker does not confirm a destruction, the chamber moves to `Terminating` (access blocked) and the reaper retries every 30 seconds. If a chamber was interrupted during provisioning before Kasm or Docker returned a session/container ID, NineLives marks it `Failed` (not retried) and returns manual cleanup instructions in the toast and response so you can check Kasm or Docker directly and delete any orphaned session. In either case, the `session.end` audit entry records `outcome: Degraded`.
3. Give their open cases to somebody else.

An API key belongs to nobody. If the person knew one, [replace it](/getting-started/operations#rotating-secrets). **Keys and tokens** in **Access control** lists them all, with their roles, their limits, and when each was used last.

## Who had access on a certain day?

Who gets a role is decided in Entra ID and in the settings of the server, so NineLives knows only a part of it:

- **Now:** **Access control** has who is signed in, all keys, which group has which role, and what each role may do.
- **On a day in the past:** search the ledger for `saml.acs.authenticated`. Each entry has the person and all roles at that moment. The entry `platform.startup` before that day has the groups and keys that were in force.
- **Who has put somebody into a group:** the audit logs of Entra ID.

## Send the audit ledger to Sentinel now

NineLives sends new entries by itself when Sentinel is configured. This sends what is still waiting. It needs a key with the role `PlatformAdmin`, which you can [limit](/getting-started/operations#a-second-api-key) to the permission `admin:audit_ship`:

```bash
curl -sS -X POST "https://soar.example.com/api/v1/audit/ship-sentinel" \
  -H "X-Api-Key: $NINELIVES_API_KEY" | jq
```

It returns `{ "shipped": "true", "entryCount": "200" }`, with both values as text.

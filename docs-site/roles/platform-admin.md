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

## Session policy

1. As `PlatformAdmin` open **System** and read **Settings in force**. **Sessions** gives the general and administrator limits. **Session policy** names the idle limit and flags differences from 15 minutes idle and 12 hours total. The account menu shows each person's own limits.
2. The server operator sets `SECURITY_SESSION_IDLE_MINUTES`, `SECURITY_SESSION_TTL_MINUTES` and optionally `SECURITY_ADMIN_SESSION_TTL_MINUTES`. For example, use `15`, `720` and `60` for an hour of privileged access. Shorten limits as required. Document approval for longer limits or disabling idle lock. Users cannot change them. See [all ranges and defaults](/reference/configuration#security-ninelivessecurityoptions).
3. Back up the database, apply the configuration, recreate the API service, reload all console tabs and check **System** again. A new database uses 15 minutes idle and 720 total. An existing ledger keeps idle off and 480 total by default. Explicit settings still win. Administrator lifetime 0 inherits the general limit. An administrator who wants 15 minutes idle on upgrade must set it explicitly.
4. The database remembers which defaults apply. Activity and the last idle deadline survive restart. A stricter setting can shorten existing access. End old sessions when changing policy. Before returning to an older version, end sessions, turn off emergency access at the provider and remove the new settings. Explicitly set the old total, for example `480`. Older versions cannot enforce idle lock or the emergency gate.

Session limits cap NineLives tokens and new requests through the Neko proxy. They leave existing workspaces running. Kasm's direct link and established display streams can remain usable. Set provider timeouts separately. Check actual disconnection at the provider before closing an incident.

### Changing roles during an investigation

1. For a temporary elevation such as PIM, activate the role at the identity provider and complete a new SAML sign-in. Check your roles in the account menu. A verified change while an earlier session is active ends the person's old sessions and NineLives chamber links. Reopen the workspace from the console with the new session.
2. If the new roles still allow `chambers:access`, existing workspaces stay in place, including those shared by colleagues. If the new roles lack access, the server queues the person's own running and starting workspaces for removal by the background worker. It leaves colleagues' workspaces and existing holds alone. Quarantining a queued workspace cancels that removal. Releasing it later resumes its timer. Before releasing evidence, check who can still connect at the provider. A workspace still launching under a revoked session can be stopped. If removal fails, check both `chamber.launch` and `chamber.burn` in the ledger and verify termination with the provider. Check the ledger and the provider before assuming removal succeeded.
3. After a cutoff the signed assertion must have an `IssueInstant` more than one second after the cutoff and no more than one second ahead of the server. Start again after a few seconds if refused. If refusal persists, check clock synchronisation and the identity provider's signed assertion. For immediate offboarding use the procedure below, even if the person has no active session.

### Failed sign-ins and recovery

NineLives receives a signed assertion. It never receives failed password attempts. Configure and verify the following with your identity team before rollout.

- Require a per-account lock after five failed sign-ins, automatic release after 15 minutes, persistent manual locks and monitored throttling for the emergency identity. Verify a server operator can unlock the account through the identity provider's administrative recovery process. Record any unsupported setting as a gap.
- Preserve MFA and the existing NineLives request limit per source address. A rejected assertion cannot identify the password owner. The application does not lock an address supplied in an invalid response. API keys are independent.
- Check the provider’s sign-in history before unlocking. A provider administrator clears a manual lock there after identity verification. There is no local password, SCIM feed, OIDC or local unlock command. Use [SAML sign-out](/getting-started/authentication) where configured.

## When somebody leaves, or loses a role

1. Record the start time and the exact sign-in address. The identity administrator disables the account or changes its groups, roles or credentials, revokes provider sessions and confirms the change. Keep both addresses if the account was renamed. NineLives has no directory notification feed. A later valid SAML sign-in with different roles ends earlier active sessions, but a disabled account may never sign in again.
2. A `PlatformAdmin` with `admin:sessions` opens **Access control**. Choose **End Sessions** beside the person and confirm. If no row appears, enter the exact address under **Signed in**, choose **Review cutoff**, check the address and choose **End all sessions**. Repeat for any former address. **Cancel** leaves access unchanged. A confirmed cutoff cannot be undone. Someone cut off by mistake must sign in again. A destroyed workspace cannot be recovered.
3. Verify `session.end` in the ledger, the actor, affected sessions and workspace counts. A zero count may indicate a typo. Use the exact address from the ledger, up to 320 characters. The cutoff still applies to that address. Check an old tab by refreshing, then check the old bearer session and display link with synthetic data during drills. Existing downloads and information already displayed cannot be recalled. For complete CEF exports discard partial files and check the final sequence.
4. Verify the provider has actually stopped each workspace the person launched or opened, including shared workspaces. Quarantined workspaces remain held. **Terminating** blocks new access while the reaper retries known IDs every 30 seconds. A missing upstream ID requires manual reconciliation. A degraded result, timeout or missing audit entry requires escalation. The first cutoff and every repeat name unresolved terminations, failed holds and missing-ID launches by that person, even when zero sessions remain. A launch lost before the cutoff still counts. Expect `Degraded` until all three kinds are resolved. Open **Overview** and review [Unconfirmed workspaces](/actions/detonation-chambers#unconfirmed-workspaces). Check the IDs in the ledger and verify the provider session list. If the provider did not confirm a hold, keep the workspace quarantined. NineLives retries the hold automatically every 30 seconds. Refresh **Detonation chambers** and check the warning and provider status. Escalate if the warning persists. **Release** resumes a workspace and **Burn Life** destroys it. Neither retries the hold. For a missing ID, [record a provider check](/actions/detonation-chambers#record-a-provider-check) only after verifying absence. Repeat **End Sessions** and check the new ledger entry. The original warning remains in the failed row.
5. Reassign open cases and [rotate any known integration credentials](/getting-started/operations#rotating-secrets). **Keys and tokens** lists their scopes and last use. Ending a person's sessions has no effect on those credentials. Sign-in remains possible while the identity provider permits it.

![Reviewing a cutoff for two browser sessions](/screenshots/34-session-cutoff.png)

See [timed lab results](/getting-started/evidence#ending-access) for the measured paths and remaining tenant checks.

## Emergency access

The agency names one identity and controls its credentials. This requires a functioning SAML provider. It provides no offline bypass.

1. Reserve the exact sign-in address in `SECURITY_EMERGENCY_ACCOUNT` (empty by default). Keep `SECURITY_EMERGENCY_ACCESS_ENABLED=false` and disable the account at the provider. An empty name reserves nobody. NineLives compares the reserved address with the signed NameID and every recognised email and UPN value regardless of case. A match uses the reserved address for the session, audit and cutoff. Avoid assigning that alias to any other identity. Assign only the required provider roles. Recreate the API service and verify **System** shows the named account disabled.
2. With approval, set the switch to `true`, recreate the service and enable the identity at the provider. Sign in through SAML with MFA. Verify the expected permissions. Developer bootstrap refuses the reserved name. If refused, check both switches, the signed address and the role mapping. If another sign-in is completing, wait for it to finish and start a fresh sign-in.
3. A second administrator checks **System** under **Settings to correct** and searches the ledger for `session.emergency`. Each admitted sign-in is recorded separately. The count and oldest outstanding sign-in survive restart. On upgrade, any older recorded uses without an acknowledgement also appear. Disabled attempts use `session.emergency.denied`. Review other activity by that identity and retain the incident record.
4. Disable the account at the provider, end sessions and check workspaces as above. Turn the switch off and recreate the service. Keep the name reserved. The agency rotates the password, checks custody, retests denial and schedules the next controlled drill.
5. As a different `PlatformAdmin`, return to **System**, match the address and time to the reviewed event and select **Acknowledge sign-in**. Verify `session.emergency.acknowledged` in the ledger with your identity and the original entry ID. The count falls by one. Review each remaining use in order. If another administrator already acknowledged it, refresh and check the next event first. An API key or the emergency identity cannot acknowledge a use. Acknowledging leaves the original record, credentials and sessions unchanged.

![Emergency access notice in System](/screenshots/35-emergency-sign-in.png)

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

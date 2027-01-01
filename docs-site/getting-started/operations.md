# Operate it

How to run NineLives in production: sizing, monitoring, backup, upgrades and recovery. The commands assume the [production Compose stack](/getting-started/quickstart). For air-gapped or restricted hosts without internet or registry access, use the [offline installation, upgrade, rollback, and disposal runbook](/getting-started/offline-installation).

## Before you go live

- [ ] Every value containing `REPLACE_WITH_` in `.env` is replaced. NineLives refuses to start while one protects access.
- [ ] `SAML2_REQUIRE_MAPPED_ROLE=true`, and each group or app role maps to the least role it needs.
- [ ] `DEFENDER_PROTECTED_DOMAIN` is your primary domain, even when Defender is disabled. It keeps your own domains out of threat intelligence and blocks.
- [ ] A browser in a chamber cannot open a page of your internal network. [Close it](#what-a-browser-session-can-reach), launch a chamber and try one.
- [ ] The Sentinel audit data collection rule is configured, so the ledger has a copy that a compromised host cannot change.
- [ ] A backup runs daily and is stored on another machine. You have restored one at least once.
- [ ] Prometheus scrapes `/metrics` and the alerts below reach someone.
- [ ] **System** in the console shows no setting to correct that you cannot explain, and **Check Connections** finds no problem.

## Check current evidence

1. As `PlatformAdmin`, open **System → Connections** (`admin:system`). Compare **Last success (UTC)** and **Last failure**. **Off** means disabled. **Unknown** includes no evidence, a success over an hour old or an expired outage without recovery. A recent success describes the last request. Another host can still be down. The system API exposes `hasUnresolvedOutage` alongside the two timestamps.
2. Use **Check Connections**. **Needs action** means the service or check reported a problem. Correct the reported cause and repeat the check. A failed check and its UTC time remain on the server until a check passes or the API process restarts. For example, a successful Defender read cannot clear a missing blocking permission. The watch retries failing Sentinel, Defender, Kasm, Cyberbro and outbound proxy connections every two minutes. A pass ages out after one hour or gives way to a newer request. The console uses server time for freshness. A delayed status response cannot overwrite a newer refresh. A new check replaces the previous result even if the server clock was set back. Its displayed UTC time may then be earlier. Run the check again after an upgrade or restart. Teams uses **Send Test Message** separately. Verify receipt with the destination. If a refresh fails, read the warning and the last successful refresh time before relying on old rows.
3. In **Access control → Signed in** (`admin:rbac_read`), **No active sessions** covers only unexpired, unrevoked sessions returned by the current read. For earlier sign-ins consult the ledger. The Chambers navigation count comes from the authenticated health response, including terminating sessions. A dash means the count could not be read. The overview marks a potentially capped running list with `+`.

![System connections with dated evidence, disabled services and unsuccessful checks](/screenshots/28-connection-evidence.png)

### Reconcile the local Sentinel backlog

Open **System → Settings in force → Copy of the ledger in Sentinel**. Shipping is **Off** unless `SENTINEL_ENABLED=true` (default `false`), `SENTINEL_DCE_ENDPOINT` and `SENTINEL_DCR_IMMUTABLE_ID` are set (both empty by default), and `SENTINEL_AUDIT_STREAM_NAME` is set (default `Custom-NineLivesAudit_CL`).

Read the UTC measurement time, ledger head, last acknowledged sequence, waiting count and oldest waiting time together. No recorded acknowledgement means all local rows are pending. A missing or inconsistent measurement is **Unknown**. Check storage, logs and ledger integrity before acting. An unreadable cursor or a position beyond the ledger head stops shipping and triggers retries. Compare the ledger with the destination before restoring a consistent backup. A restored or missing cursor can cause replay. Compare the last known sequence and hashes with the destination, check for duplicates and gaps and investigate missing entries. Zero waiting measures the local queue only. Confirm searchability and retention in Sentinel separately.

## Sizing and limits

- **Run one instance.** Sessions in progress, replay protection and the SQLite database belong to one process. Two instances on one database are not supported. For a standby, [restore a backup on a second host](#on-another-host).
- Detonation runs on the Kasm host, so size that host for the browsers and this one for the API and Cyberbro.
- The database holds cases, chambers and the ledger. Nothing is deleted unless you [ask for it](#deleting-old-cases).
- `/data/audit.jsonl` is a second copy of the ledger for log collectors, and it grows with the ledger. Set `STORAGE_AUDIT_LOG_EXPORT_PATH=` to turn it off when Sentinel receives the ledger. NineLives writes it in the background, usually within a second, so that a slow disk or a virus scanner holds up nobody. After a crash or a full disk, it adds the entries the file lacks. You can rotate the file by moving it away: a new one starts with the next entry.
- Container logs are limited to 250 MB per service. Squid's own logs in the `squid_logs` volume rotate at 50 MB and stay below about 1 GB.
- Every container has a memory and process limit, so that one of them cannot take down the host. NineLives gets 2 GB. Large uploads wait for their turn so that they stay within it. Raise `NINELIVES_MEMORY_LIMIT` in `.env` when analysts wait too long.
- `cyberbro_data` holds the history of threat intelligence lookups, which Cyberbro never deletes. It contains indicators only. To delete them: `docker compose rm -sf cyberbro && docker volume rm ninelives_cyberbro_data && docker compose up -d`.

## What a browser session can reach

NineLives refuses to inspect links into your network. The browser in a chamber is different: it opens whatever its page or an analyst tells it to, and a page can take it over. It then reaches everything that the host of Kasm can reach.

Put Kasm into a network segment of its own whose firewall lets it out to the internet, but not to private addresses. When that is not possible, do it on the host itself. This leaves the web, and the way in for your analysts, open:

```bash
# Run as root after Kasm has started, and again after a restart or when its network is created anew
# Every way out of the host, also to a second network. Add those that come later, such as the one of a VPN.
ways=$(ls /sys/class/net | grep -vE '^(lo|docker|br-|veth)')
from=()
# Kasm on the host of NineLives: concern only its network, and also close the services of the host, such as SSH
from=(-i "br-$(docker network inspect ninelives_kasm_net --format '{{slice .Id 0 12}}')")
iptables -I INPUT "${from[@]}" -m conntrack --ctstate NEW -j DROP

# Each command puts its rule in front of the earlier ones
for out in $ways; do
  for range in 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16; do
    iptables -I DOCKER-USER "${from[@]}" -o "$out" -d "$range" -j DROP
  done
done
iptables -I DOCKER-USER "${from[@]}" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
# Only when the DNS server of the host has a private address
iptables -I DOCKER-USER "${from[@]}" -d 10.0.0.53 -p udp --dport 53 -j RETURN
```

On a host that runs only Kasm, leave out the three lines after `from=()`. `169.254.0.0/16` contains the metadata service of cloud providers, which gives credentials to whoever asks. For the legacy Neko chambers, use the [rules of the architecture page](/architecture/overview#production-linux-host-firewall-hardening-docker-user) instead.

## Behind an outbound proxy

Some networks let servers out through a proxy only. Set these in `.env`:

```bash
OUTBOUND_PROXY_URL=http://proxy.example.com:3128
# Reached without the proxy. A leading dot stands for every host below the name.
OUTBOUND_PROXY_BYPASS=kasm.example.com
```

NineLives then opens links, and asks Sentinel and Defender, through the proxy. Cyberbro and the legacy chambers have their own way out, the `egress-proxy` of the stack. Pass it on with two lines at the end of `deploy/squid/squid.conf`:

```text
cache_peer proxy.example.com parent 3128 0 no-query no-digest default
never_direct allow all
```

Then `docker compose restart egress-proxy`. Compose does not notice that a file has changed, and Squid would go on asking directly.

NineLives validates `OUTBOUND_PROXY_URL` at start-up (warning in **System → Settings to correct** if it is missing `http://`/`https://` or points to container loopback), runs a non-blocking initial proxy probe without delaying console start-up, displays the sanitized proxy address under **System → Settings in force**, and checks both TCP reachability and `HTTP 407 Proxy Authentication Required` challenges whenever you click **System → Check Connections** or the 2-minute background connection watch retries a failing proxy. A transient proxy outage clears automatically on the next 2-minute watch tick once the proxy answers again; an `HTTP 407` sign-in refusal stays flagged until you include credentials in `OUTBOUND_PROXY_URL` (or allow NineLives without proxy authentication) and re-check or let the watch retry.

- **The proxy has to refuse addresses inside your network.** NineLives checks where a name leads before it opens a link, but the proxy looks the name up again and could get another answer.
- **NineLives needs a DNS server that knows public names,** because it does not open a link whose address it cannot check. Such a link is Unknown.
- **Give Caddy [a certificate of your own](/getting-started/quickstart#a-certificate-of-your-own).** It does not ask Let's Encrypt through the proxy.
- A proxy that opens TLS connections replaces their certificates, so NineLives has to [trust its certificate authority](/getting-started/quickstart#trusting-the-certificate-of-kasm), as it does with that of Kasm. It cannot judge the certificate of a site any more.

## Allowing an extra outbound web port

By default, link inspection (`POST /api/v1/inspect/url`) and detonation chamber targets only open standard web ports: **`80`, `443`, `8080`, and `8443`**. Any other port is refused and listed under **Not Checked** so a crafted link cannot probe non-web TCP services (public hosts and redirects from `:80`/`:443` score `Suspicious` or `Malicious`, never `Benign`, while direct links to internal-network hosts remain `Unknown`).

If your organisation receives legitimate mail pointing to an external web portal on another public port (for example `:8444` or `:9443`), a `PlatformAdmin` can allow it in `docker-compose.override.yml` (default empty; `docker-compose.yml` does not map indexed list keys from `.env`):

```yaml
services:
  ninelives-api:
    environment:
      Security__AllowedOutboundWebPorts__0: "8444"
```

Recreate `ninelives-api` (`docker compose up -d --no-build`) so the new list takes effect, and verify **System → Settings in force → Allowed outbound web ports**.

- **Private/internal IPs and DNS rebinding stay blocked** on every configured port: direct link inspection re-validates both the resolved IP address and the port at TCP connect time (with per-hop proxy isolation so proxy-bypassed redirects cannot skip IP checks). Inside a running chamber browser, post-launch DNS rebinding is stopped by `deploy/squid/squid.conf` (`blocked_dst_ipv4` — against which Squid also normalizes IPv4-mapped IPv6 addresses — and `blocked_dst_ipv6`) plus host firewall rules on legacy Neko, or by your Kasm Workspaces egress proxy/firewall when using Kasm CE (NineLives' launch-time DNS check alone cannot stop a domain from rebinding after the browser opens).
- **Well-known non-web service ports** (`20`, `21`, `22`, `23`, `25`, `53`, `69`, `110`, `111`, `135`, `137`–`139`, `143`, `161`, `162`, `389`, `445`, `465`, `514`, `587`, `636`, `993`, `995`, `1433`, `1521`, `2049`, `2375`, `2376`, `2379`, `2380`, `3306`, `3389`, `5432`, `5900`, `6379`, `6443`, `9200`, `9300`, `10250`, `11211`, `27017`) and out-of-range values are always ignored with a warning in **System → Settings to correct**.
- If you run legacy Neko chambers (`KASM_ENABLED=false`) behind `deploy/squid/squid.conf`, also add the port to `acl Safe_ports port …` — and for HTTPS ports, to `acl SSL_ports port …` as well — in `squid.conf`, then restart `egress-proxy`. Squid still evaluates `blocked_dst_ipv4` and `blocked_dst_ipv6` on every newly allowed port.

## Monitoring

`/healthz` answers while the process runs. `/readyz` returns `503` when the audit chain is broken, or when nothing can be saved, for example because the disk is full. `/metrics` has more, for Prometheus.

Prometheus gets a token of its own, which opens `/metrics` and nothing else. Set it in `.env`, and put the same value into a file on the server of Prometheus:

```bash
SECURITY_METRICS_TOKEN=<openssl rand -hex 32>
```

```yaml
scrape_configs:
  - job_name: ninelives
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/ninelives-token
    static_configs:
      - targets: ["soar.example.com"]
```

An API key with `audit:read` works too, but it can also read every case and the whole ledger. The metrics are numbers, and the names of the API keys that bring cases in. So give a key a name that a colleague of the monitoring may know.

| Metric | Alert when | Meaning |
| :--- | :--- | :--- |
| `up` | `== 0` for 5 minutes | Prometheus gets no answer. NineLives cannot report its own absence, and the other metrics disappear with it. |
| `ninelives_audit_chain_valid` | `== 0` | The ledger was changed outside NineLives. See [below](#the-audit-chain-is-broken). |
| `ninelives_storage_writable` | `== 0` | Nothing can be saved, so nobody can sign in and no report arrives. See [below](#the-disk-is-full). |
| `ninelives_storage_free_bytes` | `< 2e9` | The disk with the database will soon be full. `ninelives_database_bytes` says how much of it is the database. |
| `ninelives_connection_failing` | `== 1` for 15 minutes | The service named by `connection` has an active request problem or a failed check awaiting a pass. A zero alone cannot confirm health. **System** in the console says why, for example that a client secret has expired. |
| `ninelives_newest_case_timestamp_seconds` | `time() -` it is more than 3 days, or what is unusual for you | The playbook or script in the label `source` brings nothing of this `kind` in any more, which is `SampleUpload` for reported emails and `MicrosoftSentinel` for incidents, for example because somebody has switched the Logic App off or its API key is wrong. Without this, it looks like a quiet week. **System** says it, too. A source has this metric from its first case on, so ask with `absent()` as well, and write the rule once for each `kind` that you expect. |
| `ninelives_audit_backlog_available` | `== 0` | The local head and cursor could not be reconciled. Pending count and age are omitted. When shipping is off, backlog gauges are absent. |
| `ninelives_audit_ledger_head` | Compare with `ninelives_audit_acknowledged_sequence` | The latter is absent until a cursor is recorded. Check `ninelives_audit_unshipped_entries` alongside the age. |
| `ninelives_audit_unshipped_seconds` | `> 3600` | The oldest entry awaiting acknowledgement is over an hour old. The log says why, for example that the secret of the app registration has expired. Present only when shipping is configured, and `ninelives_audit_unshipped_entries` counts what is waiting. |
| `ninelives_saml_certificate_days_left` | `< 30` | The identity provider will soon sign with another certificate. [Add it](/integrations/saml-entra-id#_4-zero-downtime-signing-certificate-rotation) before that, or nobody can sign in. |
| `ninelives_terminating_chambers` | `> 0` for 10 minutes | A browser session could not be confirmed destroyed. Check the Kasm host. |
| `ninelives_unassigned_cases` | Above your team's normal level | Cases are waiting for an owner. |

```yaml
groups:
  - name: ninelives
    rules:
      - alert: NineLivesDown
        expr: up{job="ninelives"} == 0
        for: 5m
        labels: { severity: critical }
      - alert: NineLivesAuditChainBroken
        expr: ninelives_audit_chain_valid == 0
        labels: { severity: critical }
      - alert: NineLivesCannotSave
        expr: ninelives_storage_writable == 0
        labels: { severity: critical }
      - alert: NineLivesDiskAlmostFull
        expr: ninelives_storage_free_bytes < 2e9
        labels: { severity: warning }
      - alert: NineLivesConnectionFailing
        expr: ninelives_connection_failing == 1
        for: 15m
        labels: { severity: warning }
      - alert: NineLivesPlaybookIsQuiet
        # The second part is for a playbook that has never brought anything
        expr: >
          time() - ninelives_newest_case_timestamp_seconds{kind="SampleUpload"} > 3 * 86400
          or absent(ninelives_newest_case_timestamp_seconds{kind="SampleUpload"})
        for: 1h
        labels: { severity: warning }
      - alert: NineLivesAuditNotShipping
        expr: ninelives_audit_unshipped_seconds > 3600
        labels: { severity: warning }
      - alert: NineLivesSignInCertificateEnds
        expr: ninelives_saml_certificate_days_left < 30
        labels: { severity: warning }
      - alert: NineLivesSessionNotDestroyed
        expr: ninelives_terminating_chambers > 0
        for: 10m
        labels: { severity: warning }
```

## Backup

The backup command is safe while NineLives runs. It writes one file, checks it for damage and verifies its audit chain. Copying `ninelives.db` yourself is not safe, because recent writes live in a second file.

Save this as `/etc/cron.daily/ninelives-backup`, and make it executable:

```bash
#!/bin/bash
set -euo pipefail
umask 077
mkdir -p /srv/backups
cd /srv/backups
file="ninelives-$(date +%Y%m%d).db"
result=0
docker exec ninelives-api /app/NineLives.Api --backup - > "$file.part" || result=$?
case "$result" in
  0) mv "$file.part" "$file"; find . -name 'ninelives-*.db' -mtime +30 -delete ;;
  2) mv "$file.part" "changed-ledger-$(date +%Y%m%d-%H%M%S).db" ;;
  *) rm "$file.part" ;;
esac
exit "$result"
```

- With `-`, the backup goes straight to your disk. NineLives needs room for one more copy of the database while it runs, and removes it afterwards. With a path such as `/data/copy.db` instead, the file stays in the volume, with every case in it, until you delete it.
- Both `--backup` and `--restore` print the backup's verified newest audit entry (`<sequenceId> <entryHash>`) on stderr. Record that value and an out-of-band SHA-256 checksum (or signed archive) alongside your backup so you can verify before restoring that nobody replaced or modified the backup file on disk.
- `2` means that the copy is complete, but that somebody has [changed the ledger](#the-audit-chain-is-broken). It gets another name, so that it never replaces the last good one, and nothing is deleted. Everything else is a failure, and the message says which.
- The file contains case evidence and the names of your users. Encrypt it, restrict who can read it, and store it on another machine.
- Back up `.env` separately in your secret manager.

## Restore

```bash
docker compose stop ninelives-api
docker compose run --rm -T --no-deps ninelives-api --restore - < /srv/backups/ninelives-20261224.db &&
  docker compose up -d --no-build
```

NineLives refuses a damaged backup, one whose ledger was changed, one whose `cases` verdicts/classifications contradict the ledger or its columns, one whose cases were modified after the newest ledger entry (catching audit-log tail truncation even if `sqlite_sequence` was rewritten), and a restore while it is running. Nothing changes then, and `docker compose start ninelives-api` starts it again as it was. `--restore` also discards any rows in the backup's `sessions` table before merging the host's live sessions, so an attacker who edits a backup file cannot smuggle extra active sessions into the restored host (API keys and SAML role mappings live in `.env` and `docker-compose.override.yml`, not in SQLite).

**What `--restore` cannot catch on its own, and what you must verify:** Somebody who controls the backup file and recomputes a whole [new hash chain](/actions/audit-and-compliance#what-the-chain-proves-and-what-it-does-not) — or truncates both the ledger and cases together to an earlier consistent point — cannot be detected from the file alone. Before restoring an untrusted or off-site backup:
1. Verify the backup file's out-of-band SHA-256 checksum or signature recorded when the backup ran.
2. Compare the `newest ledger entry in backup` (`<sequenceId> <entryHash>`) printed by `--restore` against `NineLivesAudit_CL` in Sentinel (or your SIEM copy) to confirm no entries were dropped or rewritten.
3. After starting NineLives, inspect **System** (for configuration warnings and API keys), **Access control** (for active sessions and mapped SAML roles), and `.env` / `docker-compose.override.yml` (to verify no unauthorized API keys or `Saml2__GroupToRoleMap` entries were added).

What was there before stays in the volume, with the time in its name: the database as `ninelives.db.before-restore-…`, and the copy for log collectors as `audit.jsonl.before-restore-…`. Both have cases or notes in them, so [delete them](#files-that-stay-in-the-volume) when you are sure that you do not need them.

Sessions that were ended since the backup stay ended. When NineLives cannot know them, because the replaced database is damaged or there was none, it says so. Then set a new `SECURITY_SESSION_ENCRYPTION_KEY_BASE64`, after which everybody has to sign in again.

**Cases that were deleted or had personal details removed after the backup are back.** The command names both lists (`deletedCasesThatAreBack` and `redactedCasesThatAreBack` in `platform.restore`). When a person had asked for deletion or redaction, delete those cases or run **Remove Personal Details** on them again. It also says when the ledger of the backup is not the beginning of the one that it replaces, and whether an earlier restore can explain that. If not, somebody has changed one of them.

Entries written after the backup are gone from the ledger but remain in Sentinel, so the *Audit Hash Chain Integrity Break* rule reports the point where the two differ. The new entry `platform.restore` says which entries were replaced.

### When `--restore` refuses a backup {#when-restore-refuses-a-backup}

Honest backups from `v1.1.0` and `v1.2.x` — including backups taken after closed-case retention (`STORAGE_DELETE_CLOSED_CASES_AFTER_DAYS`) has run or on hosts whose clock once stepped backwards — pass verification and restore cleanly. If `--restore` refuses a backup, nothing on disk was changed. Follow these steps in order:

1. **Inspect the refused file read-only:** Run `sqlite3 -readonly backup.db "PRAGMA integrity_check;"` and read its ledger tip with `sqlite3 -readonly backup.db "SELECT sequence_id, entry_hash FROM audit_ledger ORDER BY sequence_id DESC LIMIT 1;"` — never run `sqlite3` write repairs on a backup whose case verdicts or ledger were contradicted without understanding why.
2. **Verify the ledger out of band:** Compare that `(sequence_id, entry_hash)` against `NineLivesAudit_CL` in Microsoft Sentinel and verify your off-box audit export file with `python3 scripts/verify-ledger.py audit.jsonl` (or your CEF export file).
3. **Escalate suspected tampering:** If `PRAGMA integrity_check` is `ok` but `--restore` reports a case/ledger contradiction (for example a case verdict or closing classification that disagrees with `audit_ledger`, or case activity newer than the ledger), treat the backup file as potentially tampered with and preserve a forensic copy before restoring.
4. **Restore from an earlier verified backup** produced by `--backup` (and check the SHA-256 checksum you recorded when it was created).

### On another host (new server, hostname, TLS certificate, or identity provider) {#on-another-host}

When moving NineLives to a new server — especially if you are also changing the hostname, TLS certificate, or SAML 2.0 identity provider at the same time — follow this order so you can roll back cleanly if a setting is wrong halfway through:

1. **Before cutover (on the old host):**
   - Burn any running detonation chambers (**Chambers → Burn**) so active sessions are not left stranded on the old Docker or Kasm host.
   - Keep the old host stopped — **do not wipe it** — until sign-ins, roles, cases, and connections are confirmed working on the new host. Lower DNS TTL beforehand if possible.
   - Stop `ninelives-api` on the old host (so no split-brain ledger writes happen), or take a final verified `--backup -` right before stopping it and record its SHA-256 digest and `newest ledger entry`.
2. **Copy configuration to the new host and update host-specific settings:**
   - Copy `docker-compose.yml`, `deploy/`, `.env`, and any `docker-compose.override.yml`, `tls/` (new server certificate and key), and `certs/` (Kasm/proxy CA certificates).
   - **Generate a new `SECURITY_SESSION_ENCRYPTION_KEY_BASE64`** (`openssl rand -base64 32`) on the new host so old-host or old-IdP session cookies are invalidated immediately.
   - **Update the hostname and TLS certificate:** Set `NINELIVES_DOMAIN` to the new domain, and check for any explicit overrides in `.env` or `docker-compose.override.yml` (`SAML2_ENTITY_ID`, `SAML2_ACS_URL`, `SAML2_SLO_URL`, `SENTINEL_PUBLIC_PORTAL_BASE_URL`, `NEKO_PUBLIC_BASE_URL`, `KASM_PUBLIC_BASE_URL`). NineLives checks these at start-up and warns in **System → Settings to correct** if `Sentinel:PublicPortalBaseUrl` (used for Case Reports, Teams cards, and Sentinel comments) or `Neko:PublicBaseUrl` still names the old domain. With `CADDY_TLS_DIRECTIVE=tls internal`, the new host generates a new internal CA that browsers and Sentinel do not trust yet; mount your new signed certificate in `tls/` instead if using a corporate CA.
   - **Switching SAML identity providers at the same time:** Update `SAML2_IDP_ENTITY_ID`, `SAML2_IDP_SSO_URL`, `SAML2_IDP_SLO_URL`, `SAML2_IDP_SIGNING_CERT_PEM`, and your `Saml2__GroupToRoleMap__*` entries (for example replacing Entra ID group GUIDs with Okta/Ping/Authentik group names, or assigning `NineLives.*` App Roles) while keeping `SAML2_REQUIRE_MAPPED_ROLE=true`. **Keep the `NameID` format identical** (for example lowercase work email `alice@example.com`): NineLives matches `assignedTo`, **Changed by others**, and `ended_people` session cutoffs by `NameID`.
   - **Restore and start:** Run `--restore - < backup.db` and `docker compose up -d --no-build`.
3. **Verify before pointing everyone over:**
   - Have a `PlatformAdmin` and a `SocAnalyst` sign in via the new IdP, verify their roles and email under **Your session**, open an existing migrated case, and run **System → Check Connections** (confirming Kasm/Docker, Sentinel, Defender, Cyberbro, and zero unexpected warnings under **Settings to correct**).
   - **API keys & playbooks:** API keys live in `.env` / `docker-compose.override.yml` and continue working with the same secrets once copied, but every external caller (Sentinel Logic Apps, SIEM pollers, Prometheus, firewall block-list fetcher) must be updated to the new hostname and trust the new TLS certificate.
   - **Links in old notifications (Sentinel, Teams, emails):** Keep a lightweight redirect on the old hostname for browser `GET` links (`/` and `/cases/*` → `308 https://<new-domain>{uri}`), and **never** blindly 301/308-redirect `/api/*` or `/saml/acs` `POST` endpoints (which can strip bodies or send `X-Api-Key` headers unexpectedly).
4. **If you make a mistake halfway and need to go back:**
   - **Never run both the old and new servers accepting traffic at the same time** — two instances write two diverging audit ledgers.
   - **If no real SOC traffic or playbook writes reached the new host yet:** Stop the new host (`docker compose stop ninelives-api`), point DNS back to the old host, and start the old host with its unchanged database and old IdP config.
   - **If new cases or analyst decisions were already written on the new host:** Stop the new host, take a `--backup -` from the new host, stop the old host, run `--restore -` of that backup onto the old host, rotate `SECURITY_SESSION_ENCRYPTION_KEY_BASE64` on the old host (so new-IdP cookies cannot replay), and start the old host with the old `.env` and old IdP settings. Verify `/readyz` and **System** before resuming playbooks.

### Files that stay in the volume

The image has no shell, so look with another one:

```bash
docker run --rm -v ninelives_ninelives_data:/data alpine ls -l /data
docker run --rm -v ninelives_ninelives_data:/data alpine rm /data/ninelives.db.before-restore-20261224071500
```

## Deleting old cases

Reported emails contain [personal data](/architecture/personal-data), and most organisations may not keep them for ever. NineLives keeps every case unless you set a limit in `.env`:

```bash
STORAGE_DELETE_CLOSED_CASES_AFTER_DAYS=365
```

- A **closed** case is deleted this many days after its last change, with its evidence, its notes and its chambers. A note or reopening it starts the time again. Open cases stay, and so do those with an active chamber, an outstanding [provider check](/actions/detonation-chambers#unconfirmed-workspaces) or an active Defender block. Unresolved launches without a case also survive retention until reconciled.
- It starts 15 minutes after NineLives and repeats every 6 hours. The log says at every start that it is on. `case.delete` in the ledger names each deleted case.
- **There is no way back** except a backup. Try a large number first, and look at the ledger.
- **The ledger stays,** because its entries prove each other. It names who did what and when, and also has the notes and closing comments of the cases, links and file names. The copy in Sentinel has a retention of its own.
- Backups keep what they have. Delete old ones, too.

The space in the database is used again for new cases, so the file does not shrink. What was deleted is overwritten at once. For this, NineLives rewrites the database once when it starts with the setting for the first time, which can take minutes and needs twice the space of the database for that time.

### A single case

Somebody uploads a confidential file by mistake, or a person asks you to erase their data. A `PlatformAdmin` (`cases:delete`) opens the case and chooses either **Remove Personal Details** or **Delete Case**, below **Details**. Both require a reason, which goes into the ledger (do **not** put a person's name in the reason).

- **Remove Personal Details** works on **open and closed cases**, even while a chamber is running, a block in Defender is active, or removed mailbox copies can still be put back. It removes the case title (replaced with a neutral placeholder), uploaded file names (`redacted-N.<ext>`), the reporter's name and message, email headers/subject/body preview/`Message-ID`, email-address indicators, QR code text, pasted text, Defender exposure sightings, non-removed and expired (>30-day) mailbox copies, `"Reported by ..."` timeline entries, and `campaignKey`, while keeping threat indicators (including URLs, which may contain tracking parameters), file hashes, verdicts, chambers, Defender blocks, analyst notes and decisions, and the immutable audit ledger. NineLives writes with `PRAGMA secure_delete=ON`, truncates the WAL immediately (retrying if a reader is busy), and marks free space to be rewritten at the next start (`docker compose restart ninelives-api` if you want that right away). If Defender has actively removed mailbox copies within the last 30 days, only those minimal mailbox references (with sender and subject scrubbed) are kept so Defender can still return them.
- **Delete Case** removes the case, its evidence, its notes and its chambers at once. Earlier versions of it can be in the free space of the database file until NineLives starts again. Restart it when that matters: `docker compose restart ninelives-api`. This rewrites the database, which can take minutes for a large one.
- **Delete Case** is refused (`409 CaseInUse`) as long as a chamber runs or awaits a provider check, a block in Defender is active, or emails that were removed from mailboxes can still be put back, because nobody could undo these without the case. Use **Remove Personal Details** instead while an investigation or protection is still active.
- The ledger, `audit.jsonl`, Sentinel and your backups keep what they have: the names of files, links, notes and closing comments, and the title of a case that was entered by hand or came from Sentinel. The subject of an uploaded email is not in the ledger.
- Whole copies of the case can be in [files that stay in the volume](#files-that-stay-in-the-volume), such as `ninelives.db.before-restore-…` or a backup that somebody has left there. Delete them, too.

## Upgrade

::: warning Container upgrades do not update Azure playbooks
Pulling a new NineLives image updates the server only. Whenever a release changes a Sentinel playbook or KQL rule, redeploy that template in Azure too.

- **Before you start — know what a rollback loses:** Rolling back an upgrade cleanly uses `--restore` with your pre-upgrade backup. Every case, email report, analyst note, decision, and audit entry recorded *while the new version was running* disappears from the active database on restore (they remain in `/data/ninelives.db.before-restore-…` and in Sentinel, and emails already marked processed by a Sentinel playbook are not automatically re-fetched). If mails keep arriving during your upgrade test and you may need to roll back without losing full case records, take a verified `--backup -` of the upgraded database before restoring (or keep `/data/ninelives.db.before-restore-…` until you no longer need those cases — **Download CSV** is a summary for reconciliation only and omits artifact analyses, full activity history, and audit entries), or pause mail-intake playbooks during a brief upgrade window.
- **Upgrading from `v1.2.6` or earlier (automatic search-index rebuild):** On first start, NineLives automatically rebuilds `case_values` in 200-case batches to index stored email body previews, `Reply-To` headers, and pasted manual text for privacy / Subject Access Request searches. Allow a few seconds on large databases and [take a backup first](#backup).
- **Upgrading from `v1.2.3` or earlier (`.ics` calendar invitations):** `v1.2.4` began visiting links inside `.ics` calendar invitations automatically, and `v1.2.7` automatically surfaces any pre-upgrade `Benign` `.ics` cases that still have unvisited links in **System → Settings to correct** and as a warning banner in **Cases**. Click **Show Them** (`needsRecheck=ics`), open each case, and click **Re-check Links** (`POST /api/v1/cases/{caseId}/recheck-links`) to inspect its links while preserving any previously recorded `FirstResolution`.
- **Upgrading from `v1.1.1` (or `v1.1.0`):** you **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` to get the newest-unread report scheduling fix (otherwise a campaign flood still delays new reports behind older ones):
  ```bash
  az deployment group create \
    --resource-group rg-sentinel-soc \
    --template-file deploy/sentinel/NineLives-Reported-Email.json \
    --parameters NineLivesBaseUrl=https://soar.example.com KeyVaultName=kv-sentinel-soc ReportingMailbox=phishing-reports@example.com
  ```
- **Upgrading from before `v1.1.0`:** also redeploy `NineLives-AutoTriage-Phishing.json`, `NineLives-Malware-Detonation.json`, and Query 3 from `deploy/sentinel/kql/ninelives-hunting.kql`.
- **Docker requirement:** `docker-compose.yml` uses `gw_priority` on Caddy's networks so published host traffic always enters via `frontend_net` while `detonation_net` is refused. This requires **Docker Engine 28.0+** and **Docker Compose 2.33.1+** (older Compose versions reject `gw_priority` with `Additional property gw_priority is not allowed`).
- **Legacy Neko firewall guard:** When `KASM_ENABLED=false` and `NEKO_DRY_RUN_MODE=false`, NineLives refuses Neko chamber launches (`503 SandboxNotIsolated`) until host input and egress firewall rules (`iptables` `DROP` or ICMP `REJECT`, `ufw`, `firewalld`, or native `nftables`, covering all host bridge IPs and both TCP and UDP) pass the probe. On air-gapped or perimeter-firewalled hosts where `1.1.1.1:443` and `8.8.8.8:443` are blocked upstream and no `OUTBOUND_PROXY_URL` is configured, set `NEKO_FIREWALL_PROBE_TARGET` (default empty) to an internal `ip:port` reachable from the host (such as your corporate DNS server, router, or proxy) so NineLives can confirm chambers cannot reach your internal network. Apply the rules in [Architecture → Neko chambers](/architecture/overview#production-linux-host-firewall-hardening-docker-user) and retry (or set `NEKO_ALLOW_UNVERIFIED_FIREWALL=true` only in non-production test environments without Linux host firewalls).
:::

These steps upgrade from one published release to another, for example to `1.2.18`.

1. Read the [release notes](https://github.com/jusso-dev/ninelives/releases) and the [changelog](https://github.com/jusso-dev/ninelives/blob/main/CHANGELOG.md), and take a [backup](#backup).
2. Check out the files of the release, `git fetch --tags && git checkout v1.2.18`, because `docker-compose.yml`, the Caddyfile and `squid.conf` belong to it. New settings do not reach the container without them. Then set the version in `.env`, for example `NINELIVES_VERSION=1.2.18`. Avoid `latest` in production.
3. Check that the image came from this repository, then start it:

```bash
gh attestation verify oci://ghcr.io/jusso-dev/ninelives:1.2.18 --repo jusso-dev/ninelives
docker compose pull ninelives-api
docker compose up -d --no-build
docker compose up -d --no-build --no-deps --force-recreate caddy
curl -fsS https://soar.example.com/healthz
curl -fsS https://soar.example.com/readyz
```

4. If the changelog's **Before you upgrade** section lists any Sentinel playbook or KQL updates (such as `deploy/sentinel/NineLives-Reported-Email.json` for `v1.1.2`), redeploy them in Azure now.

After an upgrade or rollback, save unfinished work, refresh every console tab and check **System**. If an old control remains, reload ignoring the browser cache. A previously cached script can outlive the server that supplied it. Updated servers ask browsers to revalidate the console on navigation, including direct case links. This requires no setting. An already open page still needs a reload. Compare older acknowledgement marks with **Activity** and sent mail as described under [Answer a reporter](/actions/investigation-cases#answer-a-reporter).

The database is updated automatically when the new version starts. Published images are `linux/amd64`; on Arm or other platforms, build with `docker compose up -d --build`.

### Rollback

**Always restore the pre-upgrade backup when rolling back across releases that added schema tables or case fields (for example `v1.2.x` back to `v1.2.0` or `v1.1.x`).** Never leave an older binary writing to a database upgraded and modified by a newer release: although SQLite may allow the older binary to start, older binaries do not know about newer fields (`firstResolution`, `priorResolutions`, `reopenCount`, `campaignKey`, `hiddenText`, `reportedInteraction`) or newer tables (`ended_people`, `case_values`, `case_removed_emails`, `case_unchecked_ics`) and will silently drop newer JSON fields when saving a case or ignore newer protections such as person-wide `End Sessions` cutoffs (while per-session `revoked_sessions` are already loaded by `v1.1.0`).

**What rolling back via `--restore` loses (read before Step 1):** Restoring the pre-upgrade backup rewinds the active database to the moment that backup was taken. Any cases, reported emails, analyst notes, decisions, chambers, or audit entries created *after* the pre-upgrade backup are removed from the live database (NineLives preserves the replaced database as `/data/ninelives.db.before-restore-…`, and Sentinel retains any already-shipped ledger entries). Emails that a Sentinel playbook already ingested and marked processed during the upgrade window will **not** be re-fetched automatically. Before running `--restore` — and before deleting `.before-restore-*` files during volume cleanup — take a verified `--backup -` of the upgraded database (or keep `/data/ninelives.db.before-restore-…`) to preserve complete cases, artifact analyses, full activity history, and audit entries; you can also run **Cases → Download CSV** (filtered with `createdFrom`) as a reconciliation summary, and note any cases deleted or redacted during the upgraded run.

1. Check out the previous release tag (`git checkout v<previous>`) and set `NINELIVES_VERSION=<previous>` in `.env`.
2. Stop NineLives and [restore the backup](#restore) you took before the upgrade:

```bash
docker compose stop ninelives-api
docker compose run --rm -T --no-deps ninelives-api --restore - < /srv/backups/ninelives-YYYYMMDD.db &&
  docker compose up -d --no-build
```

3. Confirm `/healthz` and `/readyz` return `200`, and verify on **System** that the previous version is running and connections are healthy.
4. **Post-rollback security and integration checklist:**
   - **Rolling back across `v1.2.0` (e.g. `v1.2.10` → `v1.1.0`):** `v1.1.0` already loads and restores per-session revocations (`revoked_sessions`), but it lacks `v1.2.x`'s person-wide `ended_people` cutoff and `redactedCasesThatAreBack` reporting. If any user's sessions were ended during the `v1.2.x` run, rotate `SECURITY_SESSION_ENCRYPTION_KEY_BASE64` so every existing browser cookie is invalidated immediately. Before rolling back, record any case IDs deleted or redacted during the `v1.2.x` run; after restoring the backup and before normal access resumes, re-apply deletion (**Delete Case**, which is supported in `v1.1.0`) where appropriate, or keep user access restricted until personal-data redaction can be re-applied — never leave restored personal data exposed while waiting for a future upgrade.
   - **SIEM collectors (`afterSequenceId`):** Restoring an earlier backup rewinds the ledger's `sequenceId` to the backup's newest entry (followed by a new `platform.restore` entry with a different hash). Reset external SIEM collectors' saved `afterSequenceId` cursor to the leading integer of `restoredNewestEntry` in `platform.restore` (formatted as `<sequenceId> <entryHash>`, or `0` when `none`) so entries written at the rewound sequence numbers are not skipped.
   - **Upgrading forward again:** When the underlying issue is resolved, follow the normal [Upgrade](#upgrade) steps (`git checkout v<target>`, `NINELIVES_VERSION=<target>`, backup first, `docker compose pull && docker compose up -d --no-build`). NineLives automatically re-applies any schema additions and `campaignKey`/index backfills cleanly.
   - **Volume cleanup:** Once the rollback (or subsequent forward upgrade) is verified, remove the `.before-restore-*` files kept in `/data` (see [Files that stay in the volume](#files-that-stay-in-the-volume)).

## Secrets from Azure Key Vault

NineLives reads its settings from the environment and does not ask Key Vault itself. On a virtual machine with a managed identity that has the role **Key Vault Secrets User**, this script fetches them at each start, so that none of them is in `.env`. Names in Key Vault have hyphens instead of underscores:

```bash
#!/bin/bash
set -euo pipefail
umask 077
cd /opt/ninelives
az login --identity --only-show-errors > /dev/null
for name in SECURITY_SESSION_ENCRYPTION_KEY_BASE64 SECURITY_METRICS_TOKEN SECURITY_BLOCK_LIST_TOKEN SOAR_API_KEY_SECRET KASM_API_KEY KASM_API_KEY_SECRET; do
  value="$(az keyvault secret show --vault-name kv-soc --name "${name//_/-}" --query value --output tsv)"
  printf '%s=%s\n' "$name" "$value"
done > /run/ninelives.env
COMPOSE_ENV_FILES=.env,/run/ninelives.env docker compose up -d
```

- **Take these names out of `.env`,** so that nobody starts NineLives with the placeholders of the template.
- **Every other `docker compose` command on this host needs the file, too,** also those of this page. Put this into the profile of whoever works on it: `export COMPOSE_ENV_FILES=.env,/run/ninelives.env`. Without it, Compose says that a required variable is missing.
- `/run` is in memory and empty after a restart of the host. Docker starts the containers again by itself with the values that it has kept, but run the script before you change anything. Whoever is `root` on the host can read them.

## Rotating secrets

| Secret | Effect |
| :--- | :--- |
| `SECURITY_SESSION_ENCRYPTION_KEY_BASE64` | Everyone has to sign in again. Do this if a session may have been stolen. |
| `SOAR_API_KEY_SECRET` | Update the Key Vault secret at the same time. Playbook runs in between are refused with `401`; resubmit them from the run history. Or [without an interruption](#a-second-api-key). |
| `KASM_API_KEY_SECRET` | Burn running chambers first. NineLives cannot destroy sessions while the key is wrong, and keeps retrying. |
| `SENTINEL_CLIENT_SECRET` | **It expires,** after a year if you followed the guide. Then nothing reaches Sentinel, and Defender is neither searched nor told to block. Create the next one with `az ad app credential reset --id <appId> --append --years 1`, which keeps the old one valid until you delete it. A managed identity has no secret. |
| `SENTINEL_WEBHOOK_HMAC_SECRET` | Change it in the clients that sign their requests at the same time. |
| `SECURITY_METRICS_TOKEN` | Change it in Prometheus at the same time. |
| `SECURITY_BLOCK_LIST_TOKEN` | Change it in the firewall at the same time. Most firewalls keep the last list until then. |
| `CYBERBRO_…` | Replaces the keys of the engines. Checks that are running are lost. |
| SAML signing certificate | See [certificate rotation](/integrations/saml-entra-id). |

Apply a change with `docker compose up -d`. This starts NineLives anew, which takes less than a second. Requests wait for it, and a form that somebody is filling in is not lost.

### A second API key

Give each tool a key of its own, so that the ledger names it and you can take it away again. `.env` has room for one, so put the others into `docker-compose.override.yml`, next to `docker-compose.yml`:

```yaml
services:
  ninelives-api:
    environment:
      Security__ApiKeys__1__Name: mail-gateway
      Security__ApiKeys__1__Secret: ${MAIL_GATEWAY_KEY:?}   # in .env, from: openssl rand -hex 32
      Security__ApiKeys__1__Roles__0: SoarAutomation
      Security__ApiKeys__1__Permissions__0: artifacts:analyze   # this and nothing else that the role allows
```

**To change a key without an interruption,** add the new one with the same name and the next number. Both work then. Change the tool, look in the ledger whether anything is refused as `auth.api_key.rejected`, and take the old one out.

**Give a key only what its tool needs.** A tool that only reads, such as a SIEM or a dashboard, needs [`SocViewer`](/roles/soc-viewer). `Permissions` takes away from the role everything that it does not name: a mail gateway with only `artifacts:analyze` can send emails and gets the answer, but whoever steals its key can read no case. Without `Permissions`, the key has all [permissions of its role](/roles/). **System** warns about a name that does not exist.

### Renewing expired secrets and certificates (including after a holiday)

If a secret or certificate expires while nobody is watching (for example over a holiday break):

- **Who notices:** Prometheus alerts on `ninelives_saml_certificate_days_left < 30` (and `<= 0` once expired), `ninelives_connection_failing == 1` (for Sentinel, Defender, Kasm, Cyberbro, Teams, or outbound proxy), `ninelives_audit_unshipped_seconds > 3600` (when the Sentinel DCR secret expires), and `ninelives_newest_case_timestamp_seconds` (when the reported-email Logic App stops delivering because its API key or mailbox connection failed). **System** in the console shows every failing connection and certificate expiry date.
- **What was not analysed meanwhile:** When `SENTINEL_CLIENT_SECRET` expires, incoming reported emails still arrive and get static/link/Cyberbro triage, while Sentinel write-backs, Defender exposure searches, and DCR audit shipping pause (entries queue safely in SQLite and catch up automatically once renewed). When `SOAR_API_KEY_SECRET` or the reporting mailbox connection fails, `NineLives-Reported-Email.json` leaves unread reports in the reporting mailbox without marking them failed.
- **Catching up without losing or doubling mails:** Renew the expired credential (using dual-cert `SAML2_IDP_SIGNING_CERT_PEM_NEXT` or dual API keys for zero downtime, or `az ad app credential reset --append` for Entra secrets), recreate `ninelives-api` (`docker compose up -d --no-build`), and click **System → Check Connections** to confirm green. Re-running the reported-email Logic App or resubmitting failed runs catches up reports received in the **last 7 days** cleanly: NineLives deduplicates retries by `(createdBy, externalId, sha256)` so already-ingested mails are never doubled. For unread reports older than 7 days before the recovery run, upload each `.eml` manually in the console (see [Sentinel SOAR](/integrations/sentinel-soar)).

### Stopping a compromised-mailbox report flood

If a single employee's mailbox is hijacked and floods the reporting mailbox with hundreds of fake `"I clicked"` reports:

1. **Limit urgency-floor flooding:** NineLives caps each reporter to **at most 3 active cases** at the clicker/colleague-note urgency floor (75 / 60 points) in **Sort → Most urgent**, so low-risk fake `"I clicked"` reports from one flooding mailbox cannot monopolize the urgency floor ahead of another colleague's report. (Because sorting uses `max(riskScore, floor)`, genuinely high-risk flood cases scoring above 75 can still sort ahead until you mute the sender and close the flood.)
2. **Stop the flood without shutting out everybody:** Disable/revoke the compromised account in Entra ID (or add an Exchange mail-flow rule), and if reports are still queued in NineLives, temporarily mute that single reporter address in `docker-compose.override.yml`:
   ```yaml
   services:
     ninelives-api:
       environment:
         Security__MutedReporters__0: compromised@example.com
   ```
   Recreate `ninelives-api` (`docker compose up -d --no-build`) and verify **System → Settings in force → Muted reporters**. New email uploads from that address (both attached-`.eml` reports and plain/inline forwards) are immediately refused (`400 ReporterMuted`, recorded in the audit ledger as `sample.reporter_muted`, so the Sentinel playbook stops retrying that message and marks it `NineLives: not analysed` while continuing through the rest of the mailbox) while every other employee's reports continue normally.
3. **Clean up the flood and recover any legitimate reports:** In **Cases**, search `compromised@example.com`, select the flood cases, and bulk-close them as `FalsePositive`. Remove `Security__MutedReporters__0` once the compromised mailbox is secured. Because the Sentinel playbook marks messages refused during the mute with the `NineLives: not analysed` category (and skips categorized messages on later runs), if any genuine report from that address was refused during the mute, either upload it manually or remove the `NineLives: not analysed` category in the reporting mailbox (within the 7-day window) so the next playbook run ingests it.

## Troubleshooting

| Symptom | Where to look | What to fix |
| :--- | :--- | :--- |
| **`ninelives-api` exits with code 1 at start** | `docker logs ninelives-api` | Look for `Refusing to start with an unsafe production configuration`. Common causes: missing or wrong-length `SECURITY_SESSION_ENCRYPTION_KEY_BASE64`, a `REPLACE_WITH_` placeholder in an access secret, `Security__EnableDevBootstrapAuth=true`, or the published development SAML IdP certificate in `SAML2_IDP_SIGNING_CERT_PEM`. |
| **SAML sign-in returns `401` or `403`** | `docker logs ninelives-api` and **Audit ledger** (`saml.*`) | Verify `NINELIVES_DOMAIN` matches the Entra ID Reply URL (`https://<domain>/saml/acs`), the user has an assigned `NineLives.*` app role or mapped group (with `SAML2_REQUIRE_MAPPED_ROLE=true`), and `SAML2_IDP_SIGNING_CERT_PEM` matches the active Entra signing certificate. |
| **Chambers fail to launch** | **System** → **Check Connections** and `docker logs ninelives-api` | `UntrustedRoot` means Kasm's certificate is not mounted into `SSL_CERT_DIR`; `RemoteCertificateNameMismatch` means `KASM_BASE_URL` does not match the certificate's SAN/CN. Missing `Images View` or `Sessions View` permissions on the Kasm API key are reported directly by **Check Connections**. |
| **A chamber stays `Terminating`** | **Chambers** and `ninelives_terminating_chambers` | Kasm or Docker did not confirm destruction (for example during an outage). New access from NineLives is already blocked; NineLives retries automatically on startup and every 30 seconds until destruction is confirmed. |
| **Cyberbro, Sentinel, Defender or Teams failing** | **System** → **Check Connections** and `ninelives_connection_failing` | Check expired Entra client secrets (`SENTINEL_CLIENT_SECRET`), firewall egress on port 443, or whether `cyberbro` is running (`docker compose ps`). NineLives continues triaging emails and links while Cyberbro is down, marking affected cases `Unknown` instead of `Benign`. |
| **Outbound proxy unreachable or malformed** | **System → Settings to correct**, **System → Check Connections**, and `docker logs ninelives-api` | Ensure `OUTBOUND_PROXY_URL` includes `http://` or `https://` (for example `http://proxy.example.com:3128`) and is not `127.0.0.1`/`localhost` (which reaches the container itself). Run **Check Connections** to verify TCP reachability to the proxy, and restart `egress-proxy` after editing `deploy/squid/squid.conf`. |
| **Restoring a backup fails** | stderr of `--restore` | Stop `ninelives-api` first (`docker compose stop ninelives-api`). NineLives refuses to overwrite a live database or restore a file with a broken audit chain. |

## The disk is full

When `/data` runs out of space overnight:
- **Requests that need space.** When SQLite cannot write, sign-ins, case changes, audited exports and [audited reads](/actions/audit-and-compliance#who-opened-a-case) can return `503` with `error: "StorageUnavailable"`. This includes full cases, nonempty recent-case lists, indicators, individual drafts and campaign replies. The server withholds this data when the read entry cannot be saved.
- **What remains available.** A failed audit write does not delete the stored case. Existing sessions may still see queue summaries and check `/api/v1/audit/verify` if the database remains readable. The Microsoft Sentinel reported-email playbook (`NineLives-Reported-Email.json`) treats `503` as a temporary busy error without burning retry attempts, so overnight reported emails remain safely in the mailbox and process automatically once space is freed. Direct API callers or scripts that do not retry `503` must resend their failed requests after recovery.
- **Who is told:** `/readyz` flips to `503 StorageUnavailable` immediately after the first failed write, `/metrics` switches `ninelives_storage_writable` to `0` (alongside `ninelives_storage_free_bytes`), analysts trying to save see the disk-full message in the console, and container logs record `StorageUnavailable`.

Recovery steps:

1. **Do not restart NineLives.** A visible queue does not mean cases can be opened. Startup needs free space.
2. Find out what fills the disk: `docker system df -v` and `df -h`. It is rarely the database. Old images go with `docker image prune -a`. Then look for [files that stay in the volume](#files-that-stay-in-the-volume).
3. **Free space before running `--backup -`.** Streaming `--backup -` stages a temporary verified copy beside `ninelives.db` and records a `platform.backup` audit entry, so it fails while `/data` has zero bytes free. If you need a copy before freeing space on the volume, stop `ninelives-api` and copy `/data` off the host first.
4. Make room. Writes succeed again right away, `/readyz` returns `200` immediately after the first successful write (or within 30 seconds on its next probe), and `ninelives_storage_writable` returns to `1`.
5. Retry opening a case and check its `case.read` entry. Entries that `audit.jsonl` lacks are appended automatically with the next write. Verify `/api/v1/audit/verify` returns `isValid: true` and confirm any overnight Sentinel playbook runs resumed.
6. Whoever has signed out in the meantime is signed out in their browser, but a copy of their session would still work. End it under **Access control**.

Set alerts on both `ninelives_storage_free_bytes` and `ninelives_storage_writable == 0`, so that this does not happen unnoticed.

## The audit chain is broken

`/readyz` returns `503` and the console shows **Audit ledger: changed by something else**. The console keeps working, so you can still investigate.

1. Preserve the evidence before anything else, where only you can read it:

   ```bash
   (umask 077; mkdir evidence && docker cp ninelives-api:/data evidence/)
   ```

2. `GET /api/v1/audit/verify` returns `firstBrokenSequenceId` and the reason.
3. Compare the entries around it with `audit.jsonl` in this copy, and with `NineLivesAudit_CL` in Sentinel. Both got each entry shortly after NineLives had written it. Whoever changed the database could change the file as well, but not Sentinel.
4. Find out who had access to the host or the volume. NineLives itself only appends.
5. **Save what came in since the last good backup,** because restoring removes it: download the queue as CSV with the date of the backup as **From**, and **Export Report** for each case that matters.
6. Restore the last backup from before the change, and create the cases that are still open again.

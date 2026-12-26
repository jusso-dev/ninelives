# Operations Runbook

How to run NineLives in production: sizing, monitoring, backup, upgrades and recovery. The commands assume the [production Compose stack](/getting-started/quickstart).

## Before you go live

- [ ] Every value containing `REPLACE_WITH_` in `.env` is replaced. NineLives refuses to start while one protects access.
- [ ] `SAML2_REQUIRE_MAPPED_ROLE=true`, and each group or app role maps to the least role it needs.
- [ ] `DEFENDER_PROTECTED_DOMAIN` is your primary domain, even when Defender is disabled. It keeps your own domains out of threat intelligence and blocks.
- [ ] A browser in a chamber cannot open a page of your internal network. [Close it](#what-a-browser-session-can-reach), launch a chamber and try one.
- [ ] The Sentinel audit data collection rule is configured, so the ledger has a copy that a compromised host cannot change.
- [ ] A backup runs daily and is stored on another machine. You have restored one at least once.
- [ ] Prometheus scrapes `/metrics` and the alerts below reach someone.
- [ ] **System** in the console shows no setting to correct that you cannot explain, and **Check Connections** finds no problem.

## Sizing and limits

- **Run one instance.** Sessions in progress, replay protection and the SQLite database belong to one process. Two instances on one database are not supported. For a standby, restore a backup on a second host.
- Detonation runs on the Kasm host, so size that host for the browsers and this one for the API and Cyberbro.
- The database holds cases, chambers and the ledger. Nothing is deleted unless you [ask for it](#deleting-old-cases).
- `/data/audit.jsonl` is a second copy of the ledger for log collectors, and it grows with the ledger. Set `STORAGE_AUDIT_LOG_EXPORT_PATH=` to turn it off when Sentinel receives the ledger. After a crash or a full disk, NineLives adds the entries the file lacks. You can rotate the file by moving it away: a new one starts with the next entry.
- Container logs are limited to 250 MB per service. Squid's own logs in the `squid_logs` volume rotate at 50 MB and stay below about 1 GB.
- Every container has a memory and process limit, so that one of them cannot take down the host. NineLives gets 2 GB. Large uploads wait for their turn so that they stay within it. Raise `NINELIVES_MEMORY_LIMIT` in `.env` when analysts wait too long.
- `cyberbro_data` holds the history of threat intelligence lookups, which Cyberbro never deletes. It contains indicators only, and you can delete the volume at any time.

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

- **The proxy has to refuse addresses inside your network.** NineLives checks where a name leads before it opens a link, but the proxy looks the name up again and could get another answer.
- **NineLives needs a DNS server that knows public names,** because it does not open a link whose address it cannot check. Such a link is Unknown.
- **Give Caddy [a certificate of your own](/getting-started/quickstart#a-certificate-of-your-own).** It does not ask Let's Encrypt through the proxy.
- A proxy that opens TLS connections replaces their certificates, so NineLives has to [trust its certificate authority](/getting-started/quickstart#trusting-the-certificate-of-kasm), as it does with that of Kasm. It cannot judge the certificate of a site any more.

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

An API key with `audit:read` works too, but it can also read every case and the whole ledger.

| Metric | Alert when | Meaning |
| :--- | :--- | :--- |
| `up` | `== 0` for 5 minutes | Prometheus gets no answer. NineLives cannot report its own absence, and the other metrics disappear with it. |
| `ninelives_audit_chain_valid` | `== 0` | The ledger was changed outside NineLives. See [below](#the-audit-chain-is-broken). |
| `ninelives_storage_writable` | `== 0` | Nothing can be saved, so nobody can sign in and no report arrives. See [below](#the-disk-is-full). |
| `ninelives_storage_free_bytes` | `< 2e9` | The disk with the database will soon be full. `ninelives_database_bytes` says how much of it is the database. |
| `ninelives_connection_failing` | `== 1` for 15 minutes | The last request to the service in the label `connection` failed. **System** in the console says why, for example that a client secret has expired. |
| `ninelives_newest_case_timestamp_seconds` | `time() -` it is more than 3 days, or what is unusual for you | The playbook or script in the label `source` brings nothing of this `kind` in any more, which is `SampleUpload` for reported emails and `MicrosoftSentinel` for incidents, for example because somebody has switched the Logic App off or its API key is wrong. Without this, it looks like a quiet week. **System** says it, too. |
| `ninelives_audit_unshipped_seconds` | `> 3600` | Sentinel has accepted no audit entry for an hour. The log says why, for example that the secret of the app registration has expired. Present only when shipping is configured, and `ninelives_audit_unshipped_entries` counts what is waiting. |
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
        expr: time() - ninelives_newest_case_timestamp_seconds{kind="SampleUpload"} > 3 * 86400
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
cd /srv/backups
file="ninelives-$(date +%Y%m%d).db"
result=0
docker exec ninelives-api /app/NineLives.Api --backup - > "$file.part" || result=$?
case "$result" in
  0) mv "$file.part" "$file"; find . -name 'ninelives-*.db' -mtime +30 -delete ;;
  2) mv "$file.part" "$file" ;;
  *) rm "$file.part" ;;
esac
exit "$result"
```

- With `-`, the backup goes straight to your disk. NineLives needs room for one more copy of the database while it runs, and removes it afterwards. With a path such as `/data/copy.db` instead, the file stays in the volume.
- `2` means that the copy is complete, but that somebody has [changed the ledger](#the-audit-chain-is-broken). It is kept, and so are the older ones. Everything else is a failure, and the message says which.
- The file contains case evidence and the names of your users. Encrypt it, restrict who can read it, and store it on another machine.
- Back up `.env` separately in your secret manager.

## Restore

```bash
docker compose stop ninelives-api
docker cp /srv/backups/ninelives-20261224.db ninelives-api:/data/restore.db
# NineLives runs as user 1654, which cannot read a protected file of another user
docker run --rm -v ninelives_ninelives_data:/data alpine chown 1654:1654 /data/restore.db
docker compose run --rm --no-deps ninelives-api --restore /data/restore.db
docker compose start ninelives-api
```

A damaged backup is refused, one whose ledger was altered, and a restore while NineLives is running. Nothing changes then. Somebody who computes a [new chain](/actions/audit-and-compliance#what-the-chain-proves-and-what-it-does-not) or alters only the cases is not noticed, so protect your backups like the server. Otherwise the replaced database stays in the volume as `ninelives.db.before-restore-<time>`.

Sessions that were ended since the backup stay ended. When the replaced database is damaged, NineLives cannot know them and says so. Then set a new `SECURITY_SESSION_ENCRYPTION_KEY_BASE64`, after which everybody has to sign in again.

Entries written after the backup are gone from the ledger but remain in Sentinel, so the *Audit Hash Chain Integrity Break* rule reports the point where the two differ. The new entry `platform.restore` says which entries were replaced.

## Deleting old cases

Reported emails contain [personal data](/architecture/personal-data), and most organisations may not keep them for ever. NineLives keeps every case unless you set a limit in `.env`:

```bash
STORAGE_DELETE_CLOSED_CASES_AFTER_DAYS=365
```

- A **closed** case is deleted this many days after its last change, with its evidence, its notes and its chambers. A note or reopening it starts the time again. Open cases stay, and so do those with a chamber that is still running or a block in Defender that is still active.
- It starts 15 minutes after NineLives and repeats every 6 hours. The log says at every start that it is on. `case.delete` in the ledger names each deleted case.
- **There is no way back** except a backup. Try a large number first, and look at the ledger.
- **The ledger stays,** because its entries prove each other. It names who did what and when, and also has the notes and closing comments of the cases, links and file names. The copy in Sentinel has a retention of its own.
- Backups keep what they have. Delete old ones, too.

The space in the database is used again for new cases, so the file does not shrink. What was deleted is overwritten at once. For this, NineLives rewrites the database once when it starts with the setting for the first time, which can take minutes and needs twice the space of the database for that time.

### A single case

Somebody uploads a confidential file by mistake, or a person asks you to erase their data. A `PlatformAdmin` opens the case and chooses **Delete Case**, below **Details**. The reason goes into the ledger.

- The case, its evidence, its notes and its chambers are gone at once. Earlier versions of it can be in the free space of the database file until NineLives starts again. Restart it when that matters: `docker compose restart ninelives-api`. This rewrites the database, which can take minutes for a large one.
- It is refused as long as a chamber runs, a block in Defender is active, or emails that were removed from mailboxes can still be put back, because nobody could undo these without the case.
- The ledger, `audit.jsonl`, Sentinel and your backups keep what they have: the names of files, links, notes and closing comments.

## Upgrade

::: tip No release yet?
As long as the list of [releases](https://github.com/jusso-dev/ninelives/releases) is empty, build from source: note the commit that you run (`git rev-parse HEAD`), take a backup, then `git pull` and `docker compose up -d --build`. To go back, check out the commit that you noted, build again and restore the backup.
:::

These steps use a published release, for example `1.1.0`.

1. Read the release notes and the [changelog](https://github.com/jusso-dev/ninelives/blob/main/CHANGELOG.md), and take a backup.
2. Set the version in `.env`, for example `NINELIVES_VERSION=1.1.0`. Avoid `latest` in production.
3. Check that the image came from this repository, then start it:

```bash
gh attestation verify oci://ghcr.io/jusso-dev/ninelives:1.1.0 --repo jusso-dev/ninelives
docker compose pull ninelives-api
docker compose up -d --no-build
curl -fsS https://soar.example.com/healthz
```

The database is updated when the new version starts. To go back, set the previous version and restore the backup from step 1. Published images are `linux/amd64`; on other platforms, build with `docker compose up -d --build`.

## Secrets from Azure Key Vault

NineLives reads its settings from the environment and does not ask Key Vault itself. On a virtual machine with a managed identity that has the role **Key Vault Secrets User**, this script fetches them at each start, so that none of them is in `.env`. Names in Key Vault have hyphens instead of underscores:

```bash
#!/bin/bash
set -euo pipefail
umask 077
cd /opt/ninelives
az login --identity --only-show-errors > /dev/null
for name in SECURITY_SESSION_ENCRYPTION_KEY_BASE64 SECURITY_METRICS_TOKEN SOAR_API_KEY_SECRET KASM_API_KEY KASM_API_KEY_SECRET; do
  value="$(az keyvault secret show --vault-name kv-soc --name "${name//_/-}" --query value --output tsv)"
  printf '%s=%s\n' "$name" "$value"
done > /run/ninelives.env
docker compose --env-file .env --env-file /run/ninelives.env up -d
```

`/run` is in memory. Docker still keeps the values with the container, so whoever is `root` on the host can read them.

## Rotating secrets

| Secret | Effect |
| :--- | :--- |
| `SECURITY_SESSION_ENCRYPTION_KEY_BASE64` | Everyone has to sign in again. Do this if a session may have been stolen. |
| `SOAR_API_KEY_SECRET` | Update the Key Vault secret at the same time. Playbook runs in between are refused with `401`; resubmit them from the run history. |
| `KASM_API_KEY_SECRET` | Burn running chambers first. NineLives cannot destroy sessions while the key is wrong, and keeps retrying. |
| `SENTINEL_CLIENT_SECRET` | **It expires,** after a year if you followed the guide. Then nothing reaches Sentinel, and Defender is neither searched nor told to block. Create the next one with `az ad app credential reset --id <appId> --append --years 1`, which keeps the old one valid until you delete it. A managed identity has no secret. |
| `SENTINEL_WEBHOOK_HMAC_SECRET` | Change it in the clients that sign their requests at the same time. |
| `SECURITY_METRICS_TOKEN` | Change it in Prometheus at the same time. |
| `CYBERBRO_…` | Replaces the keys of the engines. Checks that are running are lost. |
| SAML signing certificate | See [certificate rotation](/integrations/saml-entra-id). |

Apply a change with `docker compose up -d`.

## The disk is full

Signing in and every change answer `503` with `StorageUnavailable`, `/readyz` too, and the log says `NineLives cannot save anything`. What is stored stays intact.

1. Find out what fills it: `docker system df -v` and `df -h`. It is rarely the database. Old images go with `docker image prune -a`, and a copy that somebody has left in the volume with `docker run --rm -v ninelives_ninelives_data:/data alpine ls -l /data`.
2. Make room. NineLives saves again within half a minute, and needs no restart.
3. Entries that `audit.jsonl` lacks are added to it with the next one.

Set the alert for `ninelives_storage_free_bytes`, so that this does not happen.

## The audit chain is broken

`/readyz` returns `503` and the console shows **Audit ledger: changed by something else**. The console keeps working, so you can still investigate.

1. Preserve the evidence before anything else: `docker cp ninelives-api:/data ./evidence`.
2. `GET /api/v1/audit/verify` returns `firstBrokenSequenceId` and the reason.
3. Compare the entries around it with `NineLivesAudit_CL` in Sentinel, which holds what NineLives originally wrote.
4. Find out who had access to the host or the volume. NineLives itself only appends.
5. Restore the last backup from before the change.

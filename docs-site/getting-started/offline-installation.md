# Install without internet

How to prepare, independently approve, install, upgrade, restore, roll back, verify, and remove NineLives on a disconnected or restricted Linux host where the target cannot reach the internet, container registries, or public package feeds.

## Scope and boundary

This procedure covers the **hardened NineLives API and embedded SOC console** (`deploy/offline/docker-compose.offline.yml`) running as a single Native AOT container:

- **No pulls or builds on the target.** Every Compose service sets `pull_policy: never`, and `scripts/offline-install.sh` passes `--no-build --pull never` to every `docker compose up` and `docker compose run` call.
- **Loopback-only ingress and egress control.** The service attaches to a dedicated bridge network (`offline_net`), binds HTTP only to host loopback (`127.0.0.1:${NINELIVES_OFFLINE_PORT:-8080}:8080`), runs with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `Security__RequireAuthForMetrics=true`, and `Saml2__RequireMappedRole=true`, and writes persistent state only to the `ninelives_offline_data` volume (`/data`). Docker Engine 28+/29+ suppresses published loopback `ports:` on containers attached only to `internal: true` networks, so `offline_net` uses a standard bridge network; on hosts with non-air-gapped interfaces, enforce persistent IPv4 and IPv6 egress blocking scoped strictly to `offline_net` (see [Restricting container egress on non-air-gapped hosts](#restricting-container-egress-on-non-air-gapped-hosts) below) or attach a site reverse proxy container on an `internal: true` network instead of host loopback `ports:`.
- **Offline defaults.** `Kasm__DryRunMode=true` (simulated chambers only), `Cyberbro__Enabled=false`, `Sentinel__Enabled=false`, `Defender__Enabled=false`, `Defender__AllowEmailRemoval=false`, and `Notifications__WebhookUrl=""`. NineLives does not call external threat-intelligence, cloud SIEM, Defender, Teams, or telemetry services in this profile.

### Excluded site responsibilities

The following components are deliberately outside the offline API bundle and remain the agency's responsibility to operate, harden, and integrate inside its environment:

| Component | Agency responsibility outside this bundle |
| :--- | :--- |
| **TLS reverse proxy & PKI** | Terminate HTTPS in front of `127.0.0.1:8080` with agency-issued certificates and TLS policy. Set `SECURITY_REQUIRE_HTTPS_COOKIES=true` once HTTPS termination is in place, and add the `offline_net` bridge gateway CIDR to `TRUSTED_PROXY_CIDR` if the host proxy connects across the Docker bridge. |
| **Identity provider (SAML 2.0)** | Provide an internal SAML 2.0 IdP with phishing-resistant MFA, least-privilege group/role mappings (`Saml2__RequireMappedRole=true` is enforced by Compose), and signing certificate rollover. |
| **Browser detonation hosts** | Real browser sessions require a separate isolated Kasm Workspaces host with strict egress controls. Leave `Kasm__DryRunMode=true` if no internal workspace host is deployed. |
| **External connectors** | Cyberbro, Microsoft Sentinel, Microsoft Defender, and Microsoft Teams stay disabled in the disconnected Compose file. |
| **Host, volume, and backup encryption** | NineLives stores SQLite (`ninelives.db`), `audit.jsonl`, and `--backup -` output unencrypted. Protect `/data`, off-host backups, and target `.env` secrets with host disk/volume encryption and access controls. |
| **Off-host audit copy** | Because the audit ledger's SHA-256 hash chain is unkeyed, ship `/data/audit.jsonl` or API CEF/JSON exports to an internal SIEM or write-once store outside this host to detect host-level tampering. |

## Roles and custody

Separate three duties across people wherever agency policy requires two-person control:

1. **Connected preparer** (internet-connected staging workstation): runs `scripts/offline-pack.sh` against a published release version and exact OCI index digest, verifies GitHub SLSA provenance, generates the CycloneDX inventories, copies the bundle to transfer media, and submits `APPROVAL.template.md` plus `attestation/gh-attestation-verify.json` for review.
2. **Independent approver** (separate reviewer): independently checks the release tag, source commit, SLSA attestation, and inventories, then sends the approved **`tools/offline-install.sh` SHA-256**, **`manifest.json` SHA-256**, and `SHA256SUMS` SHA-256 to the target operator through an **out-of-band channel** (such as a signed change ticket or separate internal message) — never relying solely on files stored on the transfer media.
3. **Disconnected target operator** (restricted host): copies `offline-install.sh` locally and verifies that local copy against the approved installer digest before executing it, verifies the transfer bundle against the out-of-band `--expected-manifest-sha256`, supplies target-local secrets separately (never on the transfer media), runs install/upgrade/restore/rollback/ledger checks, and disposes of temporary media and decommissioned volumes.

::: warning Why `SHA256SUMS` on the same media is not approval
An attacker who replaces or modifies the transfer media can rewrite `SHA256SUMS` and `manifest.json` together. `scripts/offline-install.sh` therefore copies the bundle once into a private local staging directory (using isolated `python3 -I` so planted modules in the working directory or `PYTHONPATH` cannot execute), verifies the local copy against `--expected-manifest-sha256`, and reads every artefact exclusively from that verified local copy. `build-record.json` is **unsigned**; cryptographic release provenance comes from the GitHub SLSA attestation (`attestation/gh-attestation-verify.json`) verified on the connected side.
:::

::: warning Keep secrets and backups off transfer media
Never place `.env`, `.env.offline`, `.env.recovery`, private keys, certificates, or SQLite `.db` backups inside a transfer bundle directory. `scripts/offline-install.sh` rejects bundles containing `.env` / `.env.*` (other than `.env.offline.example`), `.db`, `.db-wal`, `.db-shm`, `.db.part`, `.sqlite`, `.sqlite3`, `.before-restore-*`, `.key`, `.pem`, `.p12`, `.pfx`, symlinks, special files, or any unverified extra files.
:::

## Phase 1 — Connected preparation

Requirements on the connected staging workstation: `git` (with release tags fetched), `gh` (GitHub CLI), `docker` (with `buildx`), `syft`, `jq`, `python3`, and the `.NET 11` SDK (for the reconstructed NuGet inventory; pass `--skip-nuget-sbom` only if you have a separate approved NuGet inventory process).

1. **Obtain the published release tag and exact OCI index digest.** Floating tags (such as `:latest` or an unpinned `:1.2.18`) are refused by `offline-pack.sh`. Confirm the published index digest from the GitHub release record or registry inspect output, then run:

```bash
git fetch --tags

# Published GHCR releases are linux/amd64
scripts/offline-pack.sh \
  --version 1.2.18 \
  --platform linux/amd64 \
  --index-digest sha256:a26cf01176b4c9fafb7e41ffc92253c728dd2506eb1b8ac91f1b4c1dead863ee \
  --out /srv/staging/ninelives-offline-1.2.18
```

2. **What `offline-pack.sh` performs and produces:**
   - Runs `gh attestation verify oci://ghcr.io/jusso-dev/ninelives@<index-digest> --repo jusso-dev/ninelives --signer-workflow jusso-dev/ninelives/.github/workflows/release.yml` and checks that the verified statement matches the release tag, git commit, and index digest.
   - Extracts the target platform's child manifest digest, the portable **OCI image config digest** (`imageConfigDigest`), `imageRootFsLayers`, and the `.NET` SDK/runtime base-image digests from SLSA `resolvedDependencies` (omitting raw CI environment metadata). Comparing `imageConfigDigest` and `imageRootFsLayers` instead of Docker's store-specific `.Id` allows packing on a containerd image store and loading on a classic `overlay2` graphdriver host (and vice versa).
   - Pulls the child manifest by exact digest (`ghcr.io/jusso-dev/ninelives@<child-digest>`), tags it locally as `ninelives-offline:<version>`, saves `images/ninelives-<version>-<os>-<arch>.tar`, and verifies the saved archive's `Config` blob hashes to `imageConfigDigest`.
   - Scans the exact saved image archive with Syft to write **`sbom/image-<version>-<os>-<arch>.cdx.json`** (CycloneDX JSON covering the OS packages in the chiseled runtime image; the NineLives Native AOT binary is compiled ahead of time).
   - Exports the release tag source via `git archive`, runs `dotnet restore --use-lock-file -m:1`, and scans with Syft's `dotnet` cataloger to write **`sbom/nuget-<version>-reconstructed.cdx.json`**. **Caveat:** this file is a local-SDK reconstruction from the release tag source and current NuGet resolution (it includes project references and duplicates) — it is **not** cryptographic proof of the original release build's lock state or binary inclusion.
   - Copies the versioned non-secret Compose file (`config/docker-compose.offline.yml`), template (`config/.env.offline.example`), changelog (`config/CHANGELOG.md`), target CLI (`tools/offline-install.sh`), and offline ledger verifier (`tools/verify-ledger.py`).
   - Writes an unsigned `build-record.json`, `manifest.json`, `SHA256SUMS`, and `APPROVAL.template.md`.

3. **Review and transfer.** Hand `APPROVAL.template.md` and `attestation/gh-attestation-verify.json` to the independent approver. Copy only the bundle directory to the agency's approved transfer media. The independent approver sends **both the approved `tools/offline-install.sh` SHA-256 and `manifest.json` SHA-256** (plus `SHA256SUMS` SHA-256) to the target operator through the separate approval channel.

## Phase 2 — Disconnected target operations

Requirements on the target Linux host: Docker Engine 28.0+, Docker Compose v2.33.1+ (supporting `pull_policy: never` and `--pull never`), `python3`, `curl`, `sha256sum`, and `openssl`.

### 1. Copy and verify the installer script and transfer media

Do not execute `offline-install.sh` directly from unverified transfer media, and do not hash the file on media and then copy it in a second read. Copy it to a root-owned local staging file first, verify that local copy against the independent out-of-band approval sheet, move it into `/usr/local/sbin/`, and then run `verify` against the out-of-band `manifest.json` SHA-256:

```bash
export BUNDLE="/mnt/transfer/ninelives-offline-1.2.18"
export APPROVED_INSTALLER_SHA="<64-hex-sha256-of-offline-install.sh-from-approval>"
export APPROVED_SHA="<64-hex-sha256-of-manifest.json-from-approval>"

umask 077
install -m 600 "$BUNDLE/tools/offline-install.sh" /root/ninelives-offline-install.sh.unverified
printf '%s  %s\n' "$APPROVED_INSTALLER_SHA" /root/ninelives-offline-install.sh.unverified | sha256sum -c -
chmod 755 /root/ninelives-offline-install.sh.unverified
mv -f /root/ninelives-offline-install.sh.unverified /usr/local/sbin/ninelives-offline-install.sh

/usr/local/sbin/ninelives-offline-install.sh verify \
  --bundle "$BUNDLE" \
  --expected-manifest-sha256 "$APPROVED_SHA"
```

**Wrong-media refusal and recovery:** If the local copy of `offline-install.sh` disagrees with `$APPROVED_INSTALLER_SHA`, delete `/root/ninelives-offline-install.sh.unverified` immediately. If `manifest.json` disagrees with `$APPROVED_SHA`, if any file in `SHA256SUMS` is missing or modified (such as a corrupted `.tar`, altered Compose file, or tampered `verify-ledger.py`), if `indexDigest`/`childManifestDigest`/`imageConfigDigest`/`imageRootFsLayers` is unpinned, or if symlinks, special files, unexpected extra files, or secret/database files are present on the media, verification exits non-zero **before** calling `docker load`, `docker compose`, or `verify-ledger.py`. Quarantine the media, notify the preparer and approver, confirm the approved digests, and re-transfer verified media.

### 2. Create target-local secrets (outside the transfer media)

Use `init-env` to write the verified `.env.offline.example` from the staged bundle to `/etc/ninelives/.env.offline` with mode `600` (refusing to overwrite an existing file and never reading unverified media):

```bash
install -d -m 700 /etc/ninelives
/usr/local/sbin/ninelives-offline-install.sh init-env \
  --bundle "$BUNDLE" \
  --expected-manifest-sha256 "$APPROVED_SHA" \
  --out /etc/ninelives/.env.offline

# Generate target-local secrets
openssl rand -base64 32   # -> SECURITY_SESSION_ENCRYPTION_KEY_BASE64
openssl rand -hex 32      # -> OFFLINE_API_KEY_SECRET (optional local admin/automation key)
```

Edit `/etc/ninelives/.env.offline` to replace every `REPLACE_WITH_` value, set `NINELIVES_DOMAIN`, `DEFENDER_PROTECTED_DOMAIN`, and your internal SAML 2.0 IdP settings (or keep `SAML2_ENABLED=false` with a local API key during initial loopback commissioning before connecting your internal IdP and TLS proxy).

### 3. Install offline

```bash
/usr/local/sbin/ninelives-offline-install.sh install \
  --bundle "$BUNDLE" \
  --expected-manifest-sha256 "$APPROVED_SHA" \
  --env-file /etc/ninelives/.env.offline \
  --project ninelives-offline
```

`install` copies the bundle once to a private local staging directory, verifies every hash, verifies the tar archive's config digest and layers, loads the `.tar` with `docker load`, verifies the loaded image's portable OCI `imageConfigDigest`, `RootFS.Layers`, and platform inside Docker, starts the container with `docker compose up -d --no-build --pull never`, and waits until both `http://127.0.0.1:<port>/healthz` (reporting the expected version) and `/readyz` return `200`.

Confirm API reachability on loopback by reading `OFFLINE_API_KEY_SECRET` from `/etc/ninelives/.env.offline` and passing the header through `curl`'s stdin (`-K -`) so the key never appears in `curl`'s process arguments:

```bash
(
  umask 077
  OFFLINE_API_KEY_SECRET="$(awk -F= '/^OFFLINE_API_KEY_SECRET=/{sub(/^[^=]*=/,""); print; exit}' /etc/ninelives/.env.offline)"
  test -n "$OFFLINE_API_KEY_SECRET"
  curl -fsS -K - http://127.0.0.1:8080/api/v1/audit/verify <<EOF
header = "X-Api-Key: $OFFLINE_API_KEY_SECRET"
EOF
)
```

### Restricting container egress on non-air-gapped hosts

On a physically air-gapped host there is no outbound route. On a restricted host that still has internal or uplink interfaces (or co-located containers), apply a persistent IPv4 **and** IPv6 `DOCKER-USER` rule scoped strictly to this installation's bridge interface (`br-<first-12-hex-of-network-id>`) so unrelated containers on the host are unaffected:

1. Create `/usr/local/sbin/ninelives-offline-firewall.sh` (`chmod 755`):

```bash
#!/usr/bin/env bash
set -euo pipefail
PROJECT="${1:-ninelives-offline}"
NET_NAME="${PROJECT}_offline_net"
NET_ID="$(docker network inspect --format '{{.Id}}' "$NET_NAME")"
BR="br-${NET_ID:0:12}"

apply_table() {
  local bin="$1"
  command -v "$bin" >/dev/null 2>&1 || return 0
  # Idempotent: ensure RETURN for established replies sits ahead of the DROP for new egress
  "$bin" -C DOCKER-USER -i "$BR" ! -o "$BR" -j DROP 2>/dev/null || \
    "$bin" -I DOCKER-USER 1 -i "$BR" ! -o "$BR" -j DROP
  "$bin" -C DOCKER-USER -i "$BR" ! -o "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null || \
    "$bin" -I DOCKER-USER 1 -i "$BR" ! -o "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
}

apply_table iptables
apply_table ip6tables
echo "ok   scoped IPv4/IPv6 DOCKER-USER egress block active on $BR ($NET_NAME)"
```

2. Make it persistent across reboots with `/etc/systemd/system/ninelives-offline-firewall.service`:

```ini
[Unit]
Description=Scoped IPv4/IPv6 DOCKER-USER egress block for NineLives offline network
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ninelives-offline-firewall.sh ninelives-offline
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

Enable and start the unit (and re-run `systemctl restart ninelives-offline-firewall.service` if `ninelives-offline_offline_net` is ever recreated):

```bash
systemctl daemon-reload
systemctl enable --now ninelives-offline-firewall.service
```

3. **Verify the rules are active and scoped:**

```bash
BR="br-$(docker network inspect --format '{{slice .Id 0 12}}' ninelives-offline_offline_net)"
iptables -L DOCKER-USER -v -n | grep -F "$BR"
ip6tables -L DOCKER-USER -v -n | grep -F "$BR"
```

Both outputs must show the `ESTABLISHED,RELATED` `RETURN` rule followed by the `DROP` rule bound exclusively to `$BR` (`! $BR` output interface), with `0` dropped packets during normal disconnected operation.

### 4. Take a live verified backup

Store backups on a separate encrypted host/store — never on incoming installation media:

```bash
/usr/local/sbin/ninelives-offline-install.sh backup \
  --project ninelives-offline \
  --out /var/backups/ninelives/ninelives-1.2.17-pre-upgrade.db
```

`backup` verifies that the project is a running NineLives offline installation, refuses to overwrite any existing `.db`, `.sha256`, or `.part` file, runs `/app/NineLives.Api --backup -`, links the result atomically (`umask 077`), writes a `.sha256` sidecar file, and fails closed if `--backup` reports exit `2` (ledger integrity failure, preserving the evidence file separately).

### 5. Upgrade offline (e.g. `1.2.17` to `1.2.18`)

1. Prepare, independently approve, and transfer the new version's bundle (`BUNDLE_NEW`, `APPROVED_NEW_INSTALLER_SHA`, `APPROVED_NEW_SHA`), and copy/verify any updated `offline-install.sh` using Step 1.
2. Keep the previous bundle, its `.env.offline`, and the pre-upgrade backup safely on hand in case rollback is needed.
3. Run the offline upgrade. `upgrade` verifies that `--project` already exists as a NineLives installation (refusing mistyped project names) and **requires `--backup-dir <dir>`** so a fresh timestamped pre-upgrade backup is taken automatically before switching images (pass `--skip-backup` only if you just took a verified backup manually in Step 4):

```bash
/usr/local/sbin/ninelives-offline-install.sh upgrade \
  --bundle "$BUNDLE_NEW" \
  --expected-manifest-sha256 "$APPROVED_NEW_SHA" \
  --env-file /etc/ninelives/.env.offline \
  --project ninelives-offline \
  --backup-dir /var/backups/ninelives
```

4. Hard-refresh open browser tabs and check `/healthz`, `/readyz`, and **System → Settings in force**.

### 6. Restore to a fresh volume

To validate backups or recover on a fresh volume alongside a running installation without port collisions:

1. Create `/etc/ninelives/.env.recovery` from `/etc/ninelives/.env.offline` with mode `600` and assign a **non-colliding loopback port** (for example `8081`):

```bash
umask 077
cp /etc/ninelives/.env.offline /etc/ninelives/.env.recovery
chmod 600 /etc/ninelives/.env.recovery
sed -i 's/^NINELIVES_OFFLINE_PORT=.*/NINELIVES_OFFLINE_PORT=8081/' /etc/ninelives/.env.recovery
```

2. Read the backup's `.sha256` sidecar first and run `restore` (`restore` refuses to run without `--expected-backup-sha256` unless you pass `--allow-unverified-backup` explicitly):

```bash
BKP_SHA="$(cat /var/backups/ninelives/ninelives-1.2.18.db.sha256)"
/usr/local/sbin/ninelives-offline-install.sh restore \
  --bundle "$BUNDLE_NEW" \
  --expected-manifest-sha256 "$APPROVED_NEW_SHA" \
  --env-file /etc/ninelives/.env.recovery \
  --backup /var/backups/ninelives/ninelives-1.2.18.db \
  --expected-backup-sha256 "$BKP_SHA" \
  --project ninelives-offline-recovery
```

3. Verify `http://127.0.0.1:8081/healthz` and `/readyz`, check the restored ledger with `verify-ledger`, and remove the temporary recovery installation when finished:

```bash
/usr/local/sbin/ninelives-offline-install.sh decommission \
  --project ninelives-offline-recovery \
  --confirm-project ninelives-offline-recovery \
  --remove-volumes
```

### 7. Roll back to an earlier version

**Read before rolling back:** Rolling back restores the pre-upgrade backup with the earlier bundle's image and config. Any cases, notes, decisions, or audit entries created **after** that pre-upgrade backup are removed from the live database (NineLives preserves the replaced database inside `/data/ninelives.db.before-restore-*`). If post-upgrade work must be kept for reconciliation, take a backup of the upgraded database first using a **new filename** (never reuse the pre-upgrade backup path; `backup` refuses to overwrite existing files), and review [Operate it → Rollback](/getting-started/operations#rollback) for cross-version security checks:

```bash
# Optional: preserve post-upgrade state under a distinct filename before rolling back
/usr/local/sbin/ninelives-offline-install.sh backup \
  --project ninelives-offline \
  --out /var/backups/ninelives/ninelives-1.2.18-before-rollback.db

PRE_UPGRADE_SHA="$(cat /var/backups/ninelives/ninelives-1.2.17-pre-upgrade.db.sha256)"
/usr/local/sbin/ninelives-offline-install.sh rollback \
  --bundle "$BUNDLE_OLD" \
  --expected-manifest-sha256 "$APPROVED_OLD_SHA" \
  --env-file /etc/ninelives/.env.offline.1.2.17 \
  --backup /var/backups/ninelives/ninelives-1.2.17-pre-upgrade.db \
  --expected-backup-sha256 "$PRE_UPGRADE_SHA" \
  --project ninelives-offline
```

### 8. Verify the audit ledger offline

Check the SHA-256 hash chain without any network dependency using the verified `verify-ledger.py` staged from `$BUNDLE` (works whether the `ninelives-api` container is running or stopped):

```bash
/usr/local/sbin/ninelives-offline-install.sh verify-ledger \
  --project ninelives-offline \
  --bundle "$BUNDLE" \
  --expected-manifest-sha256 "$APPROVED_SHA"
```

::: tip Scope of `verify-ledger` after `--restore` or `rollback`
Restoring a backup starts a new `/data/audit.jsonl` beginning at the `platform.restore` entry (preserving the earlier file as `/data/audit.jsonl.before-restore-*`). `verify-ledger` therefore validates only the entries in the current `/data/audit.jsonl` file. To verify the complete historical hash chain inside SQLite, call `GET /api/v1/audit/verify` on the running API (and verify `/data/audit.jsonl.before-restore-*` separately if retained).
:::

### 9. Decommission and disposal

`decommission` requires an explicit `--project <name>`, checks that every container, network, and volume under that project belongs to NineLives (refusing unrelated Compose projects), requires typed confirmation matching the exact project name (interactive prompt or `--confirm-project <name>`), fails non-zero if Docker is unreachable, and re-queries Docker afterwards to confirm removal:

```bash
/usr/local/sbin/ninelives-offline-install.sh decommission \
  --project ninelives-offline \
  --confirm-project ninelives-offline \
  --remove-volumes \
  --remove-images
```

::: note Leftover images after upgrade or rollback
`decommission --remove-images` removes only `ninelives-offline:*` image tag(s) currently attached to that project (and only when no other container on the host references them). If you upgraded or rolled back earlier, the **other version's** `ninelives-offline:<version>` image stays loaded on the host and is listed in the command's final notice; remove it manually with `docker image rm ninelives-offline:<version>` once no installation needs it.
:::

Complete disposal outside Docker according to agency media-sanitisation and retention rules:

- Disable and remove `/etc/systemd/system/ninelives-offline-firewall.service` and `/usr/local/sbin/ninelives-offline-firewall.sh` (and flush the scoped `DOCKER-USER` rules if no longer needed).
- Sanitise or destroy `/etc/ninelives/.env.offline*`, `/etc/ninelives/.env.recovery`, and revoke any internal SAML app registrations, TLS private keys, and local API keys.
- Archive or sanitise off-host `.db` backups, `.before-restore-*` snapshots, exported HTML/CSV reports, and shipped `audit.jsonl` copies per records-management rules.
- Wipe or destroy physical transfer media once the transfer is complete.

For the exact measured timings, image digests, cross-image-store checks, SBOM counts, wrong-media refusals, `verify-ledger` and `decommission` checks, and rollback loss observations from our disconnected rehearsal, see [Verification evidence → Offline installation rehearsal](/getting-started/evidence#offline-installation-rehearsal).

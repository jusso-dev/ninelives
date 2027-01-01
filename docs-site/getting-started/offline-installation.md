# Install without internet

How to prepare, independently approve, install, upgrade, restore, roll back, verify, and remove NineLives on a disconnected or restricted Linux host where the target cannot reach the internet, container registries, or public package feeds.

## Scope and boundary

This procedure covers the **hardened NineLives API and embedded SOC console** (`deploy/offline/docker-compose.offline.yml`) running as a single Native AOT container:

- **No pulls or builds on the target.** Every Compose service sets `pull_policy: never`, and `scripts/offline-install.sh` passes `--no-build --pull never` to every `docker compose up` and `docker compose run` call.
- **Loopback-only ingress and egress control.** The service attaches to a dedicated bridge network (`offline_net`), binds HTTP only to host loopback (`127.0.0.1:${NINELIVES_OFFLINE_PORT:-8080}:8080`), runs with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`, and writes persistent state only to the `ninelives_offline_data` volume (`/data`). Docker Engine 28+/29+ suppresses published loopback `ports:` on containers attached only to `internal: true` networks, so `offline_net` uses a standard bridge network; on restricted hosts that still have non-air-gapped interfaces, block container egress in `DOCKER-USER` (for example `iptables -I DOCKER-USER -o <uplink-nic> -j DROP`) or attach a site reverse proxy container on an `internal: true` network instead of host loopback `ports:`.
- **Offline defaults.** `Kasm__DryRunMode=true` (simulated chambers only), `Cyberbro__Enabled=false`, `Sentinel__Enabled=false`, `Defender__Enabled=false`, `Defender__AllowEmailRemoval=false`, and `Notifications__WebhookUrl=""`. NineLives does not call external threat-intelligence, cloud SIEM, Defender, Teams, or telemetry services in this profile.

### Excluded site responsibilities

The following components are deliberately outside the offline API bundle and remain the agency's responsibility to operate, harden, and integrate inside its environment:

| Component | Agency responsibility outside this bundle |
| :--- | :--- |
| **TLS reverse proxy & PKI** | Terminate HTTPS in front of `127.0.0.1:8080` with agency-issued certificates and TLS policy. Set `SECURITY_REQUIRE_HTTPS_COOKIES=true` once HTTPS termination is in place. |
| **Identity provider (SAML 2.0)** | Provide an internal SAML 2.0 IdP with phishing-resistant MFA, least-privilege group/role mappings (`Saml2__RequireMappedRole=true` is enforced by Compose), and signing certificate rollover. |
| **Browser detonation hosts** | Real browser sessions require a separate isolated Kasm Workspaces host with strict egress controls. Leave `Kasm__DryRunMode=true` if no internal workspace host is deployed. |
| **External connectors** | Cyberbro, Microsoft Sentinel, Microsoft Defender, and Microsoft Teams stay disabled in the disconnected Compose file. |
| **Host, volume, and backup encryption** | NineLives stores SQLite (`ninelives.db`), `audit.jsonl`, and `--backup -` output unencrypted. Protect `/data`, off-host backups, and target `.env` secrets with host disk/volume encryption and access controls. |
| **Off-host audit copy** | Because the audit ledger's SHA-256 hash chain is unkeyed, ship `/data/audit.jsonl` or API CEF/JSON exports to an internal SIEM or write-once store outside this host to detect host-level tampering. |

## Roles and custody

Separate three duties across people wherever agency policy requires two-person control:

1. **Connected preparer** (internet-connected staging workstation): runs `scripts/offline-pack.sh` against a published release version and exact OCI index digest, verifies GitHub SLSA provenance, generates the CycloneDX inventories, copies the bundle to transfer media, and submits `APPROVAL.template.md` plus `attestation/gh-attestation-verify.json` for review.
2. **Independent approver** (separate reviewer): independently checks the release tag, source commit, SLSA attestation, and inventories, then sends the approved **`manifest.json` SHA-256** (and `SHA256SUMS` SHA-256) to the target operator through an **out-of-band channel** (such as a signed change ticket or separate internal message) — never relying solely on files stored on the transfer media.
3. **Disconnected target operator** (restricted host): verifies the media against the out-of-band `--expected-manifest-sha256`, supplies target-local secrets separately (never on the transfer media), runs install/upgrade/restore/rollback/ledger checks, and disposes of temporary media and decommissioned volumes.

::: warning Why `SHA256SUMS` on the same media is not approval
An attacker who replaces or modifies the transfer media can rewrite `SHA256SUMS` and `manifest.json` together. `scripts/offline-install.sh` therefore refuses to verify, load, install, upgrade, restore, or roll back unless `--expected-manifest-sha256` is supplied explicitly from an independent approval record. `build-record.json` is **unsigned**; cryptographic release provenance comes from the GitHub SLSA attestation (`attestation/gh-attestation-verify.json`) verified on the connected side.
:::

::: warning Keep secrets and backups off transfer media
Never place `.env`, `.env.offline`, `.env.recovery`, private keys, certificates, or SQLite `.db` backups inside a transfer bundle directory. `scripts/offline-install.sh verify` rejects bundles containing `.env` / `.env.*` (other than `.env.offline.example`), `.db`, `.db-wal`, `.db-shm`, `.sqlite`, `.sqlite3`, `.before-restore-*`, `.key`, `.pem`, `.p12`, `.pfx`, symlinks, or any unverified extra files.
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
   - Extracts the target platform's child manifest digest and the `.NET` SDK/runtime base-image digests from SLSA `resolvedDependencies` (omitting raw CI environment metadata).
   - Pulls the child manifest by exact digest (`ghcr.io/jusso-dev/ninelives@<child-digest>`), tags it locally as `ninelives-offline:<version>`, and saves `images/ninelives-<version>-<os>-<arch>.tar`.
   - Scans the exact saved image archive with Syft to write **`sbom/image-<version>-<os>-<arch>.cdx.json`** (CycloneDX JSON covering the OS packages in the chiseled runtime image; the NineLives Native AOT binary is compiled ahead of time).
   - Exports the release tag source via `git archive`, runs `dotnet restore --use-lock-file -m:1`, and scans with Syft's `dotnet` cataloger to write **`sbom/nuget-<version>-reconstructed.cdx.json`**. **Caveat:** this file is a local-SDK reconstruction from the release tag source and current NuGet resolution (it includes project references and duplicates) — it is **not** cryptographic proof of the original release build's lock state or binary inclusion.
   - Copies the versioned non-secret Compose file (`config/docker-compose.offline.yml`), template (`config/.env.offline.example`), changelog (`config/CHANGELOG.md`), target CLI (`tools/offline-install.sh`), and offline ledger verifier (`tools/verify-ledger.py`).
   - Writes an unsigned `build-record.json`, `manifest.json`, `SHA256SUMS`, and `APPROVAL.template.md`.

3. **Review and transfer.** Hand `APPROVAL.template.md` and `attestation/gh-attestation-verify.json` to the independent approver. Copy only the bundle directory to the agency's approved transfer media. Send the approved `manifest.json` SHA-256 to the target operator through the separate approval channel.

## Phase 2 — Disconnected target operations

Requirements on the target Linux host: Docker Engine 28.0+, Docker Compose v2.33.1+ (supporting `pull_policy: never` and `--pull never`), `python3`, `curl`, and `openssl`.

### 1. Verify the installer script and transfer media

Do not execute `offline-install.sh` directly from unverified transfer media. First verify its SHA-256 against the independent out-of-band approval sheet (or use an already-verified local copy staged on the target host), copy it to a local root-owned path, and then verify the bundle against the out-of-band `manifest.json` SHA-256:

```bash
export BUNDLE="/mnt/transfer/ninelives-offline-1.2.18"
export APPROVED_INSTALLER_SHA="<64-hex-sha256-of-offline-install.sh-from-approval>"
export APPROVED_SHA="<64-hex-sha256-of-manifest.json-from-approval>"

printf '%s  %s\n' "$APPROVED_INSTALLER_SHA" "$BUNDLE/tools/offline-install.sh" | sha256sum -c -
install -m 755 "$BUNDLE/tools/offline-install.sh" /usr/local/sbin/ninelives-offline-install.sh

/usr/local/sbin/ninelives-offline-install.sh verify \
  --bundle "$BUNDLE" \
  --expected-manifest-sha256 "$APPROVED_SHA"
```

**Wrong-media refusal and recovery:** If `offline-install.sh` or `manifest.json` disagrees with the out-of-band approval sheet, if any file in `SHA256SUMS` is missing or modified (such as a corrupted `.tar`, altered Compose file, or tampered `verify-ledger.py`), if `indexDigest`/`childManifestDigest`/`imageId` is unpinned, or if symlinks, unexpected extra files, or secret/database files are present on the media, verification exits non-zero **before** calling `docker load`, `docker compose`, or `verify-ledger.py`. Do not bypass the check: quarantine the media, notify the preparer and approver, confirm the approved digests, and re-transfer verified media.

### 2. Create target-local secrets (outside the transfer media)

Store `.env.offline` on the target host only (`chmod 600`), never on the transfer media:

```bash
install -d -m 700 /etc/ninelives
cp "$BUNDLE/config/.env.offline.example" /etc/ninelives/.env.offline
chmod 600 /etc/ninelives/.env.offline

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

`install` re-verifies the bundle, loads the `.tar` archive with `docker load`, confirms the loaded image's exact `imageId` matches `manifest.json`, starts the container with `docker compose up -d --no-build --pull never`, and waits until both `http://127.0.0.1:<port>/healthz` (reporting the expected version) and `/readyz` return `200`.

Confirm API reachability on loopback with a target-local API key:

```bash
curl -fsS -H "X-Api-Key: $OFFLINE_API_KEY_SECRET" http://127.0.0.1:8080/api/v1/audit/verify
```

### 4. Take a live verified backup

Store backups on a separate encrypted host/store — never on incoming installation media:

```bash
/usr/local/sbin/ninelives-offline-install.sh backup \
  --project ninelives-offline \
  --out /var/backups/ninelives/ninelives-1.2.17-pre-upgrade.db
```

This runs `/app/NineLives.Api --backup -` inside the container, writes atomically via a `.part` file (`umask 077`), records a `.sha256` sidecar file, and fails closed if `--backup` reports exit `2` (ledger integrity failure, preserving the evidence file separately).

### 5. Upgrade offline (e.g. `1.2.17` to `1.2.18`)

1. Take a live backup first (or pass `--backup-dir /var/backups/ninelives` to `upgrade`).
2. Prepare, independently approve, and transfer the new version's bundle (`BUNDLE_NEW`, `APPROVED_NEW_SHA`).
3. Keep the previous bundle, its `.env.offline`, and the pre-upgrade backup safely on hand in case rollback is needed.
4. Run the offline upgrade:

```bash
/usr/local/sbin/ninelives-offline-install.sh upgrade \
  --bundle "$BUNDLE_NEW" \
  --expected-manifest-sha256 "$APPROVED_NEW_SHA" \
  --env-file /etc/ninelives/.env.offline \
  --project ninelives-offline
```

5. Hard-refresh open browser tabs and check `/healthz`, `/readyz`, and **System → Settings in force**.

### 6. Restore to a fresh volume

To validate backups or recover on a fresh host/volume without touching the live project:

```bash
/usr/local/sbin/ninelives-offline-install.sh restore \
  --bundle "$BUNDLE" \
  --expected-manifest-sha256 "$APPROVED_SHA" \
  --env-file /etc/ninelives/.env.recovery \
  --backup /var/backups/ninelives/ninelives-1.2.18.db \
  --expected-backup-sha256 "$(cat /var/backups/ninelives/ninelives-1.2.18.db.sha256)" \
  --project ninelives-offline-recovery
```

### 7. Roll back to an earlier version

**Read before rolling back:** Rolling back restores the pre-upgrade backup with the earlier bundle's image and config. Any cases, notes, decisions, or audit entries created **after** that pre-upgrade backup are removed from the live database (NineLives preserves the replaced database inside `/data/ninelives.db.before-restore-*`). Take a backup of the upgraded database first if post-upgrade work must be kept for reconciliation, and review [Operate it → Rollback](/getting-started/operations#rollback) for cross-version security checks.

```bash
/usr/local/sbin/ninelives-offline-install.sh rollback \
  --bundle "$BUNDLE_OLD" \
  --expected-manifest-sha256 "$APPROVED_OLD_SHA" \
  --env-file /etc/ninelives/.env.offline.1.2.17 \
  --backup /var/backups/ninelives/ninelives-1.2.17-pre-upgrade.db \
  --expected-backup-sha256 "$(cat /var/backups/ninelives/ninelives-1.2.17-pre-upgrade.db.sha256)" \
  --project ninelives-offline
```

### 8. Verify the audit ledger offline

Check the SHA-256 hash chain without any network dependency using the verified `verify-ledger.py` bundled in `tools/`:

```bash
/usr/local/sbin/ninelives-offline-install.sh verify-ledger \
  --project ninelives-offline \
  --bundle "$BUNDLE" \
  --expected-manifest-sha256 "$APPROVED_SHA"
```

### 9. Decommission and disposal

To remove the disconnected container, dedicated bridge network (`offline_net`), data volume, and unreferenced offline images used by this project:

```bash
/usr/local/sbin/ninelives-offline-install.sh decommission \
  --project ninelives-offline \
  --remove-volumes \
  --remove-images
```

Complete disposal outside Docker according to agency media-sanitisation and retention rules:

- Sanitise or destroy `/etc/ninelives/.env.offline*` and revoke any internal SAML app registrations, TLS private keys, and local API keys.
- Archive or sanitise off-host `.db` backups, `.before-restore-*` snapshots, exported HTML/CSV reports, and shipped `audit.jsonl` copies per records-management rules.
- Wipe or destroy physical transfer media once the transfer is complete.

For the exact measured timings, image digests, SBOM counts, wrong-media refusals, and rollback loss observations from our disconnected rehearsal, see [Verification evidence → Offline installation rehearsal](/getting-started/evidence#offline-installation-rehearsal).

#!/usr/bin/env bash
# Fast, zero-network regression suite for the offline installation kit.
# Proves (using synthetic fixtures without a live container lifecycle):
#   1. offline-pack.sh refuses floating tags (missing/unpinned --index-digest).
#   2. offline-install.sh stages and verifies an intact approved bundle using isolated
#      Python (python3 -I), refusing planted module hijacks in $PWD / PYTHONPATH.
#   3. offline-install.sh refuses wrong/tampered media (wrong approval hash, corrupted tar,
#      modified Compose file, missing payload, secret .env/.env.recovery/.db on transfer media,
#      symlinks, unexpected extra files, tampered verify-ledger.py, unpinned digests).
#   4. offline-install.sh enforces safety guards on init-env, backup (no-clobber), upgrade
#      (requires --backup-dir or --skip-backup), restore/rollback (requires --expected-backup-sha256
#      or --allow-unverified-backup), and decommission (requires --project, --confirm-project,
#      and fails when Docker is unreachable).
#   5. deploy/offline/docker-compose.offline.yml enforces all disconnected hardening
#      invariants and ninelives.offline.managed=true labels.
# Note: Real Docker load/run/restore/rollback/verify-ledger/decommission are tested
# separately in a throwaway Linux VM (see docs-site/getting-started/evidence.md).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nl-offline-test-XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

expect_fail() {
  local name="$1" pattern="$2"
  shift 2
  local out status=0
  out="$("$@" 2>&1)" || status=$?
  [ "$status" -ne 0 ] || fail "$name: expected failure, got exit 0"
  grep -qiE -- "$pattern" <<<"$out" || fail "$name: unexpected error output: $out"
  pass "$name"
}

# 1. offline-pack.sh refuses unpinned / floating tags
expect_fail "offline-pack refuses missing index-digest" "index-digest is required" \
  bash "$ROOT/scripts/offline-pack.sh" --version 1.2.18 --out "$TMP_DIR/out1"
expect_fail "offline-pack refuses non-digest reference" "Invalid --index-digest" \
  bash "$ROOT/scripts/offline-pack.sh" --version 1.2.18 --index-digest latest --out "$TMP_DIR/out2"

# 2. Build a synthetic valid offline bundle (no network required)
make_valid_bundle() {
  local dir="$1"
  rm -rf "$dir"
  mkdir -p "$dir"/{attestation,images,sbom,config,tools}
  printf 'synthetic-archive-bytes\n' > "$dir/images/ninelives-1.2.18-linux-amd64.tar"
  printf '[{"verificationResult":{}}]\n' > "$dir/attestation/gh-attestation-verify.json"
  printf '{"bomFormat":"CycloneDX","components":[]}\n' > "$dir/sbom/image-1.2.18-linux-amd64.cdx.json"
  printf '{"schemaVersion":2,"signed":false}\n' > "$dir/build-record.json"
  cp "$ROOT/deploy/offline/docker-compose.offline.yml" "$dir/config/docker-compose.offline.yml"
  cp "$ROOT/deploy/offline/.env.offline.example" "$dir/config/.env.offline.example"
  cp "$ROOT/scripts/offline-install.sh" "$dir/tools/offline-install.sh"
  cp "$ROOT/scripts/verify-ledger.py" "$dir/tools/verify-ledger.py"

  python3 -I - "$dir" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]
def h(p):
    x = hashlib.sha256()
    with open(p, "rb") as f:
        x.update(f.read())
    return x.hexdigest()
files = {}
for r, dirs, names in os.walk(d):
    dirs.sort()
    for n in sorted(names):
        rel = os.path.relpath(os.path.join(r, n), d).replace(os.sep, "/")
        files[rel] = h(os.path.join(d, rel))
manifest = {
    "schemaVersion": 2,
    "product": "NineLives",
    "version": "1.2.18",
    "tag": "v1.2.18",
    "sourceCommit": "b188ede18dcebdfb34246462b39fb1055572adf2",
    "platform": "linux/amd64",
    "indexDigest": "sha256:a26cf01176b4c9fafb7e41ffc92253c728dd2506eb1b8ac91f1b4c1dead863ee",
    "childManifestDigest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "imageConfigDigest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    "imageRootFsLayers": [
        "sha256:3333333333333333333333333333333333333333333333333333333333333333"
    ],
    "loadedTag": "ninelives-offline:1.2.18",
    "imageArchive": "images/ninelives-1.2.18-linux-amd64.tar",
    "composeFile": "config/docker-compose.offline.yml",
    "envTemplate": "config/.env.offline.example",
    "buildRecord": "build-record.json",
    "attestation": "attestation/gh-attestation-verify.json",
    "files": files,
}
mpath = os.path.join(d, "manifest.json")
with open(mpath, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
msha = h(mpath)
lines = [f"{files[k]}  {k}" for k in sorted(files)]
lines.append(f"{msha}  manifest.json")
with open(os.path.join(d, "SHA256SUMS"), "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print(msha)
PY
}

GOOD="$TMP_DIR/good"
GOOD_SHA="$(make_valid_bundle "$GOOD")"
bash "$ROOT/scripts/offline-install.sh" verify --bundle "$GOOD" --expected-manifest-sha256 "$GOOD_SHA" >/dev/null
pass "offline-install verify accepts valid approved bundle"

# 2b. Planted Python module in $PWD / PYTHONPATH must NEVER execute (proves python3 -I)
HIJACK_DIR="$TMP_DIR/hijack-cwd"
mkdir -p "$HIJACK_DIR"
cat > "$HIJACK_DIR/hashlib.py" <<'PY'
raise RuntimeError("PLANTED_HASHLIB_EXECUTED")
PY
cat > "$HIJACK_DIR/json.py" <<'PY'
raise RuntimeError("PLANTED_JSON_EXECUTED")
PY
(
  cd "$HIJACK_DIR"
  PYTHONPATH="$HIJACK_DIR" bash "$ROOT/scripts/offline-install.sh" verify --bundle "$GOOD" --expected-manifest-sha256 "$GOOD_SHA" >/dev/null
)
pass "python3 -I ignores planted hashlib.py/json.py in PWD and PYTHONPATH"

# 2c. init-env writes mode 600 from verified staged copy and refuses overwriting an existing file
INIT_ENV_PATH="$TMP_DIR/target-env/.env.offline"
bash "$ROOT/scripts/offline-install.sh" init-env --bundle "$GOOD" --expected-manifest-sha256 "$GOOD_SHA" --out "$INIT_ENV_PATH" >/dev/null
[ -f "$INIT_ENV_PATH" ] || fail "init-env did not create target file"
expect_fail "init-env refuses overwriting existing env file" "already exists" \
  bash "$ROOT/scripts/offline-install.sh" init-env --bundle "$GOOD" --expected-manifest-sha256 "$GOOD_SHA" --out "$INIT_ENV_PATH"
pass "init-env writes verified template and refuses clobber"

# 3. Wrong-media / tamper refusals
expect_fail "refuses missing --expected-manifest-sha256" "expected-manifest-sha256 is required" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$GOOD"

expect_fail "refuses wrong independent approval hash" "manifest.json SHA-256 mismatch" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$GOOD" \
    --expected-manifest-sha256 "0000000000000000000000000000000000000000000000000000000000000000"

CORRUPT_TAR="$TMP_DIR/corrupt-tar"
SHA_CT="$(make_valid_bundle "$CORRUPT_TAR")"
printf 'tampered' >> "$CORRUPT_TAR/images/ninelives-1.2.18-linux-amd64.tar"
expect_fail "refuses corrupted image archive" "SHA-256 mismatch" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$CORRUPT_TAR" --expected-manifest-sha256 "$SHA_CT"

MOD_COMPOSE="$TMP_DIR/mod-compose"
SHA_MC="$(make_valid_bundle "$MOD_COMPOSE")"
printf '\n# tampered\n' >> "$MOD_COMPOSE/config/docker-compose.offline.yml"
expect_fail "refuses modified Compose file" "SHA-256 mismatch" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$MOD_COMPOSE" --expected-manifest-sha256 "$SHA_MC"

MISSING_FILE="$TMP_DIR/missing-file"
SHA_MF="$(make_valid_bundle "$MISSING_FILE")"
rm -f "$MISSING_FILE/sbom/image-1.2.18-linux-amd64.cdx.json"
expect_fail "refuses missing payload file" "Missing payload file" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$MISSING_FILE" --expected-manifest-sha256 "$SHA_MF"

SECRET_MEDIA="$TMP_DIR/secret-media"
SHA_SEC="$(make_valid_bundle "$SECRET_MEDIA")"
printf 'SECURITY_SESSION_ENCRYPTION_KEY_BASE64=leaked\n' > "$SECRET_MEDIA/.env"
expect_fail "refuses bundle containing .env secret file" "Refusing bundle containing secret or database" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$SECRET_MEDIA" --expected-manifest-sha256 "$SHA_SEC"

BACKUP_MEDIA="$TMP_DIR/backup-media"
SHA_BKP="$(make_valid_bundle "$BACKUP_MEDIA")"
printf 'sqlite-bytes' > "$BACKUP_MEDIA/ninelives.db"
expect_fail "refuses bundle containing .db backup file" "Refusing bundle containing secret or database" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$BACKUP_MEDIA" --expected-manifest-sha256 "$SHA_BKP"

ENV_REC="$TMP_DIR/env-recovery-media"
SHA_REC="$(make_valid_bundle "$ENV_REC")"
printf 'SECRET=1\n' > "$ENV_REC/.env.recovery"
expect_fail "refuses bundle containing .env.recovery file" "Refusing bundle containing secret or database" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$ENV_REC" --expected-manifest-sha256 "$SHA_REC"

SYMLINK_MEDIA="$TMP_DIR/symlink-media"
SHA_SYM="$(make_valid_bundle "$SYMLINK_MEDIA")"
ln -s /etc/hosts "$SYMLINK_MEDIA/config/extra-link"
expect_fail "refuses symlink inside transfer bundle" "Refusing symlink" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$SYMLINK_MEDIA" --expected-manifest-sha256 "$SHA_SYM"

EXTRA_FILE="$TMP_DIR/extra-file-media"
SHA_EXTRA="$(make_valid_bundle "$EXTRA_FILE")"
printf 'services: {}\n' > "$EXTRA_FILE/config/docker-compose.override.yml"
expect_fail "refuses unexpected unverified file in bundle" "Unexpected unverified file" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$EXTRA_FILE" --expected-manifest-sha256 "$SHA_EXTRA"

# 4. Command safety guards (using unreachable DOCKER_HOST so zero live containers are touched)
DEAD_DOCKER="unix://${TMP_DIR}/nonexistent-docker.sock"

TAMPER_LEDGER="$TMP_DIR/tamper-ledger"
SHA_LEDGER="$(make_valid_bundle "$TAMPER_LEDGER")"
printf '# tampered\n' >> "$TAMPER_LEDGER/tools/verify-ledger.py"
expect_fail "verify-ledger fails cleanly when Docker daemon is unreachable" "Docker daemon is not reachable" \
  env DOCKER_HOST="$DEAD_DOCKER" bash "$ROOT/scripts/offline-install.sh" verify-ledger --project nl-test --bundle "$TAMPER_LEDGER" --expected-manifest-sha256 "$SHA_LEDGER"

expect_fail "decommission refuses missing --project" "--project <name> is required" \
  env DOCKER_HOST="$DEAD_DOCKER" bash "$ROOT/scripts/offline-install.sh" decommission --remove-volumes

expect_fail "decommission fails non-zero when Docker daemon is unreachable" "Docker daemon is not reachable" \
  env DOCKER_HOST="$DEAD_DOCKER" bash "$ROOT/scripts/offline-install.sh" decommission --project nl-test --confirm-project nl-test --remove-volumes

# Backup no-clobber & project-guard checks (using dummy docker shims so zero live containers are touched)
SHIM_BIN="$TMP_DIR/shim-bin"
mkdir -p "$SHIM_BIN"
cat > "$SHIM_BIN/docker" <<'SH'
#!/usr/bin/env bash
case "$1" in
  info) exit 0 ;;
  ps|network|volume) echo ""; exit 0 ;;
  *) exit 1 ;;
esac
SH
chmod 755 "$SHIM_BIN/docker"

SHIM_OTHER="$TMP_DIR/shim-other"
mkdir -p "$SHIM_OTHER"
cat > "$SHIM_OTHER/docker" <<'SH'
#!/usr/bin/env bash
case "$1" in
  info) exit 0 ;;
  ps) echo "deadbeef1234"; exit 0 ;;
  network|volume) echo ""; exit 0 ;;
  inspect)
    echo '[{"Id":"deadbeef1234","Name":"/other-app-postgres-1","Config":{"Image":"postgres:16","Labels":{"com.docker.compose.project":"other-app","com.docker.compose.service":"postgres"}}}]'
    exit 0
    ;;
  *) exit 1 ;;
esac
SH
chmod 755 "$SHIM_OTHER/docker"

SHIM_NL="$TMP_DIR/shim-nl"
mkdir -p "$SHIM_NL"
cat > "$SHIM_NL/docker" <<'SH'
#!/usr/bin/env bash
case "$1" in
  info) exit 0 ;;
  ps) echo "cafe12345678"; exit 0 ;;
  network|volume) echo ""; exit 0 ;;
  inspect)
    echo '[{"Id":"cafe12345678","Name":"/nl-live-ninelives-api-1","Config":{"Image":"ninelives-offline:1.2.18","Labels":{"com.docker.compose.project":"nl-live","com.docker.compose.service":"ninelives-api","ninelives.offline.managed":"true"}}}]'
    exit 0
    ;;
  *) exit 1 ;;
esac
SH
chmod 755 "$SHIM_NL/docker"

expect_fail "decommission refuses non-NineLives Compose project" "is not a NineLives offline container" \
  env PATH="$SHIM_OTHER:$PATH" bash "$ROOT/scripts/offline-install.sh" decommission --project other-app --confirm-project other-app --remove-volumes

expect_fail "decommission refuses missing non-interactive --confirm-project" "requires --confirm-project" \
  env PATH="$SHIM_NL:$PATH" bash "$ROOT/scripts/offline-install.sh" decommission --project nl-live --remove-volumes </dev/null

expect_fail "decommission refuses mismatched --confirm-project" "does not match --project" \
  env PATH="$SHIM_NL:$PATH" bash "$ROOT/scripts/offline-install.sh" decommission --project nl-live --confirm-project wrong-name --remove-volumes

EXISTING_BKP="$TMP_DIR/existing.db"
printf 'precious-pre-upgrade-backup' > "$EXISTING_BKP"
expect_fail "backup refuses overwriting existing backup file" "already exists" \
  env PATH="$SHIM_BIN:$PATH" bash "$ROOT/scripts/offline-install.sh" backup --project nl-test --out "$EXISTING_BKP"

CLEAN_ENV="$TMP_DIR/clean.env"
printf 'SECURITY_SESSION_ENCRYPTION_KEY_BASE64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' > "$CLEAN_ENV"

expect_fail "upgrade refuses running without --backup-dir or --skip-backup" "requires --backup-dir" \
  env PATH="$SHIM_BIN:$PATH" bash "$ROOT/scripts/offline-install.sh" upgrade --bundle "$GOOD" --expected-manifest-sha256 "$GOOD_SHA" --env-file "$CLEAN_ENV" --project nl-test

expect_fail "upgrade refuses mistyped/non-existent project" "No existing NineLives offline installation" \
  env PATH="$SHIM_BIN:$PATH" bash "$ROOT/scripts/offline-install.sh" upgrade --bundle "$GOOD" --expected-manifest-sha256 "$GOOD_SHA" --env-file "$CLEAN_ENV" --project nl-typo --skip-backup

expect_fail "restore refuses missing --expected-backup-sha256" "expected-backup-sha256 .* is required" \
  env PATH="$SHIM_BIN:$PATH" bash "$ROOT/scripts/offline-install.sh" restore --bundle "$GOOD" --expected-manifest-sha256 "$GOOD_SHA" --env-file "$CLEAN_ENV" --backup "$EXISTING_BKP" --project nl-rec

expect_fail "verify-ledger refuses missing --expected-manifest-sha256" "expected-manifest-sha256 is required" \
  env PATH="$SHIM_BIN:$PATH" bash "$ROOT/scripts/offline-install.sh" verify-ledger --project nl-test --bundle "$TAMPER_LEDGER"

expect_fail "verify-ledger refuses tampered verify-ledger.py before execution" "SHA-256 mismatch" \
  env PATH="$SHIM_BIN:$PATH" bash "$ROOT/scripts/offline-install.sh" verify-ledger --project nl-test --bundle "$TAMPER_LEDGER" --expected-manifest-sha256 "$SHA_LEDGER"

ENV_INSIDE="$TMP_DIR/env-inside-bundle"
SHA_IN="$(make_valid_bundle "$ENV_INSIDE")"
expect_fail "install refuses --env-file inside transfer bundle" "Refusing --env-file inside transfer bundle" \
  env PATH="$SHIM_BIN:$PATH" bash "$ROOT/scripts/offline-install.sh" install --bundle "$ENV_INSIDE" --expected-manifest-sha256 "$SHA_IN" --env-file "$ENV_INSIDE/config/.env.offline.example"

UNPINNED="$TMP_DIR/unpinned"
make_valid_bundle "$UNPINNED" >/dev/null
python3 -I - "$UNPINNED" <<'PY'
import json, os, sys
d = sys.argv[1]
mpath = os.path.join(d, "manifest.json")
with open(mpath, "r", encoding="utf-8") as f:
    m = json.load(f)
m["imageConfigDigest"] = "1.2.18"
with open(mpath, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
PY
UNPINNED_SHA="$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$UNPINNED/manifest.json")"
expect_fail "refuses unpinned imageConfigDigest in manifest.json" "missing or unpinned" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$UNPINNED" --expected-manifest-sha256 "$UNPINNED_SHA"

# 5. Validate offline Compose configuration, hardening invariants, and managed labels
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  NINELIVES_OFFLINE_IMAGE="ninelives-offline:1.2.18" \
  SECURITY_SESSION_ENCRYPTION_KEY_BASE64="ci-validation-only" \
    docker compose -f "$ROOT/deploy/offline/docker-compose.offline.yml" config --format json > "$TMP_DIR/offline-compose.json"
  jq -e '
    (.services | keys == ["ninelives-api"])
    and (.services["ninelives-api"].pull_policy == "never")
    and (.services["ninelives-api"].read_only == true)
    and (.services["ninelives-api"].cap_drop == ["ALL"])
    and (.services["ninelives-api"].security_opt | index("no-new-privileges:true") != null)
    and (.services["ninelives-api"].labels["ninelives.offline.managed"] == "true")
    and (.services["ninelives-api"].mem_limit != null)
    and (.services["ninelives-api"].pids_limit != null)
    and ([.services["ninelives-api"].ports[].host_ip] | length == 1 and all(. == "127.0.0.1"))
    and (.services["ninelives-api"].environment.Security__EnableDevBootstrapAuth == "false")
    and (.services["ninelives-api"].environment.Security__RequireAuthForMetrics == "true")
    and (.services["ninelives-api"].environment.Saml2__RequireMappedRole == "true")
    and (.services["ninelives-api"].environment.Kasm__DryRunMode == "true")
    and (.services["ninelives-api"].environment.Cyberbro__Enabled == "false")
    and (.services["ninelives-api"].environment.Sentinel__Enabled == "false")
    and (.services["ninelives-api"].environment.Defender__Enabled == "false")
    and (.services["ninelives-api"].environment.Defender__AllowEmailRemoval == "false")
    and (.networks.offline_net.driver == "bridge")
    and (.networks.offline_net.labels["ninelives.offline.managed"] == "true")
    and (.volumes.ninelives_offline_data.labels["ninelives.offline.managed"] == "true")
  ' "$TMP_DIR/offline-compose.json" >/dev/null || fail "offline Compose security invariants failed"
  pass "offline Compose configuration, hardening invariants, and managed labels"
fi

echo "PASS: offline kit regression checks passed."

#!/usr/bin/env bash
# Fast, zero-network regression suite for the offline installation kit.
# Proves:
#   1. offline-pack.sh refuses floating tags (missing/unpinned --index-digest).
#   2. offline-install.sh verify accepts an intact approved bundle.
#   3. offline-install.sh verify refuses wrong/tampered media (wrong approval hash,
#      corrupted tar, modified Compose file, missing payload, secret .env or .db
#      on transfer media, unpinned digest in manifest.json).
#   4. deploy/offline/docker-compose.offline.yml enforces all disconnected hardening
#      invariants (pull_policy=never, read_only, cap_drop=ALL, loopback-only port,
#      dedicated bridge network, dev-bootstrap off, SAML role mapping on, external integrations off).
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
  grep -qiE "$pattern" <<<"$out" || fail "$name: unexpected error output: $out"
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
  printf '{"schemaVersion":1,"signed":false}\n' > "$dir/build-record.json"
  cp "$ROOT/deploy/offline/docker-compose.offline.yml" "$dir/config/docker-compose.offline.yml"
  cp "$ROOT/deploy/offline/.env.offline.example" "$dir/config/.env.offline.example"
  cp "$ROOT/scripts/offline-install.sh" "$dir/tools/offline-install.sh"
  cp "$ROOT/scripts/verify-ledger.py" "$dir/tools/verify-ledger.py"

  python3 - "$dir" <<'PY'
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
    "schemaVersion": 1,
    "product": "NineLives",
    "version": "1.2.18",
    "tag": "v1.2.18",
    "sourceCommit": "b188ede18dcebdfb34246462b39fb1055572adf2",
    "platform": "linux/amd64",
    "indexDigest": "sha256:" + "a" * 64,
    "childManifestDigest": "sha256:" + "b" * 64,
    "imageId": "sha256:" + "c" * 64,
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

VALID="$TMP_DIR/valid"
MANIFEST_SHA="$(make_valid_bundle "$VALID")"

bash "$ROOT/scripts/offline-install.sh" verify --bundle "$VALID" --expected-manifest-sha256 "$MANIFEST_SHA" >/dev/null
pass "offline-install verify accepts valid approved bundle"

# 3. Wrong / tampered media checks
expect_fail "refuses missing --expected-manifest-sha256" "expected-manifest-sha256 is required" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$VALID"

WRONG_SHA="0000000000000000000000000000000000000000000000000000000000000000"
expect_fail "refuses wrong independent approval hash" "manifest.json SHA-256 mismatch" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$VALID" --expected-manifest-sha256 "$WRONG_SHA"

TAMPER_TAR="$TMP_DIR/tamper-tar"
SHA_TAR="$(make_valid_bundle "$TAMPER_TAR")"
printf 'corrupted' >> "$TAMPER_TAR/images/ninelives-1.2.18-linux-amd64.tar"
expect_fail "refuses corrupted image archive" "SHA-256 mismatch" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$TAMPER_TAR" --expected-manifest-sha256 "$SHA_TAR"

TAMPER_CFG="$TMP_DIR/tamper-cfg"
SHA_CFG="$(make_valid_bundle "$TAMPER_CFG")"
printf '\n# tampered\n' >> "$TAMPER_CFG/config/docker-compose.offline.yml"
expect_fail "refuses modified Compose file" "SHA-256 mismatch" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$TAMPER_CFG" --expected-manifest-sha256 "$SHA_CFG"

MISSING_FILE="$TMP_DIR/missing-file"
SHA_MISS="$(make_valid_bundle "$MISSING_FILE")"
rm "$MISSING_FILE/tools/verify-ledger.py"
expect_fail "refuses missing payload file" "Missing payload file" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$MISSING_FILE" --expected-manifest-sha256 "$SHA_MISS"

SECRET_MEDIA="$TMP_DIR/secret-media"
SHA_SEC="$(make_valid_bundle "$SECRET_MEDIA")"
printf 'SECURITY_SESSION_ENCRYPTION_KEY_BASE64=leaked\n' > "$SECRET_MEDIA/.env"
expect_fail "refuses bundle containing .env secret file" "Refusing bundle containing secret" \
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

TAMPER_LEDGER="$TMP_DIR/tamper-ledger"
SHA_LEDGER="$(make_valid_bundle "$TAMPER_LEDGER")"
printf '# tampered\n' >> "$TAMPER_LEDGER/tools/verify-ledger.py"
expect_fail "verify-ledger refuses missing --expected-manifest-sha256" "expected-manifest-sha256 is required" \
  bash "$ROOT/scripts/offline-install.sh" verify-ledger --project nl-test --bundle "$TAMPER_LEDGER"
expect_fail "verify-ledger refuses tampered verify-ledger.py before execution" "SHA-256 mismatch" \
  bash "$ROOT/scripts/offline-install.sh" verify-ledger --project nl-test --bundle "$TAMPER_LEDGER" --expected-manifest-sha256 "$SHA_LEDGER"

ENV_INSIDE="$TMP_DIR/env-inside-bundle"
SHA_IN="$(make_valid_bundle "$ENV_INSIDE")"
expect_fail "install refuses --env-file inside transfer bundle" "Refusing --env-file inside transfer bundle" \
  bash "$ROOT/scripts/offline-install.sh" install --bundle "$ENV_INSIDE" --expected-manifest-sha256 "$SHA_IN" --env-file "$ENV_INSIDE/config/.env.offline.example"

UNPINNED="$TMP_DIR/unpinned"
make_valid_bundle "$UNPINNED" >/dev/null
python3 - "$UNPINNED" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]
mpath = os.path.join(d, "manifest.json")
with open(mpath, "r", encoding="utf-8") as f:
    m = json.load(f)
m["indexDigest"] = "1.2.18"
with open(mpath, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
PY
UNPINNED_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$UNPINNED/manifest.json")"
expect_fail "refuses unpinned indexDigest in manifest.json" "missing or unpinned" \
  bash "$ROOT/scripts/offline-install.sh" verify --bundle "$UNPINNED" --expected-manifest-sha256 "$UNPINNED_SHA"

# 4. Validate offline Compose configuration and security invariants (if docker compose is available)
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
  ' "$TMP_DIR/offline-compose.json" >/dev/null || fail "offline Compose security invariants failed"
  pass "offline Compose configuration and security invariants"
fi

echo "PASS: offline kit regression checks passed."

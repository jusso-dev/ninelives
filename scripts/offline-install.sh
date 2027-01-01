#!/usr/bin/env bash
# Disconnected-target operator script for NineLives offline installation, upgrade,
# backup, restore, rollback, ledger verification, and decommission.
#
# Never pulls or builds container images (`--pull never`, `pull_policy: never`).
# Always verifies SHA256SUMS, manifest.json integrity, and an independently supplied
# `--expected-manifest-sha256` before loading or running any artefact from transfer media.
#
# Usage:
#   scripts/offline-install.sh verify        --bundle <dir> --expected-manifest-sha256 <hex>
#   scripts/offline-install.sh load          --bundle <dir> --expected-manifest-sha256 <hex>
#   scripts/offline-install.sh install       --bundle <dir> --expected-manifest-sha256 <hex> --env-file <path> [--project ninelives-offline]
#   scripts/offline-install.sh backup        --project <name> --out <backup.db>
#   scripts/offline-install.sh upgrade       --bundle <dir> --expected-manifest-sha256 <hex> --env-file <path> [--project ninelives-offline] [--backup-dir <dir>]
#   scripts/offline-install.sh restore       --bundle <dir> --expected-manifest-sha256 <hex> --env-file <path> --backup <backup.db> [--expected-backup-sha256 <hex>] [--project ninelives-offline]
#   scripts/offline-install.sh rollback      --bundle <dir> --expected-manifest-sha256 <hex> --env-file <path> --backup <backup.db> [--expected-backup-sha256 <hex>] [--project ninelives-offline]
#   scripts/offline-install.sh verify-ledger --project <name> --bundle <dir> --expected-manifest-sha256 <hex> [--out-dir <dir>]
#   scripts/offline-install.sh decommission  --project <name> [--remove-volumes] [--remove-images]
set -euo pipefail

CMD="${1:-}"
if [ "$CMD" = "-h" ] || [ "$CMD" = "--help" ]; then
  sed -n '2,20p' "$0"
  exit 0
fi
[ -n "$CMD" ] || { echo "Usage: $0 <verify|load|install|backup|upgrade|restore|rollback|verify-ledger|decommission> [options]" >&2; exit 2; }
shift

BUNDLE=""
EXPECTED_MANIFEST_SHA=""
ENV_FILE=""
PROJECT="ninelives-offline"
BACKUP_PATH=""
EXPECTED_BACKUP_SHA=""
BACKUP_DIR=""
OUT_PATH=""
OUT_DIR=""
REMOVE_VOLUMES="false"
REMOVE_IMAGES="false"

die() { echo "ERROR: $*" >&2; exit 1; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || die "Required command '$1' is not installed."; }

sha256_of() {
  python3 - "$1" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as fh:
    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
        h.update(chunk)
print(h.hexdigest())
PY
}

refuse_if_inside_bundle() {
  local label="$1" target="$2"
  [ -n "$BUNDLE" ] && [ -n "$target" ] || return 0
  python3 - "$BUNDLE" "$target" "$label" <<'PY'
import os, sys
bundle_real = os.path.realpath(sys.argv[1])
target_real = os.path.realpath(sys.argv[2])
label = sys.argv[3]
try:
    common = os.path.commonpath([bundle_real, target_real])
except ValueError:
    common = ""
if common == bundle_real:
    raise SystemExit(f"ERROR: Refusing {label} inside transfer bundle '{bundle_real}'. Keep secrets and backups off transfer media.")
PY
}

while [ $# -gt 0 ]; do
  case "$1" in
    --bundle) [ $# -ge 2 ] || die "$1 requires a value."; BUNDLE="$2"; shift 2 ;;
    --expected-manifest-sha256) [ $# -ge 2 ] || die "$1 requires a value."; EXPECTED_MANIFEST_SHA="$2"; shift 2 ;;
    --env-file) [ $# -ge 2 ] || die "$1 requires a value."; ENV_FILE="$2"; shift 2 ;;
    --project) [ $# -ge 2 ] || die "$1 requires a value."; PROJECT="$2"; shift 2 ;;
    --backup) [ $# -ge 2 ] || die "$1 requires a value."; BACKUP_PATH="$2"; shift 2 ;;
    --expected-backup-sha256) [ $# -ge 2 ] || die "$1 requires a value."; EXPECTED_BACKUP_SHA="$2"; shift 2 ;;
    --backup-dir) [ $# -ge 2 ] || die "$1 requires a value."; BACKUP_DIR="$2"; shift 2 ;;
    --out) [ $# -ge 2 ] || die "$1 requires a value."; OUT_PATH="$2"; shift 2 ;;
    --out-dir) [ $# -ge 2 ] || die "$1 requires a value."; OUT_DIR="$2"; shift 2 ;;
    --remove-volumes) REMOVE_VOLUMES="true"; shift ;;
    --remove-images) REMOVE_IMAGES="true"; shift ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "Invalid --project '$PROJECT' (expected lowercase letters, digits, '-' or '_')."

verify_bundle() {
  need_cmd python3
  [ -n "$BUNDLE" ] || die "--bundle is required."
  [ -d "$BUNDLE" ] || die "Bundle directory '$BUNDLE' does not exist."
  [ ! -L "$BUNDLE" ] || die "Refusing symlink bundle directory '$BUNDLE'."
  [ -n "$EXPECTED_MANIFEST_SHA" ] || die "--expected-manifest-sha256 is required (obtain it out-of-band from independent approval; do not trust SHA256SUMS on the same media alone)."
  [[ "$EXPECTED_MANIFEST_SHA" =~ ^[0-9a-f]{64}$ ]] || die "--expected-manifest-sha256 must be 64 lowercase hex characters."

  python3 - "$BUNDLE" "$EXPECTED_MANIFEST_SHA" <<'PY'
import hashlib, json, os, re, sys

bundle, expected_manifest_sha = sys.argv[1:3]
bundle_real = os.path.realpath(bundle)
manifest_path = os.path.join(bundle, "manifest.json")
sums_path = os.path.join(bundle, "SHA256SUMS")

if os.path.islink(manifest_path) or not os.path.isfile(manifest_path):
    raise SystemExit("ERROR: Bundle is missing regular file manifest.json.")
if os.path.islink(sums_path) or not os.path.isfile(sums_path):
    raise SystemExit("ERROR: Bundle is missing regular file SHA256SUMS.")

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

actual_manifest_sha = sha256_file(manifest_path)
if actual_manifest_sha != expected_manifest_sha:
    raise SystemExit(
        f"ERROR: manifest.json SHA-256 mismatch (expected {expected_manifest_sha}, got {actual_manifest_sha}). "
        "Wrong or modified transfer media; refusing import."
    )

# Walk bundle without following symlinks: reject symlinks, secrets/backups, and collect exact disk inventory.
disk_files = set()
secret_suffixes = (".db", ".db-wal", ".db-shm", ".db.part", ".sqlite", ".sqlite3", ".key", ".pem", ".p12", ".pfx")
for root_dir, dirs, files in os.walk(bundle, followlinks=False):
    for d in list(dirs):
        full_d = os.path.join(root_dir, d)
        if os.path.islink(full_d):
            rel = os.path.relpath(full_d, bundle)
            raise SystemExit(f"ERROR: Refusing symlink directory '{rel}' inside transfer bundle.")
    for name in files:
        full_f = os.path.join(root_dir, name)
        rel = os.path.relpath(full_f, bundle).replace(os.sep, "/")
        if os.path.islink(full_f):
            raise SystemExit(f"ERROR: Refusing symlink file '{rel}' inside transfer bundle.")
        lower = name.lower()
        if (
            lower == ".env"
            or (lower.startswith(".env.") and lower != ".env.offline.example")
            or lower.endswith(secret_suffixes)
            or ".before-restore-" in lower
        ):
            raise SystemExit(f"ERROR: Refusing bundle containing secret or database file '{rel}'. Keep secrets and backups off transfer media.")
        disk_files.add(rel)

with open(manifest_path, "r", encoding="utf-8") as fh:
    manifest = json.load(fh)

hex64 = re.compile(r"^sha256:[0-9a-f]{64}$")
for field in ("indexDigest", "childManifestDigest", "imageId"):
    val = manifest.get(field, "")
    if not isinstance(val, str) or not hex64.match(val):
        raise SystemExit(f"ERROR: manifest.json has missing or unpinned '{field}': {val!r}.")

for req_field in ("version", "loadedTag", "imageArchive", "composeFile", "buildRecord"):
    if not isinstance(manifest.get(req_field), str) or not manifest.get(req_field):
        raise SystemExit(f"ERROR: manifest.json is missing required field '{req_field}'.")

if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$", manifest["version"]):
    raise SystemExit(f"ERROR: manifest.json has invalid version {manifest['version']!r}.")
if not re.match(r"^ninelives-offline:[0-9A-Za-z._-]+$", manifest["loadedTag"]):
    raise SystemExit(f"ERROR: manifest.json has invalid loadedTag {manifest['loadedTag']!r}.")

files_map = manifest.get("files")
if not isinstance(files_map, dict) or not files_map:
    raise SystemExit("ERROR: manifest.json has no payload 'files' hash map.")

# Verify every SHA256SUMS line matches disk, is contained inside bundle, and has no duplicates.
sums_entries = {}
with open(sums_path, "r", encoding="utf-8") as fh:
    for lineno, raw in enumerate(fh, 1):
        line = raw.rstrip("\r\n")
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or not re.match(r"^[0-9a-f]{64}$", parts[0]):
            raise SystemExit(f"ERROR: Malformed SHA256SUMS entry at line {lineno}.")
        digest, rel = parts
        segs = rel.split("/")
        if os.path.isabs(rel) or "\\" in rel or any(s in ("", ".", "..") for s in segs):
            raise SystemExit(f"ERROR: Unsafe path '{rel}' in SHA256SUMS.")
        if rel in sums_entries:
            raise SystemExit(f"ERROR: Duplicate path '{rel}' in SHA256SUMS.")
        full = os.path.join(bundle, rel)
        if os.path.islink(full) or not os.path.isfile(full):
            raise SystemExit(f"ERROR: Missing payload file listed in SHA256SUMS: {rel}")
        if os.path.commonpath([bundle_real, os.path.realpath(full)]) != bundle_real:
            raise SystemExit(f"ERROR: Path '{rel}' escapes bundle root.")
        actual = sha256_file(full)
        if actual != digest:
            raise SystemExit(f"ERROR: SHA-256 mismatch for '{rel}' (expected {digest}, got {actual}).")
        sums_entries[rel] = digest

if sums_entries.get("manifest.json") != expected_manifest_sha:
    raise SystemExit("ERROR: SHA256SUMS does not record the approved manifest.json SHA-256.")

expected_sums_keys = set(files_map.keys()) | {"manifest.json"}
if set(sums_entries.keys()) != expected_sums_keys:
    extra = sorted(set(sums_entries.keys()) - expected_sums_keys)
    missing = sorted(expected_sums_keys - set(sums_entries.keys()))
    raise SystemExit(f"ERROR: SHA256SUMS entries disagree with manifest.json (extra={extra}, missing={missing}).")

for rel, expected in files_map.items():
    if sums_entries[rel] != expected:
        raise SystemExit(f"ERROR: manifest.json hash for '{rel}' disagrees with SHA256SUMS.")

allowed_disk = expected_sums_keys | {"SHA256SUMS", "APPROVAL.template.md"}
unexpected = sorted(disk_files - allowed_disk)
if unexpected:
    raise SystemExit(f"ERROR: Unexpected unverified file(s) present in transfer bundle: {', '.join(unexpected)}")

for key in ("imageArchive", "composeFile", "buildRecord"):
    rel = manifest[key]
    if rel not in files_map:
        raise SystemExit(f"ERROR: Required bundle asset '{rel}' ({key}) is not covered by manifest.json files.")

for required_tool in ("tools/offline-install.sh", "tools/verify-ledger.py"):
    if required_tool not in files_map:
        raise SystemExit(f"ERROR: Required bundle tool '{required_tool}' is not covered by manifest.json files.")

print(f"ok   verified offline bundle NineLives {manifest['version']} ({manifest['platform']}, {len(files_map)} files)")
PY
}

manifest_field() {
  python3 - "$BUNDLE/manifest.json" "$1" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    print(json.load(fh)[sys.argv[2]])
PY
}

load_bundle() {
  need_cmd docker
  verify_bundle
  local tar_rel expected_id loaded_tag actual_id
  tar_rel="$(manifest_field imageArchive)"
  expected_id="$(manifest_field imageId)"
  loaded_tag="$(manifest_field loadedTag)"

  echo "==> Loading offline image archive $tar_rel (no network pull)"
  docker load -i "$BUNDLE/$tar_rel" >/dev/null
  actual_id="$(docker image inspect "$loaded_tag" --format '{{.Id}}' 2>/dev/null || true)"
  [ "$actual_id" = "$expected_id" ] || die "Loaded image ID mismatch for '$loaded_tag' (expected $expected_id, got ${actual_id:-missing})."
  echo "ok   loaded $loaded_tag ($actual_id)"
}

check_env_file() {
  [ -n "$ENV_FILE" ] || die "--env-file is required (target-local secrets file; never on transfer media)."
  [ -f "$ENV_FILE" ] || die "Environment file '$ENV_FILE' does not exist."
  refuse_if_inside_bundle "--env-file" "$ENV_FILE"
  if grep -q "REPLACE_WITH_" "$ENV_FILE"; then
    die "Environment file '$ENV_FILE' still contains REPLACE_WITH_ placeholder values."
  fi
}

compose_cmd() {
  local compose_rel loaded_tag
  compose_rel="$(manifest_field composeFile)"
  loaded_tag="$(manifest_field loadedTag)"
  NINELIVES_OFFLINE_IMAGE="$loaded_tag" \
    docker compose -p "$PROJECT" -f "$BUNDLE/$compose_rel" --env-file "$ENV_FILE" "$@"
}

api_container_id() {
  local mode="${1:-any}"
  if [ "$mode" = "running" ]; then
    docker ps -q \
      --filter "label=com.docker.compose.project=$PROJECT" \
      --filter "label=com.docker.compose.service=ninelives-api" \
      --filter "label=com.docker.compose.oneoff=False" \
      --filter "status=running" | head -n 1
  else
    docker ps -aq \
      --filter "label=com.docker.compose.project=$PROJECT" \
      --filter "label=com.docker.compose.service=ninelives-api" \
      --filter "label=com.docker.compose.oneoff=False" | head -n 1
  fi
}

wait_ready() {
  need_cmd curl
  local expected_ver="$1" cid port url health_json actual_ver ready_code
  cid="$(api_container_id running)"
  [ -n "$cid" ] || cid="$(api_container_id any)"
  [ -n "$cid" ] || die "Could not find running ninelives-api container for project '$PROJECT'."
  port="$(docker port "$cid" 8080/tcp 2>/dev/null | head -n 1 | awk -F: '{print $NF}' || true)"
  if [ -z "$port" ]; then
    docker ps -a --filter "id=$cid" >&2 || true
    docker logs --tail 40 "$cid" >&2 || true
    die "Could not determine mapped loopback port for container '$cid'."
  fi
  url="http://127.0.0.1:${port}"

  for _ in $(seq 1 60); do
    if health_json="$(curl -sf --max-time 5 "$url/healthz" 2>/dev/null)"; then
      ready_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$url/readyz" || true)"
      if [ "$ready_code" = "200" ]; then
        actual_ver="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("version",""))' "$health_json")"
        [ "$actual_ver" = "$expected_ver" ] || die "/healthz reported version '$actual_ver', expected '$expected_ver'."
        echo "ok   $url healthy and ready (version $actual_ver)"
        return 0
      fi
    fi
    sleep 1
  done
  docker logs --tail 40 "$cid" >&2 || true
  die "Container '$cid' did not become ready at $url within 60s."
}

run_backup() {
  need_cmd docker
  [ -n "$OUT_PATH" ] || die "--out <backup.db> is required."
  refuse_if_inside_bundle "backup output" "$OUT_PATH"
  local cid part_path result=0
  cid="$(api_container_id running)"
  [ -n "$cid" ] || die "No running ninelives-api container found for project '$PROJECT'."
  umask 077
  mkdir -p "$(dirname "$OUT_PATH")"
  part_path="${OUT_PATH}.part"
  docker exec "$cid" /app/NineLives.Api --backup - > "$part_path" || result=$?
  case "$result" in
    0)
      mv "$part_path" "$OUT_PATH"
      sha256_of "$OUT_PATH" > "${OUT_PATH}.sha256"
      echo "ok   backup written to $OUT_PATH (sha256 $(cat "${OUT_PATH}.sha256"))"
      ;;
    2)
      local tampered
      tampered="${OUT_PATH}.changed-ledger.$(date -u +%Y%m%d-%H%M%S)"
      mv "$part_path" "$tampered"
      die "Backup finished with exit 2 (audit chain integrity failure); preserved at $tampered."
      ;;
    *)
      rm -f "$part_path"
      die "Live backup failed with exit $result."
      ;;
  esac
}

verify_backup_file() {
  [ -n "$BACKUP_PATH" ] || die "--backup <backup.db> is required."
  [ -f "$BACKUP_PATH" ] || die "Backup file '$BACKUP_PATH' does not exist."
  refuse_if_inside_bundle "--backup" "$BACKUP_PATH"
  if [ -n "$EXPECTED_BACKUP_SHA" ]; then
    [[ "$EXPECTED_BACKUP_SHA" =~ ^[0-9a-f]{64}$ ]] || die "--expected-backup-sha256 must be 64 lowercase hex characters."
    local actual
    actual="$(sha256_of "$BACKUP_PATH")"
    [ "$actual" = "$EXPECTED_BACKUP_SHA" ] || die "Backup SHA-256 mismatch (expected $EXPECTED_BACKUP_SHA, got $actual)."
    echo "ok   backup SHA-256 verified ($actual)"
  else
    echo "WARNING: --expected-backup-sha256 was not supplied; skipping backup checksum verification." >&2
  fi
}

case "$CMD" in
  verify)
    verify_bundle
    ;;
  load)
    load_bundle
    ;;
  install)
    verify_bundle
    check_env_file
    load_bundle
    ver="$(manifest_field version)"
    echo "==> Starting disconnected NineLives $ver (project $PROJECT, pull_policy=never)"
    compose_cmd up -d --no-build --pull never
    wait_ready "$ver"
    ;;
  backup)
    run_backup
    ;;
  upgrade)
    verify_bundle
    check_env_file
    if [ -n "$BACKUP_DIR" ]; then
      refuse_if_inside_bundle "--backup-dir" "$BACKUP_DIR"
      OUT_PATH="${BACKUP_DIR}/pre-upgrade-$(date -u +%Y%m%d-%H%M%S).db"
      run_backup
    fi
    load_bundle
    ver="$(manifest_field version)"
    echo "==> Upgrading disconnected NineLives to $ver (project $PROJECT, pull_policy=never)"
    compose_cmd up -d --no-build --pull never
    wait_ready "$ver"
    echo "NOTE: Hard-refresh open browser tabs after upgrading."
    ;;
  restore|rollback)
    verify_bundle
    check_env_file
    verify_backup_file
    load_bundle
    ver="$(manifest_field version)"
    echo "==> Stopping running API before $CMD"
    compose_cmd stop ninelives-api >/dev/null 2>&1 || true
    echo "==> Restoring verified backup with NineLives $ver (--pull never)"
    if ! compose_cmd run --rm -T --no-deps --pull never ninelives-api --restore - < "$BACKUP_PATH"; then
      die "Restore failed; the previous database was not replaced. Restart the prior service with its original bundle and env file if needed."
    fi
    echo "==> Starting NineLives $ver (project $PROJECT, pull_policy=never)"
    compose_cmd up -d --no-build --pull never
    wait_ready "$ver"
    if [ "$CMD" = "rollback" ]; then
      echo "NOTE: Any cases, notes, or audit entries created after the backup were preserved in /data/ninelives.db.before-restore-* and are no longer in the live database. Hard-refresh open browser tabs."
    fi
    ;;
  verify-ledger)
    need_cmd docker
    need_cmd python3
    verify_bundle
    [ -f "$BUNDLE/tools/verify-ledger.py" ] || die "Missing $BUNDLE/tools/verify-ledger.py."
    cid="$(api_container_id any)"
    [ -n "$cid" ] || die "No ninelives-api container found for project '$PROJECT'."
    tmp_dir="${OUT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/nl-offline-ledger-XXXXXX")}"
    if [ -n "$OUT_DIR" ]; then
      refuse_if_inside_bundle "--out-dir" "$OUT_DIR"
    fi
    umask 077
    mkdir -p "$tmp_dir"
    ledger_rc=0
    if docker cp -q "$cid:/data/audit.jsonl" "$tmp_dir/audit.jsonl"; then
      python3 "$BUNDLE/tools/verify-ledger.py" "$tmp_dir/audit.jsonl" || ledger_rc=$?
    else
      ledger_rc=1
    fi
    if [ -z "$OUT_DIR" ]; then
      rm -rf "$tmp_dir"
    fi
    exit "$ledger_rc"
    ;;
  decommission)
    need_cmd docker
    echo "==> Decommissioning disconnected NineLives project '$PROJECT'"
    cids=()
    proj_img_ids=()
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      cids+=("$line")
      img_id="$(docker inspect --format '{{.Image}}' "$line" 2>/dev/null || true)"
      if [ -n "$img_id" ]; then
        proj_img_ids+=("$img_id")
      fi
    done < <(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" || true)

    if [ "${#cids[@]}" -gt 0 ]; then
      docker rm -f "${cids[@]}" >/dev/null
    fi

    nets=()
    while IFS= read -r line; do
      [ -n "$line" ] && nets+=("$line")
    done < <(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT" || true)
    if [ "${#nets[@]}" -gt 0 ]; then
      docker network rm "${nets[@]}" >/dev/null 2>&1 || true
    fi

    if [ "$REMOVE_VOLUMES" = "true" ]; then
      vols=()
      while IFS= read -r line; do
        [ -n "$line" ] && vols+=("$line")
      done < <(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" || true)
      if [ "${#vols[@]}" -gt 0 ]; then
        docker volume rm "${vols[@]}" >/dev/null
      fi
    fi

    if [ "$REMOVE_IMAGES" = "true" ] && [ "${#proj_img_ids[@]}" -gt 0 ]; then
      # Only remove images previously used by this project that are no longer referenced by any container.
      in_use_imgs=()
      while IFS= read -r cid_rem; do
        [ -n "$cid_rem" ] || continue
        rem_img="$(docker inspect --format '{{.Image}}' "$cid_rem" 2>/dev/null || true)"
        [ -n "$rem_img" ] && in_use_imgs+=("$rem_img")
      done < <(docker ps -aq || true)

      unique_proj_imgs=()
      for img_id in "${proj_img_ids[@]}"; do
        seen="false"
        for existing in "${unique_proj_imgs[@]+"${unique_proj_imgs[@]}"}"; do
          [ "$existing" = "$img_id" ] && seen="true"
        done
        [ "$seen" = "false" ] && unique_proj_imgs+=("$img_id")
      done

      for img_id in "${unique_proj_imgs[@]}"; do
        still_used="false"
        for used in "${in_use_imgs[@]+"${in_use_imgs[@]}"}"; do
          [ "$used" = "$img_id" ] && still_used="true"
        done
        if [ "$still_used" = "true" ]; then
          echo "NOTE: Keeping image $img_id because another container still references it."
        else
          # Remove ninelives-offline:* tags pointing to this image ID cleanly (no -f).
          while IFS= read -r tag_ref; do
            [ -n "$tag_ref" ] && docker image rm "$tag_ref" >/dev/null 2>&1 || true
          done < <(docker images --no-trunc --format '{{.ID}} {{.Repository}}:{{.Tag}}' | awk -v id="$img_id" '$1 == id && $2 ~ /^ninelives-offline:/ { print $2 }')
        fi
      done
    fi
    echo "ok   containers and networks removed (remove_volumes=$REMOVE_VOLUMES, remove_images=$REMOVE_IMAGES)"
    echo "Disposal reminder: separately sanitise or destroy target .env secrets, off-host backups, exported reports/CSVs, and transfer media per agency retention policy."
    ;;
  *)
    die "Unknown subcommand '$CMD'."
    ;;
esac

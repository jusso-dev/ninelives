#!/usr/bin/env bash
# Disconnected-target operator script for NineLives offline installation, upgrade,
# backup, restore, rollback, ledger verification, and decommission.
#
# Never pulls or builds container images (`--pull never`, `pull_policy: never`).
# Always copies transfer-media files to a private local staging directory first,
# verifies SHA256SUMS, manifest.json integrity, and an independently supplied
# `--expected-manifest-sha256` on that local copy using isolated Python (`python3 -I`),
# and reads every artefact exclusively from the verified local copy.
#
# Usage:
#   scripts/offline-install.sh verify        --bundle <dir> --expected-manifest-sha256 <hex>
#   scripts/offline-install.sh init-env      --bundle <dir> --expected-manifest-sha256 <hex> --out <env-file>
#   scripts/offline-install.sh load          --bundle <dir> --expected-manifest-sha256 <hex>
#   scripts/offline-install.sh install       --bundle <dir> --expected-manifest-sha256 <hex> --env-file <path> [--project ninelives-offline]
#   scripts/offline-install.sh backup        --project <name> --out <backup.db>
#   scripts/offline-install.sh upgrade       --bundle <dir> --expected-manifest-sha256 <hex> --env-file <path> --project <name> (--backup-dir <dir> | --skip-backup)
#   scripts/offline-install.sh restore       --bundle <dir> --expected-manifest-sha256 <hex> --env-file <path> --backup <backup.db> (--expected-backup-sha256 <hex> | --allow-unverified-backup) [--project ninelives-offline]
#   scripts/offline-install.sh rollback      --bundle <dir> --expected-manifest-sha256 <hex> --env-file <path> --backup <backup.db> (--expected-backup-sha256 <hex> | --allow-unverified-backup) --project <name>
#   scripts/offline-install.sh verify-ledger --project <name> --bundle <dir> --expected-manifest-sha256 <hex> [--out-dir <dir>]
#   scripts/offline-install.sh decommission  --project <name> [--confirm-project <name>] [--remove-volumes] [--remove-images]
set -euo pipefail

CMD="${1:-}"
if [ "$CMD" = "-h" ] || [ "$CMD" = "--help" ]; then
  sed -n '2,22p' "$0"
  exit 0
fi
[ -n "$CMD" ] || { echo "Usage: $0 <verify|init-env|load|install|backup|upgrade|restore|rollback|verify-ledger|decommission> [options]" >&2; exit 2; }
shift

BUNDLE=""
EXPECTED_MANIFEST_SHA=""
ENV_FILE=""
PROJECT="ninelives-offline"
PROJECT_EXPLICIT="false"
CONFIRM_PROJECT=""
BACKUP_PATH=""
EXPECTED_BACKUP_SHA=""
ALLOW_UNVERIFIED_BACKUP="false"
BACKUP_DIR=""
SKIP_BACKUP="false"
OUT_PATH=""
OUT_DIR=""
REMOVE_VOLUMES="false"
REMOVE_IMAGES="false"

STAGED_BUNDLE=""
cleanup() {
  if [ -n "$STAGED_BUNDLE" ] && [ -d "$STAGED_BUNDLE" ]; then
    rm -rf "$STAGED_BUNDLE"
  fi
}
trap cleanup EXIT

die() { echo "ERROR: $*" >&2; exit 1; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || die "Required command '$1' is not installed."; }

sha256_of() {
  python3 -I - "$1" <<'PY'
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
  python3 -I - "$BUNDLE" "$target" "$label" <<'PY'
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

require_docker_daemon() {
  need_cmd docker
  docker info >/dev/null 2>&1 || die "Docker daemon is not reachable; aborting '$CMD'."
}

while [ $# -gt 0 ]; do
  case "$1" in
    --bundle) [ $# -ge 2 ] || die "$1 requires a value."; BUNDLE="$2"; shift 2 ;;
    --expected-manifest-sha256) [ $# -ge 2 ] || die "$1 requires a value."; EXPECTED_MANIFEST_SHA="$2"; shift 2 ;;
    --env-file) [ $# -ge 2 ] || die "$1 requires a value."; ENV_FILE="$2"; shift 2 ;;
    --project) [ $# -ge 2 ] || die "$1 requires a value."; PROJECT="$2"; PROJECT_EXPLICIT="true"; shift 2 ;;
    --confirm-project) [ $# -ge 2 ] || die "$1 requires a value."; CONFIRM_PROJECT="$2"; shift 2 ;;
    --backup) [ $# -ge 2 ] || die "$1 requires a value."; BACKUP_PATH="$2"; shift 2 ;;
    --expected-backup-sha256) [ $# -ge 2 ] || die "$1 requires a value."; EXPECTED_BACKUP_SHA="$2"; shift 2 ;;
    --allow-unverified-backup) ALLOW_UNVERIFIED_BACKUP="true"; shift ;;
    --backup-dir) [ $# -ge 2 ] || die "$1 requires a value."; BACKUP_DIR="$2"; shift 2 ;;
    --skip-backup) SKIP_BACKUP="true"; shift ;;
    --out) [ $# -ge 2 ] || die "$1 requires a value."; OUT_PATH="$2"; shift 2 ;;
    --out-dir) [ $# -ge 2 ] || die "$1 requires a value."; OUT_DIR="$2"; shift 2 ;;
    --remove-volumes) REMOVE_VOLUMES="true"; shift ;;
    --remove-images) REMOVE_IMAGES="true"; shift ;;
    -h|--help)
      sed -n '2,22p' "$0"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "Invalid --project '$PROJECT' (expected lowercase letters, digits, '-' or '_')."

# Copy transfer media once to a private local staging directory (rejecting symlinks,
# special files, and secret/backup filenames during copy), then verify all digests
# strictly against that local copy so transfer media is never read a second time.
stage_and_verify_bundle() {
  if [ -n "$STAGED_BUNDLE" ] && [ -d "$STAGED_BUNDLE" ]; then
    return 0
  fi
  need_cmd python3
  [ -n "$BUNDLE" ] || die "--bundle is required."
  [ -d "$BUNDLE" ] || die "Bundle directory '$BUNDLE' does not exist."
  [ ! -L "$BUNDLE" ] || die "Refusing symlink bundle directory '$BUNDLE'."
  [ -n "$EXPECTED_MANIFEST_SHA" ] || die "--expected-manifest-sha256 is required (obtain it out-of-band from independent approval; do not trust SHA256SUMS on the same media alone)."
  [[ "$EXPECTED_MANIFEST_SHA" =~ ^[0-9a-f]{64}$ ]] || die "--expected-manifest-sha256 must be 64 lowercase hex characters."

  local stage_parent="${NINELIVES_STAGE_DIR:-${TMPDIR:-/tmp}}"
  umask 077
  STAGED_BUNDLE="$(mktemp -d "${stage_parent%/}/nl-offline-stage-XXXXXX")"

  python3 -I - "$BUNDLE" "$STAGED_BUNDLE" "$EXPECTED_MANIFEST_SHA" <<'PY'
import hashlib, json, os, re, stat, sys

src_bundle, dst_bundle, expected_manifest_sha = sys.argv[1:4]
dst_real = os.path.realpath(dst_bundle)
secret_suffixes = (".db", ".db-wal", ".db-shm", ".db.part", ".sqlite", ".sqlite3", ".key", ".pem", ".p12", ".pfx")

# Phase A: Safely copy regular files only from src_bundle -> dst_bundle (no symlinks, no special files, no secrets/DBs).
disk_files = set()
for root_dir, dirs, files in os.walk(src_bundle, followlinks=False):
    rel_dir = os.path.relpath(root_dir, src_bundle)
    if rel_dir != ".":
        os.makedirs(os.path.join(dst_bundle, rel_dir), mode=0o700, exist_ok=True)
    for d in list(dirs):
        full_d = os.path.join(root_dir, d)
        st = os.lstat(full_d)
        if stat.S_ISLNK(st.st_mode):
            rel = os.path.relpath(full_d, src_bundle).replace(os.sep, "/")
            raise SystemExit(f"ERROR: Refusing symlink directory '{rel}' inside transfer bundle.")
        if not stat.S_ISDIR(st.st_mode):
            rel = os.path.relpath(full_d, src_bundle).replace(os.sep, "/")
            raise SystemExit(f"ERROR: Refusing non-directory '{rel}' inside transfer bundle.")
    for name in files:
        full_f = os.path.join(root_dir, name)
        rel = os.path.relpath(full_f, src_bundle).replace(os.sep, "/")
        st = os.lstat(full_f)
        if stat.S_ISLNK(st.st_mode):
            raise SystemExit(f"ERROR: Refusing symlink file '{rel}' inside transfer bundle.")
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"ERROR: Refusing non-regular file '{rel}' inside transfer bundle.")
        lower = name.lower()
        if (
            lower == ".env"
            or (lower.startswith(".env.") and lower != ".env.offline.example")
            or lower.endswith(secret_suffixes)
            or ".before-restore-" in lower
        ):
            raise SystemExit(f"ERROR: Refusing bundle containing secret or database file '{rel}'. Keep secrets and backups off transfer media.")
        dst_f = os.path.join(dst_bundle, rel)
        os.makedirs(os.path.dirname(dst_f), mode=0o700, exist_ok=True)
        # Open without following symlinks when O_NOFOLLOW is available.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd_in = os.open(full_f, flags)
        fd_owned = True
        try:
            st_in = os.fstat(fd_in)
            if not stat.S_ISREG(st_in.st_mode):
                raise SystemExit(f"ERROR: Refusing non-regular file '{rel}' inside transfer bundle.")
            fin = os.fdopen(fd_in, "rb")
            fd_owned = False
            with fin, open(dst_f, "wb") as fout:
                while True:
                    chunk = fin.read(1024 * 1024)
                    if not chunk:
                        break
                    fout.write(chunk)
        finally:
            if fd_owned:
                os.close(fd_in)
        disk_files.add(rel)

# Phase B: Verify EVERYTHING solely against the private local staged copy (dst_bundle).
manifest_path = os.path.join(dst_bundle, "manifest.json")
sums_path = os.path.join(dst_bundle, "SHA256SUMS")

if not os.path.isfile(manifest_path):
    raise SystemExit("ERROR: Bundle is missing regular file manifest.json.")
if not os.path.isfile(sums_path):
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

with open(manifest_path, "r", encoding="utf-8") as fh:
    manifest = json.load(fh)

hex64 = re.compile(r"^sha256:[0-9a-f]{64}$")
for field in ("indexDigest", "childManifestDigest", "imageConfigDigest"):
    val = manifest.get(field, "")
    if not isinstance(val, str) or not hex64.match(val):
        raise SystemExit(f"ERROR: manifest.json has missing or unpinned '{field}': {val!r}.")

layers = manifest.get("imageRootFsLayers")
if not isinstance(layers, list) or not layers or not all(isinstance(x, str) and hex64.match(x) for x in layers):
    raise SystemExit("ERROR: manifest.json has missing or invalid 'imageRootFsLayers'.")

for req_field in ("version", "platform", "loadedTag", "imageArchive", "composeFile", "envTemplate", "buildRecord"):
    if not isinstance(manifest.get(req_field), str) or not manifest.get(req_field):
        raise SystemExit(f"ERROR: manifest.json is missing required field '{req_field}'.")

if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$", manifest["version"]):
    raise SystemExit(f"ERROR: manifest.json has invalid version {manifest['version']!r}.")
if not re.match(r"^[a-z0-9]+/[a-z0-9]+$", manifest["platform"]):
    raise SystemExit(f"ERROR: manifest.json has invalid platform {manifest['platform']!r}.")
if not re.match(r"^ninelives-offline:[0-9A-Za-z._-]+$", manifest["loadedTag"]):
    raise SystemExit(f"ERROR: manifest.json has invalid loadedTag {manifest['loadedTag']!r}.")

files_map = manifest.get("files")
if not isinstance(files_map, dict) or not files_map:
    raise SystemExit("ERROR: manifest.json has no payload 'files' hash map.")

# Verify every SHA256SUMS line matches the staged copy, is contained inside dst_bundle, and has no duplicates.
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
        full = os.path.join(dst_bundle, rel)
        if not os.path.isfile(full):
            raise SystemExit(f"ERROR: Missing payload file listed in SHA256SUMS: {rel}")
        if os.path.commonpath([dst_real, os.path.realpath(full)]) != dst_real:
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

for key in ("imageArchive", "composeFile", "envTemplate", "buildRecord"):
    rel = manifest[key]
    if rel not in files_map:
        raise SystemExit(f"ERROR: Required bundle asset '{rel}' ({key}) is not covered by manifest.json files.")

for required_tool in ("tools/offline-install.sh", "tools/verify-ledger.py"):
    if required_tool not in files_map:
        raise SystemExit(f"ERROR: Required bundle tool '{required_tool}' is not covered by manifest.json files.")

print(f"ok   verified local staged copy of NineLives {manifest['version']} ({manifest['platform']}, {len(files_map)} files)")
PY
}

manifest_field() {
  python3 -I - "$STAGED_BUNDLE/manifest.json" "$1" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    val = json.load(fh)[sys.argv[2]]
if isinstance(val, (list, dict)):
    print(json.dumps(val))
else:
    print(val)
PY
}

load_bundle() {
  require_docker_daemon
  stage_and_verify_bundle
  local tar_rel expected_cfg expected_layers expected_platform loaded_tag inspect_json actual_cfg
  tar_rel="$(manifest_field imageArchive)"
  expected_cfg="$(manifest_field imageConfigDigest)"
  expected_layers="$(manifest_field imageRootFsLayers)"
  expected_platform="$(manifest_field platform)"
  loaded_tag="$(manifest_field loadedTag)"

  # Verify the staged tar archive's internal config digest & RepoTags before invoking docker load.
  python3 -I - "$STAGED_BUNDLE/$tar_rel" "$expected_cfg" "$expected_layers" "$loaded_tag" <<'PY'
import hashlib, json, sys, tarfile
tar_path, expected_cfg, expected_layers_raw, expected_tag = sys.argv[1:5]
expected_layers = json.loads(expected_layers_raw)
with tarfile.open(tar_path, "r:*") as tf:
    entries = json.loads(tf.extractfile("manifest.json").read())
    if not isinstance(entries, list) or len(entries) != 1:
        raise SystemExit("ERROR: Image archive manifest.json must contain exactly one image entry.")
    entry = entries[0]
    if (entry.get("RepoTags") or []) != [expected_tag]:
        raise SystemExit(f"ERROR: Image archive RepoTags {entry.get('RepoTags')!r} != {[expected_tag]!r}.")
    cfg_bytes = tf.extractfile(entry["Config"]).read()
actual_cfg = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
if actual_cfg != expected_cfg:
    raise SystemExit(f"ERROR: Image archive config digest {actual_cfg} != expected {expected_cfg}.")
diff_ids = json.loads(cfg_bytes).get("rootfs", {}).get("diff_ids") or []
if diff_ids != expected_layers:
    raise SystemExit("ERROR: Image archive rootfs.diff_ids do not match manifest imageRootFsLayers.")
PY

  echo "==> Loading offline image archive $tar_rel from verified local copy (no network pull)"
  docker load -i "$STAGED_BUNDLE/$tar_rel" >/dev/null

  # Verify loaded image across BOTH classic graphdriver and containerd image stores by
  # checking platform, RootFS.Layers, and exact OCI image config digest.
  inspect_json="$(docker image inspect "$loaded_tag")"
  local is_containerd_store
  is_containerd_store="$(python3 -I - "$inspect_json" "$expected_cfg" "$expected_layers" "$expected_platform" "$loaded_tag" <<'PY'
import json, sys
arr = json.loads(sys.argv[1])
expected_cfg, expected_layers_raw, expected_platform, tag = sys.argv[2:6]
expected_layers = json.loads(expected_layers_raw)
if not isinstance(arr, list) or not arr:
    raise SystemExit(f"ERROR: Loaded image '{tag}' not found in Docker.")
img = arr[0]
actual_platform = f"{img.get('Os', '')}/{img.get('Architecture', '')}"
if actual_platform != expected_platform:
    raise SystemExit(f"ERROR: Loaded image platform '{actual_platform}' != expected '{expected_platform}'.")
actual_layers = (img.get("RootFS") or {}).get("Layers") or []
if actual_layers != expected_layers:
    raise SystemExit(f"ERROR: Loaded image RootFS.Layers do not match expected manifest layers.")
if img.get("Descriptor") is None:
    # Classic graphdriver: .Id IS the exact OCI image config digest.
    actual_id = img.get("Id", "")
    if actual_id != expected_cfg:
        raise SystemExit(f"ERROR: Loaded image config digest '{actual_id}' != expected '{expected_cfg}'.")
    print("false")
else:
    # Containerd image store: .Id is an OCI manifest/index digest; verify exact config blob via docker save.
    print("true")
PY
)"
  if [ "$is_containerd_store" = "true" ]; then
    actual_cfg="$(docker save "$loaded_tag" | python3 -I -c '
import hashlib, json, sys, tarfile
expected_cfg = sys.argv[1]
manifest = None
config_blobs = {}
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as tf:
    for member in tf:
        mname = member.name.lstrip("./")
        if mname == "manifest.json":
            manifest = json.loads(tf.extractfile(member).read())
        elif (mname.startswith("blobs/sha256/") or mname.endswith(".json")) and member.size < 2_000_000:
            data = tf.extractfile(member).read()
            config_blobs[mname] = "sha256:" + hashlib.sha256(data).hexdigest()
if not isinstance(manifest, list) or len(manifest) != 1:
    raise SystemExit("ERROR: Could not read manifest.json from loaded image export.")
cfg_name = manifest[0].get("Config", "").lstrip("./")
actual = config_blobs.get(cfg_name, "")
if actual != expected_cfg:
    raise SystemExit(f"ERROR: Loaded image config digest {actual!r} != expected {expected_cfg!r}.")
print(actual)
' "$expected_cfg")"
  else
    actual_cfg="$expected_cfg"
  fi
  echo "ok   loaded $loaded_tag (verified OCI config digest $actual_cfg, platform $expected_platform)"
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
    docker compose -p "$PROJECT" -f "$STAGED_BUNDLE/$compose_rel" --env-file "$ENV_FILE" "$@"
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

# Inspect every Docker container, network, and volume labeled with com.docker.compose.project=$PROJECT.
# Refuses if zero resources exist (when require_exists=true) or if ANY resource does not belong to NineLives offline.
verify_ninelives_project() {
  local require_exists="${1:-true}"
  require_docker_daemon

  local raw_cids raw_nets raw_vols cids=() nets=() vols=()
  raw_cids="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")"
  raw_nets="$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT")"
  raw_vols="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")"

  while IFS= read -r line; do [ -n "$line" ] && cids+=("$line"); done <<< "$raw_cids"
  while IFS= read -r line; do [ -n "$line" ] && nets+=("$line"); done <<< "$raw_nets"
  while IFS= read -r line; do [ -n "$line" ] && vols+=("$line"); done <<< "$raw_vols"

  if [ "${#cids[@]}" -eq 0 ] && [ "${#nets[@]}" -eq 0 ] && [ "${#vols[@]}" -eq 0 ]; then
    if [ "$require_exists" = "true" ]; then
      die "No existing NineLives offline installation found for project '$PROJECT'."
    fi
    return 0
  fi

  local c_inspect="[]" n_inspect="[]" v_inspect="[]"
  if [ "${#cids[@]}" -gt 0 ]; then
    c_inspect="$(docker inspect "${cids[@]}")"
  fi
  if [ "${#nets[@]}" -gt 0 ]; then
    n_inspect="$(docker network inspect "${nets[@]}")"
  fi
  if [ "${#vols[@]}" -gt 0 ]; then
    v_inspect="$(docker volume inspect "${vols[@]}")"
  fi

  python3 -I - "$PROJECT" "$c_inspect" "$n_inspect" "$v_inspect" <<'PY'
import json, sys

project = sys.argv[1]
containers = json.loads(sys.argv[2])
networks = json.loads(sys.argv[3])
volumes = json.loads(sys.argv[4])

for c in containers:
    name = c.get("Name", c.get("Id", ""))
    labels = (c.get("Config") or {}).get("Labels") or {}
    svc = labels.get("com.docker.compose.service", "")
    managed = labels.get("ninelives.offline.managed", "")
    image_ref = (c.get("Config") or {}).get("Image", "")
    if svc != "ninelives-api" or (managed != "true" and not image_ref.startswith("ninelives-offline:")):
        raise SystemExit(
            f"ERROR: Refusing operation on project '{project}': container '{name}' "
            f"(service={svc!r}, image={image_ref!r}) is not a NineLives offline container."
        )

for n in networks:
    name = n.get("Name", n.get("Id", ""))
    labels = n.get("Labels") or {}
    managed = labels.get("ninelives.offline.managed", "")
    if managed != "true" and name != f"{project}_offline_net":
        raise SystemExit(
            f"ERROR: Refusing operation on project '{project}': network '{name}' is not a NineLives offline network."
        )

for v in volumes:
    name = v.get("Name", "")
    labels = v.get("Labels") or {}
    managed = labels.get("ninelives.offline.managed", "")
    if managed != "true" and name != f"{project}_ninelives_offline_data":
        raise SystemExit(
            f"ERROR: Refusing operation on project '{project}': volume '{name}' is not a NineLives offline volume."
        )
PY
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
        actual_ver="$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1]).get("version",""))' "$health_json")"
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
  require_docker_daemon
  [ -n "$OUT_PATH" ] || die "--out <backup.db> is required."
  refuse_if_inside_bundle "backup output" "$OUT_PATH"
  [ ! -e "$OUT_PATH" ] || die "Backup file '$OUT_PATH' already exists; choose a new filename so earlier backups are not overwritten."
  [ ! -e "${OUT_PATH}.sha256" ] || die "Checksum file '${OUT_PATH}.sha256' already exists; choose a new filename."
  local part_path="${OUT_PATH}.part"
  [ ! -e "$part_path" ] || die "Partial backup file '$part_path' already exists; remove or inspect it first."

  verify_ninelives_project true
  local cid result=0
  cid="$(api_container_id running)"
  [ -n "$cid" ] || die "No running ninelives-api container found for project '$PROJECT'."
  umask 077
  mkdir -p "$(dirname "$OUT_PATH")"
  docker exec "$cid" /app/NineLives.Api --backup - > "$part_path" || result=$?
  case "$result" in
    0)
      # Atomic no-clobber link so a concurrent process cannot overwrite an existing backup.
      if ! ln "$part_path" "$OUT_PATH" 2>/dev/null; then
        rm -f "$part_path"
        die "Backup file '$OUT_PATH' appeared concurrently; refused to overwrite it."
      fi
      rm -f "$part_path"
      local bkp_sha
      bkp_sha="$(sha256_of "$OUT_PATH")"
      ( set -o noclobber; printf '%s\n' "$bkp_sha" > "${OUT_PATH}.sha256" )
      echo "ok   backup written to $OUT_PATH (sha256 $bkp_sha)"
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
  if [ -n "$EXPECTED_BACKUP_SHA" ] && [ "$ALLOW_UNVERIFIED_BACKUP" = "true" ]; then
    die "Pass either --expected-backup-sha256 or --allow-unverified-backup, not both."
  fi
  if [ -n "$EXPECTED_BACKUP_SHA" ]; then
    [[ "$EXPECTED_BACKUP_SHA" =~ ^[0-9a-f]{64}$ ]] || die "--expected-backup-sha256 must be 64 lowercase hex characters."
    local actual
    actual="$(sha256_of "$BACKUP_PATH")"
    [ "$actual" = "$EXPECTED_BACKUP_SHA" ] || die "Backup SHA-256 mismatch (expected $EXPECTED_BACKUP_SHA, got $actual)."
    echo "ok   backup SHA-256 verified ($actual)"
  elif [ "$ALLOW_UNVERIFIED_BACKUP" = "true" ]; then
    echo "WARNING: Proceeding with UNVERIFIED backup because --allow-unverified-backup was passed explicitly." >&2
  else
    die "--expected-backup-sha256 <64-hex> is required for $CMD (or pass --allow-unverified-backup explicitly if no checksum exists)."
  fi
}

case "$CMD" in
  verify)
    stage_and_verify_bundle
    ;;
  init-env)
    [ -n "$OUT_PATH" ] || die "--out <env-file> is required for init-env."
    refuse_if_inside_bundle "--out" "$OUT_PATH"
    [ ! -e "$OUT_PATH" ] || die "Target env file '$OUT_PATH' already exists; refusing to overwrite."
    stage_and_verify_bundle
    env_rel="$(manifest_field envTemplate)"
    umask 077
    mkdir -p "$(dirname "$OUT_PATH")"
    cp "$STAGED_BUNDLE/$env_rel" "$OUT_PATH"
    chmod 600 "$OUT_PATH"
    echo "ok   wrote verified template to $OUT_PATH (mode 600)"
    ;;
  load)
    load_bundle
    ;;
  install)
    require_docker_daemon
    stage_and_verify_bundle
    check_env_file
    verify_ninelives_project false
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
    require_docker_daemon
    if [ -n "$BACKUP_DIR" ] && [ "$SKIP_BACKUP" = "true" ]; then
      die "Pass either --backup-dir or --skip-backup, not both."
    fi
    if [ -z "$BACKUP_DIR" ] && [ "$SKIP_BACKUP" != "true" ]; then
      die "upgrade requires --backup-dir <dir> (or explicit --skip-backup if you just took a verified backup)."
    fi
    stage_and_verify_bundle
    check_env_file
    verify_ninelives_project true
    if [ -n "$BACKUP_DIR" ]; then
      refuse_if_inside_bundle "--backup-dir" "$BACKUP_DIR"
      OUT_PATH="${BACKUP_DIR%/}/pre-upgrade-${PROJECT}-$(date -u +%Y%m%d-%H%M%S)-$$.db"
      run_backup
    else
      echo "WARNING: Proceeding with upgrade without taking a pre-upgrade backup (--skip-backup)." >&2
    fi
    load_bundle
    ver="$(manifest_field version)"
    echo "==> Upgrading disconnected NineLives to $ver (project $PROJECT, pull_policy=never)"
    compose_cmd up -d --no-build --pull never
    wait_ready "$ver"
    echo "NOTE: Hard-refresh open browser tabs after upgrading."
    ;;
  restore|rollback)
    require_docker_daemon
    if [ "$CMD" = "rollback" ]; then
      [ "$PROJECT_EXPLICIT" = "true" ] || die "--project <name> is required for rollback."
      verify_ninelives_project true
    else
      verify_ninelives_project false
    fi
    stage_and_verify_bundle
    check_env_file
    verify_backup_file
    load_bundle
    ver="$(manifest_field version)"
    echo "==> Stopping running API before $CMD"
    compose_cmd stop ninelives-api >/dev/null 2>&1 || true
    if [ "$ALLOW_UNVERIFIED_BACKUP" = "true" ]; then
      echo "==> Restoring UNVERIFIED backup (--allow-unverified-backup) with NineLives $ver (--pull never)"
    else
      echo "==> Restoring verified backup with NineLives $ver (--pull never)"
    fi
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
    require_docker_daemon
    need_cmd python3
    stage_and_verify_bundle
    verify_ninelives_project true
    [ -f "$STAGED_BUNDLE/tools/verify-ledger.py" ] || die "Missing verified tools/verify-ledger.py."
    cid="$(api_container_id any)"
    [ -n "$cid" ] || die "No ninelives-api container found for project '$PROJECT'."
    if [ -n "$OUT_DIR" ]; then
      refuse_if_inside_bundle "--out-dir" "$OUT_DIR"
      umask 077
      mkdir -p "$OUT_DIR"
      tmp_dir="$OUT_DIR"
    else
      umask 077
      tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/nl-offline-ledger-XXXXXX")"
    fi
    ledger_rc=0
    ledger_out=""
    if docker cp -q "$cid:/data/audit.jsonl" "$tmp_dir/audit.jsonl"; then
      ledger_out="$(python3 -I "$STAGED_BUNDLE/tools/verify-ledger.py" "$tmp_dir/audit.jsonl" 2>&1)" || ledger_rc=$?
      printf '%s\n' "$ledger_out"
      if [ "$ledger_rc" -eq 0 ]; then
        first_seq="$(python3 -I - "$tmp_dir/audit.jsonl" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            print(json.loads(line).get("sequenceId", 0))
            raise SystemExit(0)
print(0)
PY
)"
        if [ "${first_seq:-0}" -gt 1 ]; then
          echo "NOTE: /data/audit.jsonl starts at sequence $first_seq (post-restore or rotated file); verify earlier entries via /api/v1/audit/verify or /data/audit.jsonl.before-restore-*."
        fi
      fi
    else
      ledger_rc=1
    fi
    if [ -z "$OUT_DIR" ]; then
      rm -rf "$tmp_dir"
    fi
    exit "$ledger_rc"
    ;;
  decommission)
    [ "$PROJECT_EXPLICIT" = "true" ] || die "--project <name> is required for decommission (refusing to target the default project implicitly)."
    require_docker_daemon
    verify_ninelives_project true

    # Require explicit typed confirmation matching the exact project name.
    if [ -n "$CONFIRM_PROJECT" ]; then
      [ "$CONFIRM_PROJECT" = "$PROJECT" ] || die "--confirm-project '$CONFIRM_PROJECT' does not match --project '$PROJECT'."
    elif [ -t 0 ]; then
      printf "Type the project name '%s' to confirm decommission (remove_volumes=%s, remove_images=%s): " "$PROJECT" "$REMOVE_VOLUMES" "$REMOVE_IMAGES" >&2
      IFS= read -r typed_confirm || typed_confirm=""
      [ "$typed_confirm" = "$PROJECT" ] || die "Confirmation did not match '$PROJECT'; aborting decommission."
    else
      die "Non-interactive decommission requires --confirm-project '$PROJECT'."
    fi

    echo "==> Decommissioning disconnected NineLives project '$PROJECT'"
    cids=()
    proj_img_ids=()
    proj_img_refs=()
    raw_cids="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")"
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      cids+=("$line")
      img_id="$(docker inspect --format '{{.Image}}' "$line")"
      img_ref="$(docker inspect --format '{{.Config.Image}}' "$line")"
      [ -n "$img_id" ] && proj_img_ids+=("$img_id")
      [[ "$img_ref" == ninelives-offline:* ]] && proj_img_refs+=("$img_ref")
    done <<< "$raw_cids"

    if [ "${#cids[@]}" -gt 0 ]; then
      docker rm -f "${cids[@]}" >/dev/null
    fi

    nets=()
    raw_nets="$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT")"
    while IFS= read -r line; do
      [ -n "$line" ] && nets+=("$line")
    done <<< "$raw_nets"
    if [ "${#nets[@]}" -gt 0 ]; then
      docker network rm "${nets[@]}" >/dev/null
    fi

    if [ "$REMOVE_VOLUMES" = "true" ]; then
      vols=()
      raw_vols="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")"
      while IFS= read -r line; do
        [ -n "$line" ] && vols+=("$line")
      done <<< "$raw_vols"
      if [ "${#vols[@]}" -gt 0 ]; then
        docker volume rm "${vols[@]}" >/dev/null
      fi
    fi

    if [ "$REMOVE_IMAGES" = "true" ] && { [ "${#proj_img_ids[@]}" -gt 0 ] || [ "${#proj_img_refs[@]}" -gt 0 ]; }; then
      # Only remove ninelives-offline:* tags previously attached to this project that no remaining container references.
      in_use_imgs=()
      in_use_refs=()
      raw_rem_cids="$(docker ps -aq)"
      while IFS= read -r cid_rem; do
        [ -n "$cid_rem" ] || continue
        rem_img="$(docker inspect --format '{{.Image}}' "$cid_rem")"
        rem_ref="$(docker inspect --format '{{.Config.Image}}' "$cid_rem")"
        [ -n "$rem_img" ] && in_use_imgs+=("$rem_img")
        [ -n "$rem_ref" ] && in_use_refs+=("$rem_ref")
      done <<< "$raw_rem_cids"

      all_offline_tags="$(docker images --no-trunc --format '{{.ID}} {{.Repository}}:{{.Tag}}')"
      tags_to_check=()
      while IFS= read -r row; do
        [ -n "$row" ] || continue
        row_id="${row%% *}"
        row_tag="${row#* }"
        [[ "$row_tag" == ninelives-offline:* ]] || continue
        matched="false"
        for pid in "${proj_img_ids[@]+"${proj_img_ids[@]}"}"; do
          [ "$row_id" = "$pid" ] && matched="true"
        done
        for pref in "${proj_img_refs[@]+"${proj_img_refs[@]}"}"; do
          [ "$row_tag" = "$pref" ] && matched="true"
        done
        if [ "$matched" = "true" ]; then
          tags_to_check+=("${row_id} ${row_tag}")
        fi
      done <<< "$all_offline_tags"

      for row in "${tags_to_check[@]+"${tags_to_check[@]}"}"; do
        row_id="${row%% *}"
        row_tag="${row#* }"
        still_used="false"
        for used in "${in_use_imgs[@]+"${in_use_imgs[@]}"}"; do
          [ "$used" = "$row_id" ] && still_used="true"
        done
        for used_ref in "${in_use_refs[@]+"${in_use_refs[@]}"}"; do
          [ "$used_ref" = "$row_tag" ] && still_used="true"
        done
        if [ "$still_used" = "true" ]; then
          echo "NOTE: Keeping image $row_tag ($row_id) because another container still references it."
        else
          docker image rm "$row_tag" >/dev/null
        fi
      done

      other_offline_imgs="$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^ninelives-offline:' || true)"
      if [ -n "$other_offline_imgs" ]; then
        echo "NOTE: Other ninelives-offline:* image(s) remain on this host (for example from an earlier upgrade, rollback, or co-located project): $(echo "$other_offline_imgs" | tr '\n' ' ')"
      fi
    fi

    # Post-removal verification: confirm all targeted resources for $PROJECT are actually gone.
    left_cids="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")"
    left_nets="$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT")"
    [ -z "$left_cids" ] || die "Decommission incomplete: container(s) still remain for project '$PROJECT': $left_cids"
    [ -z "$left_nets" ] || die "Decommission incomplete: network(s) still remain for project '$PROJECT': $left_nets"
    if [ "$REMOVE_VOLUMES" = "true" ]; then
      left_vols="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")"
      [ -z "$left_vols" ] || die "Decommission incomplete: volume(s) still remain for project '$PROJECT': $left_vols"
    fi

    echo "ok   verified removal for project '$PROJECT' (remove_volumes=$REMOVE_VOLUMES, remove_images=$REMOVE_IMAGES)"
    echo "Disposal reminder: separately sanitise or destroy target .env secrets, off-host backups, exported reports/CSVs, and transfer media per agency retention policy."
    ;;
  *)
    die "Unknown subcommand '$CMD'."
    ;;
esac

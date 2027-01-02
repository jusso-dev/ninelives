#!/usr/bin/env bash
# Connected-side preparation script for a NineLives disconnected / offline installation bundle.
#
# Re-verifies the published GHCR image attestation by exact OCI index digest, pulls the pinned
# platform manifest, saves the Docker archive, verifies the portable OCI image config digest
# and rootfs layer DiffIDs (identical across classic graphdriver and containerd image stores),
# scans the exact saved image with Syft (CycloneDX JSON), reconstructs the NuGet dependency
# inventory from the release git tag (explicitly marked as a local-SDK reconstruction), copies
# versioned non-secret configuration and target scripts, writes an unsigned build record, and
# generates SHA256SUMS plus an out-of-band approval sheet.
#
# Usage:
#   scripts/offline-pack.sh --version 1.2.18 --index-digest sha256:<64-hex> --out /path/to/bundle
#     [--platform linux/amd64] [--repo jusso-dev/ninelives] [--skip-nuget-sbom] [--allow-dirty-kit]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="jusso-dev/ninelives"
PLATFORM="linux/amd64"
VERSION=""
INDEX_DIGEST=""
OUT_DIR=""
SKIP_NUGET_SBOM="false"
ALLOW_DIRTY_KIT="false"

usage() {
  cat <<'EOF'
Usage: scripts/offline-pack.sh --version <X.Y.Z> --index-digest <sha256:hex> --out <dir> [options]

Options:
  --version <X.Y.Z>            Published NineLives release version (tag v<X.Y.Z>)
  --index-digest <sha256:...>  Published OCI index digest to verify and pack (required; floating tags refused)
  --out <dir>                  Output directory for the offline bundle (must not already exist or must be empty)
  --platform <os/arch>         Target platform to pull and save (default: linux/amd64)
  --repo <owner/repo>          GitHub repository for attestation verification (default: jusso-dev/ninelives)
  --skip-nuget-sbom            Skip local-SDK NuGet CycloneDX reconstruction (default: run reconstruction)
  --allow-dirty-kit            Allow packing kit files from a dirty working tree when the tag predates the kit
  -h, --help                   Show this help
EOF
}

die() { echo "ERROR: $*" >&2; exit 1; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || die "Required command '$1' is not installed."; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || die "$1 requires a value."; VERSION="$2"; shift 2 ;;
    --index-digest) [ $# -ge 2 ] || die "$1 requires a value."; INDEX_DIGEST="$2"; shift 2 ;;
    --out) [ $# -ge 2 ] || die "$1 requires a value."; OUT_DIR="$2"; shift 2 ;;
    --platform) [ $# -ge 2 ] || die "$1 requires a value."; PLATFORM="$2"; shift 2 ;;
    --repo) [ $# -ge 2 ] || die "$1 requires a value."; REPO="$2"; shift 2 ;;
    --skip-nuget-sbom) SKIP_NUGET_SBOM="true"; shift ;;
    --allow-dirty-kit) ALLOW_DIRTY_KIT="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[ -n "$VERSION" ] || die "--version is required."
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]] || die "Invalid --version '$VERSION'."
[ -n "$INDEX_DIGEST" ] || die "--index-digest is required (floating tags are refused)."
[[ "$INDEX_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Invalid --index-digest '$INDEX_DIGEST' (expected sha256:<64 lowercase hex>)."
[ -n "$OUT_DIR" ] || die "--out is required."
[[ "$PLATFORM" =~ ^[a-z0-9]+/[a-z0-9]+$ ]] || die "Invalid --platform '$PLATFORM' (expected os/arch, e.g. linux/amd64)."
[[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die "Invalid --repo '$REPO' (expected owner/repo)."

case "$PLATFORM" in
  linux/amd64) DOTNET_RID="linux-x64" ;;
  linux/arm64) DOTNET_RID="linux-arm64" ;;
  *)
    if [ "$SKIP_NUGET_SBOM" != "true" ]; then
      die "Unsupported --platform '$PLATFORM' for NuGet reconstruction (supported: linux/amd64, linux/arm64; or pass --skip-nuget-sbom)."
    fi
    DOTNET_RID=""
    ;;
esac

for cmd in gh docker syft jq python3 git; do
  need_cmd "$cmd"
done
if [ "$SKIP_NUGET_SBOM" != "true" ]; then
  need_cmd dotnet
fi

if [ -e "$OUT_DIR" ] && [ -n "$(ls -A "$OUT_DIR" 2>/dev/null)" ]; then
  die "Output directory '$OUT_DIR' already exists and is not empty."
fi

TAG="v${VERSION}"
TAG_COMMIT="$(git -C "$ROOT" rev-parse --verify "${TAG}^{commit}" 2>/dev/null || true)"
[ -n "$TAG_COMMIT" ] || die "Git tag '$TAG' was not found in repository '$ROOT'. Fetch tags first."

HEAD_COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
KIT_PATHS=(
  "deploy/offline/docker-compose.offline.yml"
  "deploy/offline/.env.offline.example"
  "scripts/offline-install.sh"
  "scripts/verify-ledger.py"
  "CHANGELOG.md"
)
KIT_FROM_TAG="true"
for p in "${KIT_PATHS[@]}"; do
  if ! git -C "$ROOT" cat-file -e "${TAG}:${p}" 2>/dev/null; then
    KIT_FROM_TAG="false"
    break
  fi
done

KIT_DIRTY="false"
if [ "$KIT_FROM_TAG" != "true" ]; then
  if [ -n "$(git -C "$ROOT" status --porcelain -- deploy/offline scripts/offline-install.sh scripts/offline-pack.sh)" ]; then
    KIT_DIRTY="true"
    if [ "$ALLOW_DIRTY_KIT" != "true" ]; then
      die "Tag '$TAG' predates the offline kit and kit files have uncommitted changes. Commit the kit first or pass --allow-dirty-kit explicitly."
    fi
  fi
fi

IMAGE_BASE="ghcr.io/${REPO}"
ARCH_SLUG="${PLATFORM//\//-}"
WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/nl-offline-pack-XXXXXX")"
cleanup() {
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

mkdir -p "$OUT_DIR"/{attestation,images,sbom,config,tools}
OUT_ABS="$(cd "$OUT_DIR" && pwd -P)"

echo "==> 1. Verifying GitHub SLSA attestation for ${IMAGE_BASE}@${INDEX_DIGEST}"
ATTEST_OUT="$OUT_ABS/attestation/gh-attestation-verify.json"
gh attestation verify "oci://${IMAGE_BASE}@${INDEX_DIGEST}" \
  --repo "$REPO" \
  --signer-workflow "${REPO}/.github/workflows/release.yml" \
  --format json > "$ATTEST_OUT"

python3 -I - "$ATTEST_OUT" "$TAG_COMMIT" "$TAG" "$INDEX_DIGEST" <<'PY'
import json, sys
attest_path, expected_commit, expected_tag, expected_digest = sys.argv[1:5]
with open(attest_path, "r", encoding="utf-8") as fh:
    records = json.load(fh)
if not isinstance(records, list) or not records:
    raise SystemExit("ERROR: gh attestation verify returned no attestation records.")
matched = False
expected_hex = expected_digest.split(":", 1)[1]
for rec in records:
    stmt = rec.get("verificationResult", {}).get("statement", {})
    subjects = stmt.get("subject", [])
    subj_ok = any(s.get("digest", {}).get("sha256") == expected_hex for s in subjects)
    ext = stmt.get("predicate", {}).get("buildDefinition", {}).get("externalParameters", {}).get("workflow", {})
    ref = ext.get("ref", "")
    resolved = stmt.get("predicate", {}).get("buildDefinition", {}).get("resolvedDependencies", [])
    commit_ok = any(d.get("digest", {}).get("gitCommit") == expected_commit for d in resolved)
    if subj_ok and ref == f"refs/tags/{expected_tag}" and commit_ok:
        matched = True
        break
if not matched:
    raise SystemExit(f"ERROR: Attestation did not match tag refs/tags/{expected_tag}, commit {expected_commit}, and digest {expected_digest}.")
print(f"ok   attestation verified for refs/tags/{expected_tag} ({expected_commit[:12]})")
PY

echo "==> 2. Inspecting OCI index, child manifest, config digest, and .NET base digests"
RAW_MANIFEST="$WORK_TMP/raw-index.json"
docker buildx imagetools inspect "${IMAGE_BASE}@${INDEX_DIGEST}" --raw > "$RAW_MANIFEST"
CHILD_DIGEST="$(python3 -I - "$RAW_MANIFEST" "$PLATFORM" <<'PY'
import json, sys
raw_path, platform = sys.argv[1:3]
os_name, arch_name = platform.split("/", 1)
with open(raw_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)
for m in doc.get("manifests", []):
    p = m.get("platform", {})
    if p.get("os") == os_name and p.get("architecture") == arch_name and p.get("os") != "unknown":
        print(m["digest"])
        raise SystemExit(0)
raise SystemExit(f"ERROR: Platform {platform} not found in OCI index manifest.")
PY
)"
[[ "$CHILD_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Could not extract valid child digest for $PLATFORM."

CHILD_RAW="$WORK_TMP/raw-child.json"
docker buildx imagetools inspect "${IMAGE_BASE}@${CHILD_DIGEST}" --raw > "$CHILD_RAW"
IMAGE_CONFIG_DIGEST="$(python3 -I - "$CHILD_RAW" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)
digest = doc.get("config", {}).get("digest", "")
if not isinstance(digest, str) or not digest.startswith("sha256:"):
    raise SystemExit(f"ERROR: Could not read OCI config.digest from child manifest: {digest!r}")
print(digest)
PY
)"
[[ "$IMAGE_CONFIG_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Could not extract valid OCI image config digest."
echo "ok   child manifest ($PLATFORM): $CHILD_DIGEST (config $IMAGE_CONFIG_DIGEST)"

PROV_JSON="$WORK_TMP/provenance.json"
docker buildx imagetools inspect "${IMAGE_BASE}@${INDEX_DIGEST}" --format '{{json .Provenance}}' > "$PROV_JSON" 2>/dev/null || echo "{}" > "$PROV_JSON"
BASE_INPUTS_JSON="$WORK_TMP/base-inputs.json"
python3 -I - "$PROV_JSON" "$PLATFORM" > "$BASE_INPUTS_JSON" <<'PY'
import json, sys
prov_path, platform = sys.argv[1:3]
try:
    with open(prov_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception:
    data = {}
slsa = None
if isinstance(data, dict):
    if "SLSA" in data:
        slsa = data["SLSA"]
    elif platform in data and isinstance(data[platform], dict):
        slsa = data[platform].get("SLSA")
    else:
        for v in data.values():
            if isinstance(v, dict) and "SLSA" in v:
                slsa = v["SLSA"]
                break
builder = ""
base_images = []
if isinstance(slsa, dict):
    run_details = slsa.get("runDetails", {})
    builder = run_details.get("metadata", {}).get("invocationId", "") or run_details.get("builder", {}).get("id", "")
    deps = slsa.get("buildDefinition", {}).get("resolvedDependencies", [])
    for d in deps:
        uri = d.get("uri", "")
        if "mcr.microsoft.com/dotnet/" in uri:
            base_images.append({"uri": uri, "digest": d.get("digest", {})})
print(json.dumps({"builder": builder, "baseImages": base_images}, indent=2))
PY

echo "==> 3. Pulling exact ${PLATFORM} image by digest and saving Docker archive"
PULLED_REF="${IMAGE_BASE}@${CHILD_DIGEST}"
docker pull --platform "$PLATFORM" "$PULLED_REF" >/dev/null
PACK_DOCKER_IMAGE_ID="$(docker image inspect "$PULLED_REF" --format '{{.Id}}')"
[[ "$PACK_DOCKER_IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Unexpected Docker image ID: '$PACK_DOCKER_IMAGE_ID'."
PULLED_PLATFORM="$(docker image inspect "$PULLED_REF" --format '{{.Os}}/{{.Architecture}}')"
[ "$PULLED_PLATFORM" = "$PLATFORM" ] || die "Pulled image platform '$PULLED_PLATFORM' does not match requested '$PLATFORM'."
LOCAL_TAG="ninelives-offline:${VERSION}"
docker tag "$PULLED_REF" "$LOCAL_TAG"

TAR_REL="images/ninelives-${VERSION}-${ARCH_SLUG}.tar"
TAR_ABS="$OUT_ABS/$TAR_REL"
docker save -o "$TAR_ABS" "$LOCAL_TAG"

# Verify the saved tar archive's config blob hashes to IMAGE_CONFIG_DIGEST and extract rootfs DiffIDs.
LAYERS_JSON="$WORK_TMP/rootfs-layers.json"
INSPECT_LAYERS="$(docker image inspect "$LOCAL_TAG" --format '{{json .RootFS.Layers}}')"
python3 -I - "$TAR_ABS" "$IMAGE_CONFIG_DIGEST" "$LOCAL_TAG" "$INSPECT_LAYERS" "$LAYERS_JSON" <<'PY'
import hashlib, json, sys, tarfile

tar_path, expected_cfg_digest, expected_tag, inspect_layers_raw, out_layers_path = sys.argv[1:6]
inspect_layers = json.loads(inspect_layers_raw)
with tarfile.open(tar_path, "r:*") as tf:
    manifest_bytes = tf.extractfile("manifest.json").read()
    entries = json.loads(manifest_bytes)
    if not isinstance(entries, list) or len(entries) != 1:
        raise SystemExit(f"ERROR: Saved archive manifest.json expected 1 image entry, found {len(entries) if isinstance(entries, list) else 'invalid'}.")
    entry = entries[0]
    repo_tags = entry.get("RepoTags") or []
    if repo_tags != [expected_tag]:
        raise SystemExit(f"ERROR: Saved archive RepoTags {repo_tags!r} did not match {[expected_tag]!r}.")
    cfg_name = entry.get("Config", "")
    if not cfg_name:
        raise SystemExit("ERROR: Saved archive manifest.json missing Config path.")
    cfg_bytes = tf.extractfile(cfg_name).read()

actual_cfg_digest = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
if actual_cfg_digest != expected_cfg_digest:
    raise SystemExit(f"ERROR: Saved archive config blob digest {actual_cfg_digest} != OCI manifest config digest {expected_cfg_digest}.")

cfg_doc = json.loads(cfg_bytes)
diff_ids = cfg_doc.get("rootfs", {}).get("diff_ids") or []
if not diff_ids or diff_ids != inspect_layers:
    raise SystemExit(f"ERROR: Saved archive rootfs.diff_ids {diff_ids!r} != docker inspect RootFS.Layers {inspect_layers!r}.")

with open(out_layers_path, "w", encoding="utf-8") as fh:
    json.dump(diff_ids, fh)
print(f"ok   verified saved tar config digest {actual_cfg_digest} ({len(diff_ids)} rootfs layers)")
PY
echo "ok   saved $TAR_REL (config digest $IMAGE_CONFIG_DIGEST, platform $PULLED_PLATFORM)"

echo "==> 4. Scanning exact saved image with Syft (CycloneDX JSON)"
IMG_SBOM_REL="sbom/image-${VERSION}-${ARCH_SLUG}.cdx.json"
IMG_SBOM_ABS="$OUT_ABS/$IMG_SBOM_REL"
SYFT_CHECK_FOR_APP_UPDATE=false syft scan "docker-archive:${TAR_ABS}" -q -o "cyclonedx-json=${IMG_SBOM_ABS}"
IMG_PKG_COUNT="$(jq '.components | length' "$IMG_SBOM_ABS")"
echo "ok   image SBOM: $IMG_SBOM_REL ($IMG_PKG_COUNT OS/image components)"

NUGET_SBOM_REL=""
NUGET_PKG_COUNT=0
NUGET_BASIS="not-run"
if [ "$SKIP_NUGET_SBOM" != "true" ]; then
  echo "==> 5. Reconstructing NuGet inventory from tag ${TAG} source (local-SDK reconstruction)"
  TMP_SRC="$WORK_TMP/src-${VERSION}"
  mkdir -p "$TMP_SRC"
  git -C "$ROOT" archive "$TAG" src global.json Directory.Build.props | tar -x -C "$TMP_SRC"
  DOTNET_NOLOGO=true DOTNET_CLI_TELEMETRY_OPTOUT=true \
    dotnet restore "$TMP_SRC/src/NineLives.Api/NineLives.Api.csproj" -r "$DOTNET_RID" --use-lock-file -m:1 >/dev/null
  NUGET_SBOM_REL="sbom/nuget-${VERSION}-reconstructed.cdx.json"
  NUGET_SBOM_ABS="$OUT_ABS/$NUGET_SBOM_REL"
  SYFT_CHECK_FOR_APP_UPDATE=false syft scan "dir:${TMP_SRC}" --select-catalogers dotnet -q -o "cyclonedx-json=${NUGET_SBOM_ABS}"
  NUGET_PKG_COUNT="$(jq '.components | length' "$NUGET_SBOM_ABS")"
  NUGET_BASIS="local-sdk-reconstruction"
  echo "ok   reconstructed NuGet SBOM: $NUGET_SBOM_REL ($NUGET_PKG_COUNT entries; local-SDK reconstruction)"
fi

echo "==> 6. Copying versioned non-secret configuration and offline target tools"
copy_from_tag_or_kit() {
  local rel="$1" dest="$2"
  if git -C "$ROOT" cat-file -e "${TAG}:${rel}" 2>/dev/null; then
    git -C "$ROOT" show "${TAG}:${rel}" > "$dest"
  else
    cp "$ROOT/$rel" "$dest"
  fi
}

copy_from_tag_or_kit "deploy/offline/docker-compose.offline.yml" "$OUT_ABS/config/docker-compose.offline.yml"
copy_from_tag_or_kit "deploy/offline/.env.offline.example" "$OUT_ABS/config/.env.offline.example"
copy_from_tag_or_kit "scripts/offline-install.sh" "$OUT_ABS/tools/offline-install.sh"
chmod 755 "$OUT_ABS/tools/offline-install.sh"
copy_from_tag_or_kit "scripts/verify-ledger.py" "$OUT_ABS/tools/verify-ledger.py"
chmod 755 "$OUT_ABS/tools/verify-ledger.py"
copy_from_tag_or_kit "CHANGELOG.md" "$OUT_ABS/config/CHANGELOG.md"

echo "==> 7. Writing unsigned build-record.json, manifest.json, SHA256SUMS, and APPROVAL.template.md"
PACKED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
DOCKER_VER="$(docker version --format '{{.Client.Version}}' 2>/dev/null || echo unknown)"
DOCKER_DRIVER="$(docker info --format '{{.Driver}}' 2>/dev/null || echo unknown)"
SYFT_VER="$(SYFT_CHECK_FOR_APP_UPDATE=false syft version 2>/dev/null | awk '/^Version:/ { print $2; exit }' || echo unknown)"
GH_VER="$(gh --version | awk 'NR==1 { print $3 }')"
DOTNET_VER="$(if command -v dotnet >/dev/null 2>&1; then dotnet --version; else echo not-installed; fi)"
PY_VER="$(python3 -I --version | awk '{ print $2 }')"

python3 -I - "$OUT_ABS" "$BASE_INPUTS_JSON" "$LAYERS_JSON" "$VERSION" "$TAG" "$TAG_COMMIT" "$HEAD_COMMIT" "$KIT_FROM_TAG" "$KIT_DIRTY" "$REPO" "$PLATFORM" \
  "$INDEX_DIGEST" "$CHILD_DIGEST" "$IMAGE_CONFIG_DIGEST" "$PACK_DOCKER_IMAGE_ID" "$DOCKER_DRIVER" "$LOCAL_TAG" "$TAR_REL" \
  "$IMG_SBOM_REL" "$IMG_PKG_COUNT" "$NUGET_SBOM_REL" "$NUGET_PKG_COUNT" "$NUGET_BASIS" \
  "$PACKED_AT" "$DOCKER_VER" "$SYFT_VER" "$GH_VER" "$DOTNET_VER" "$PY_VER" <<'PY'
import hashlib, json, os, sys

(
    out_abs, base_inputs_path, layers_path, version, tag, commit, head_commit, kit_from_tag, kit_dirty, repo, platform,
    index_digest, child_digest, image_config_digest, pack_docker_id, docker_driver, local_tag, tar_rel,
    img_sbom_rel, img_pkg_count, nuget_sbom_rel, nuget_pkg_count, nuget_basis,
    packed_at, docker_ver, syft_ver, gh_ver, dotnet_ver, py_ver
) = sys.argv[1:30]

with open(base_inputs_path, "r", encoding="utf-8") as fh:
    base_inputs = json.load(fh)
with open(layers_path, "r", encoding="utf-8") as fh:
    rootfs_layers = json.load(fh)

excluded = [
    {"component": "tls-termination", "reason": "Site reverse proxy and TLS certificates run outside the offline API Compose boundary."},
    {"component": "saml-idp", "reason": "Identity provider, phishing-resistant MFA, and role/group claims are site-managed."},
    {"component": "kasm-workspaces", "reason": "Disposable browser hosts run on an isolated workspace host; offline boundary defaults to Kasm__DryRunMode=true."},
    {"component": "cyberbro", "reason": "External threat-intelligence sidecar is disabled (Cyberbro__Enabled=false) in the disconnected boundary."},
    {"component": "microsoft-sentinel", "reason": "Cloud SIEM/SOAR integration is disabled (Sentinel__Enabled=false) in the disconnected boundary."},
    {"component": "microsoft-defender", "reason": "Cloud Defender XDR integration is disabled (Defender__Enabled=false, Defender__AllowEmailRemoval=false)."},
    {"component": "microsoft-teams", "reason": "External webhook notifications are disabled (Notifications__WebhookUrl empty)."},
]

build_record = {
    "schemaVersion": 2,
    "signed": False,
    "signatureNote": "This build record is unsigned. Independently verify the GitHub SLSA provenance in attestation/gh-attestation-verify.json and record out-of-band approval of tools/offline-install.sh SHA-256 and manifest.json SHA-256 before import.",
    "packedAtUtc": packed_at,
    "release": {
        "repository": repo,
        "version": version,
        "tag": tag,
        "sourceCommit": commit,
    },
    "kitSource": {
        "matchesReleaseTag": kit_from_tag == "true",
        "kitSourceCommit": commit if kit_from_tag == "true" else head_commit,
        "kitWorktreeDirty": kit_dirty == "true",
    },
    "image": {
        "repository": f"ghcr.io/{repo}",
        "platform": platform,
        "indexDigest": index_digest,
        "childManifestDigest": child_digest,
        "imageConfigDigest": image_config_digest,
        "imageRootFsLayers": rootfs_layers,
        "packHostImageId": pack_docker_id,
        "packHostStorageDriver": docker_driver,
        "loadedTag": local_tag,
        "archivePath": tar_rel,
    },
    "upstreamBuild": {
        "builder": base_inputs.get("builder", ""),
        "baseImages": base_inputs.get("baseImages", []),
        "note": "Extracted from SLSA resolvedDependencies only; raw CI environment metadata is omitted.",
    },
    "preparationTools": {
        "dockerClient": docker_ver,
        "syft": syft_ver,
        "gh": gh_ver,
        "dotnetSdk": dotnet_ver,
        "python": py_ver,
    },
    "inventories": {
        "imageSbom": {
            "path": img_sbom_rel,
            "format": "CycloneDX JSON",
            "componentCount": int(img_pkg_count),
            "scope": "Exact saved chiseled runtime image archive (OS packages only; .NET Native AOT binary is compiled ahead of time).",
        },
        "nugetSbom": {
            "path": nuget_sbom_rel or None,
            "format": "CycloneDX JSON" if nuget_sbom_rel else None,
            "componentCount": int(nuget_pkg_count),
            "basis": nuget_basis,
            "caveat": "Reconstructed from the release git tag using the local .NET SDK and current NuGet resolution (includes project references and duplicates); not cryptographic proof of original release lock or binary inclusion.",
        },
    },
    "excludedDependencies": excluded,
}

with open(os.path.join(out_abs, "build-record.json"), "w", encoding="utf-8") as fh:
    json.dump(build_record, fh, indent=2)
    fh.write("\n")

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

payload_files = []
for root_dir, dirs, files in os.walk(out_abs):
    dirs.sort()
    for name in sorted(files):
        rel = os.path.relpath(os.path.join(root_dir, name), out_abs).replace(os.sep, "/")
        if rel in ("SHA256SUMS", "manifest.json", "APPROVAL.template.md"):
            continue
        payload_files.append(rel)

payload_files.sort()
file_hashes = {rel: sha256_file(os.path.join(out_abs, rel)) for rel in payload_files}

manifest = {
    "schemaVersion": 2,
    "product": "NineLives",
    "version": version,
    "tag": tag,
    "sourceCommit": commit,
    "platform": platform,
    "indexDigest": index_digest,
    "childManifestDigest": child_digest,
    "imageConfigDigest": image_config_digest,
    "imageRootFsLayers": rootfs_layers,
    "loadedTag": local_tag,
    "imageArchive": tar_rel,
    "composeFile": "config/docker-compose.offline.yml",
    "envTemplate": "config/.env.offline.example",
    "buildRecord": "build-record.json",
    "attestation": "attestation/gh-attestation-verify.json",
    "inventories": {
        "imageSbom": img_sbom_rel,
        "nugetReconstructedSbom": nuget_sbom_rel or None,
    },
    "excludedDependencies": [e["component"] for e in excluded],
    "files": file_hashes,
}

manifest_path = os.path.join(out_abs, "manifest.json")
with open(manifest_path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")

manifest_sha = sha256_file(manifest_path)
installer_sha = file_hashes["tools/offline-install.sh"]

sums_lines = [f"{file_hashes[rel]}  {rel}" for rel in payload_files]
sums_lines.append(f"{manifest_sha}  manifest.json")
sums_path = os.path.join(out_abs, "SHA256SUMS")
with open(sums_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(sums_lines) + "\n")

sums_sha = sha256_file(sums_path)

approval_md = f"""# Independent Offline Transfer Approval Record — NineLives {version}

> Do not treat `SHA256SUMS` on the same transfer media as approval. A second custodian must
> independently verify the release attestation and convey BOTH `tools/offline-install.sh` SHA-256
> and `manifest.json` SHA-256 (plus `SHA256SUMS` SHA-256) through an out-of-band channel to the
> disconnected target operator.
> Copy `tools/offline-install.sh` to a local root-owned file and verify that local copy against the
> approved digest below before executing it.

- **Product & version:** NineLives `{version}` (tag `{tag}`, commit `{commit}`)
- **Platform:** `{platform}`
- **Verified OCI index digest:** `{index_digest}`
- **Child platform manifest digest:** `{child_digest}`
- **Portable OCI image config digest:** `{image_config_digest}`
- **`tools/offline-install.sh` SHA-256 (verify local copy before running):** `{installer_sha}`
- **`manifest.json` SHA-256 (pass to `--expected-manifest-sha256`):** `{manifest_sha}`
- **`SHA256SUMS` SHA-256:** `{sums_sha}`
- **Build record signed?** No (`build-record.json` is unsigned; release provenance is verified via `attestation/gh-attestation-verify.json`).
- **NuGet SBOM basis:** `{nuget_basis}` (local-SDK reconstruction from tag source, not binary lock proof).
- **Secrets & backups on transfer media:** None permitted (target operator supplies `.env.offline` separately).

## Sign-off

- Prepared by: _______________________  Date (UTC): ______________
- Independently approved by: _________  Date (UTC): ______________
- Approval reference / ticket ID: _________________________________
"""
with open(os.path.join(out_abs, "APPROVAL.template.md"), "w", encoding="utf-8") as fh:
    fh.write(approval_md)

print(f"ok   offline-install.sh SHA-256: {installer_sha}")
print(f"ok   manifest.json      SHA-256: {manifest_sha}")
print(f"ok   SHA256SUMS         SHA-256: {sums_sha}")
PY

echo "==> Offline bundle ready at: $OUT_ABS"

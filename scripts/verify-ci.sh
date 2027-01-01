#!/usr/bin/env bash
# Runs every step of .github/workflows/ci.yml and .github/workflows/security-audit.yml
# on a clean checkout of a committed revision (default: HEAD), never the working tree.
#
# Usage: scripts/verify-ci.sh [git-ref]
#   DOCKER_CONTEXT selects a non-default Docker context when needed.
set -euo pipefail

REF="${1:-HEAD}"
REPO_ROOT="$(git rev-parse --show-toplevel)"
COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify "${REF}^{commit}")"
SHORT_SHA="$(git -C "$REPO_ROOT" rev-parse --short "$COMMIT")"

if [ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
  echo "WARNING: working tree has uncommitted changes; verifying clean checkout of $SHORT_SHA only." >&2
fi

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
WORK="$(cd "$(mktemp -d "$TMP_BASE/ninelives-ci-${SHORT_SHA}-XXXXXX")" && pwd -P)"
IMAGE="ninelives:ci-verify-$$"
CADDY_CHECK_ID="nl-caddy-check-$$"

cleanup() {
  local status=$?
  docker rm -f "$CADDY_CHECK_ID" >/dev/null 2>&1 || true
  docker image rm -f "$IMAGE" >/dev/null 2>&1 || true
  if [ "$(uname -s)" = "Darwin" ] && [ -d "$WORK" ]; then
    chmod -RN "$WORK" 2>/dev/null || true
  fi
  rm -rf "$WORK"
  if [ "$status" -ne 0 ]; then
    echo "FAIL: local CI verification failed for commit $SHORT_SHA (exit $status)." >&2
  fi
}
trap cleanup EXIT

step() {
  echo ""
  echo "==> $1"
}

export CI=true
export DOTNET_NOLOGO=true
export DOTNET_CLI_TELEMETRY_OPTOUT=true

step "Clean checkout of $COMMIT into $WORK"
git -C "$REPO_ROOT" archive "$COMMIT" | tar -x -C "$WORK"
cd "$WORK"

# ------------------------------------------------------------------------------
# Job 1: Build, Test & Format (.NET 11)
# ------------------------------------------------------------------------------
step "Build, Test & Format: dotnet restore"
dotnet restore NineLives.slnx

step "Build, Test & Format: dotnet build (Release, warnings are errors)"
dotnet build NineLives.slnx --configuration Release --no-restore

step "Build, Test & Format: dotnet test"
dotnet test NineLives.slnx \
  --configuration Release \
  --no-build \
  --logger "trx;LogFileName=test-results.trx" \
  --blame-hang-timeout 3m

step "Build, Test & Format: dotnet format --verify-no-changes"
dotnet format NineLives.slnx --verify-no-changes --no-restore

# ------------------------------------------------------------------------------
# Job 2: Deployment Config & Security Invariants
# ------------------------------------------------------------------------------
step "Deployment Config: validate Sentinel ARM templates and KQL"
python3 scripts/check-sentinel-templates.py

step "Deployment Config: run Sentinel playbooks with stand-ins"
python3 scripts/test-sentinel-playbooks.py

step "Deployment Config: shellcheck scripts/*.sh"
shellcheck scripts/*.sh

step "Deployment Config: verify offline installation kit and Compose invariants"
bash scripts/test-offline-kit.sh

step "Deployment Config: validate every Compose stack"
SECURITY_SESSION_ENCRYPTION_KEY_BASE64=ci-validation-only SAML2_IDP_CERT_PEM=ci-validation-only \
  docker compose -f docker-compose.yml config --quiet
SECURITY_SESSION_ENCRYPTION_KEY_BASE64=ci-validation-only SAML2_IDP_CERT_PEM=ci-validation-only \
  docker compose -f docker-compose.yml -f docker-compose.dev.yml config --quiet
SECURITY_SESSION_ENCRYPTION_KEY_BASE64=ci-validation-only SAML2_IDP_CERT_PEM=ci-validation-only \
  docker compose -f docker-compose.yml -f docker-compose.kasm.yml config --quiet
SECURITY_SESSION_ENCRYPTION_KEY_BASE64=ci-validation-only SAML2_IDP_CERT_PEM=ci-validation-only \
  docker compose -f docker-compose.homelab.yml config --quiet

step "Deployment Config: enforce Compose security invariants"
SECURITY_SESSION_ENCRYPTION_KEY_BASE64=ci-validation-only \
  docker compose -f docker-compose.yml config --format json > "$WORK/compose-default.json"
jq -e '.services | has("docker-proxy") | not' "$WORK/compose-default.json" >/dev/null

SECURITY_SESSION_ENCRYPTION_KEY_BASE64=ci-validation-only \
  docker compose -f docker-compose.yml --profile neko config --format json > "$WORK/compose.json"
jq -e '
  (.services["docker-proxy"].environment | .EXEC == "0" and .SECRETS == "0" and .IMAGES == "0" and .VOLUMES == "0")
  and (.services["docker-proxy"].networks | keys == ["docker_api_net"])
  and ([.services | to_entries[] | select(.value.networks | has("docker_api_net")) | .key] | sort == ["docker-proxy", "ninelives-api"])
  and .networks.docker_api_net.internal
  and .services["ninelives-api"].environment.Saml2__RequireMappedRole == "true"
  and ([.services[].logging.options["max-size"]] | all)
  and ([.services[] | .mem_limit and .pids_limit and (.cap_drop == ["ALL"])] | all)
  and .services.cyberbro.read_only
  and .services["ninelives-api"].environment.Security__EnableDevBootstrapAuth == "false"
  and .services["ninelives-api"].read_only
  and (.services["ninelives-api"].cap_drop == ["ALL"])
  and (.services["ninelives-api"].ports == null)
  and (.services.cyberbro.ports == null)
  and (.services.cyberbro.networks | has("detonation_net") | not)
  and (.services.cyberbro.environment | has("VIRUSTOTAL") and has("ABUSEIPDB") and has("THREATFOX") and has("GOOGLE_SAFE_BROWSING"))
  and .services.cyberbro.environment.PROXY_URL == "http://egress-proxy:3128"
  and .networks.internal_net.internal
  and .networks.frontend_net.ipam.config[0].subnet == "10.219.1.0/28"
  and .services.caddy.networks.frontend_net.gw_priority > .services.caddy.networks.detonation_net.gw_priority
' "$WORK/compose.json" >/dev/null

SECURITY_SESSION_ENCRYPTION_KEY_BASE64=ci-validation-only \
  docker compose -f docker-compose.yml -f docker-compose.kasm.yml config --format json |
  jq -e '(.services.kasm.networks | keys == ["kasm_net"])
    and ([.services | to_entries[] | select(.value.networks | has("kasm_net")) | .key] | sort == ["kasm", "ninelives-api"])
    and ([.services | to_entries[] | select(.value.networks | has("frontend_net")) | .key] | sort == ["caddy", "ninelives-api"])' >/dev/null

SECURITY_SESSION_ENCRYPTION_KEY_BASE64=ci-validation-only \
  docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile caddy config --format json |
  jq -e '[.services[].ports[]?.host_ip] | length > 3 and all(. == "127.0.0.1")' >/dev/null

step "Deployment Config: validate reverse proxy configuration"
CADDY_IMAGE="$(awk '$1 == "image:" && $2 ~ /^caddy:/ { print $2 }' docker-compose.yml)"
for file in Caddyfile Caddyfile.homelab; do
  docker rm -f "$CADDY_CHECK_ID" >/dev/null 2>&1 || true
  docker create --name "$CADDY_CHECK_ID" "$CADDY_IMAGE" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
  docker cp -q "$WORK/deploy/caddy/$file" "$CADDY_CHECK_ID:/etc/caddy/Caddyfile"
  docker start -a "$CADDY_CHECK_ID"
  docker rm -f "$CADDY_CHECK_ID" >/dev/null
done

# ------------------------------------------------------------------------------
# Job 3: E2E Browser Tests against the Native AOT Binary (Chromium)
# ------------------------------------------------------------------------------
step "E2E (Chromium / Native AOT): publish Native AOT binary"
dotnet publish src/NineLives.Api/NineLives.Api.csproj \
  --configuration Release \
  --output "$WORK/artifacts/aot"

step "E2E (Chromium / Native AOT): install npm deps, typecheck & run"
(
  cd "$WORK/tests/e2e"
  npm ci
  npx playwright install chromium
)
npm --prefix "$WORK/tests/e2e" run typecheck
(
  cd "$WORK/tests/e2e"
  NINELIVES_API_BINARY="$WORK/artifacts/aot/NineLives.Api" npm run test:e2e
)

# ------------------------------------------------------------------------------
# Job 4: E2E Browser Tests in firefox and webkit
# ------------------------------------------------------------------------------
step "E2E (firefox & webkit): build managed DLL"
dotnet build src/NineLives.Api/NineLives.Api.csproj --configuration Release

for browser in firefox webkit; do
  step "E2E ($browser): install browser & run"
  (
    cd "$WORK/tests/e2e"
    npx playwright install "$browser"
    if [ "$browser" = "firefox" ] && [ "$(uname -s)" = "Darwin" ]; then
      # Isolate Firefox's macOS Application Support lookup to the temp checkout instead of the host profile.
      mkdir -p "$WORK/.browser-home/Library/Application Support/Firefox" "$WORK/.browser-home/Library/Caches/Firefox"
      export CFFIXED_USER_HOME="$WORK/.browser-home"
    fi
    NINELIVES_API_DLL="$WORK/src/NineLives.Api/bin/Release/net11.0/NineLives.Api.dll" \
      NINELIVES_E2E_BROWSER="$browser" \
      npm run test:e2e
  )
done

# ------------------------------------------------------------------------------
# Job 5: Build & Smoke-Test Hardened Container
# ------------------------------------------------------------------------------
step "Container: docker build"
docker build -t "$IMAGE" .

step "Container: verify non-root image user"
IMAGE_USER="$(docker image inspect "$IMAGE" --format '{{.Config.User}}')"
test -n "$IMAGE_USER" && test "$IMAGE_USER" != "0" && test "$IMAGE_USER" != "root"

step "Container: run smoke-container.sh"
scripts/smoke-container.sh "$IMAGE"

# ------------------------------------------------------------------------------
# Job 6: Build Documentation Site
# ------------------------------------------------------------------------------
step "Docs: npm ci & vitepress build"
(
  cd "$WORK/docs-site"
  npm ci
  npm run docs:build
)

# ------------------------------------------------------------------------------
# Security Audit: NuGet & npm Dependencies (security-audit.yml)
# ------------------------------------------------------------------------------
step "Security Audit: NuGet packages"
dotnet list NineLives.slnx package --vulnerable --include-transitive --format json > "$WORK/nuget-audit.json"
jq '[.projects[] | .path as $project | .frameworks[]? | (.topLevelPackages // []) + (.transitivePackages // []) | .[] | {project: $project, id, version: .resolvedVersion, vulnerabilities}]' \
  "$WORK/nuget-audit.json" | tee "$WORK/vulnerable.json"
jq -e 'length == 0' "$WORK/vulnerable.json" >/dev/null

step "Security Audit: E2E npm packages"
npm --prefix "$WORK/tests/e2e" audit --audit-level=high

step "Security Audit: documentation npm packages"
npm --prefix "$WORK/docs-site" audit --audit-level=high

echo ""
echo "PASS: all CI workflow and security audit checks succeeded on clean checkout of $SHORT_SHA."

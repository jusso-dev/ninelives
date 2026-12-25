#!/usr/bin/env bash
# Runs the shipped image under its production hardening flags, behind the production Caddyfile, and checks the
# behaviour unit tests cannot see: the Native AOT binary, the chiseled filesystem, persistence and proxy headers.
#
# Usage: scripts/smoke-container.sh [image]     (DOCKER_CONTEXT selects a non-default Docker context)
set -euo pipefail

IMAGE="${1:-ninelives:ci-test}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="nlsmoke-$$"
API_KEY="$(openssl rand -hex 32)"
SESSION_KEY="$(openssl rand -base64 32)"
CADDY_IMAGE="$(awk '$1 == "image:" && $2 ~ /^caddy:/ { print $2 }' "$ROOT/docker-compose.yml")"
SQUID_IMAGE="$(awk '$1 == "image:" && $2 ~ /^ubuntu\/squid:/ { print $2 }' "$ROOT/docker-compose.yml")"

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- container logs ---"
    docker logs --tail 40 "$ID-api" 2>&1 || true
    docker logs --tail 20 "$ID-caddy" 2>&1 || true
    docker logs --tail 20 "$ID-squid" 2>&1 || true
  fi
  docker rm -f "$ID-api" "$ID-caddy" "$ID-squid" "$ID-bad" "$ID-restored" >/dev/null 2>&1 || true
  docker volume rm "$ID-data" "$ID-restored" >/dev/null 2>&1 || true
  docker network rm "$ID-net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

expect_status() { # name expected curl-args...
  local name=$1 expected=$2 actual
  shift 2
  actual="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@")"
  [ "$actual" = "$expected" ] || fail "$name: expected HTTP $expected, got $actual"
  pass "$name"
}

wait_healthy() {
  local state=
  for _ in $(seq 1 40); do
    state="$(docker inspect -f '{{.State.Health.Status}}' "$ID-api")"
    [ "$state" = healthy ] && return 0
    sleep 1
  done
  fail "container health is '$state' after 40s"
}

# shellcheck disable=SC2054 # the commas belong to the tmpfs options
HARDENING=(--read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp:size=64m,noexec,nosuid,nodev)

# --- An unsafe production configuration must not start -------------------------------------------------------
refusal=0
timeout 30 docker run --name "$ID-bad" "${HARDENING[@]}" --tmpfs /data:uid=1654 \
  -e Security__SessionEncryptionKeyBase64="$SESSION_KEY" \
  -e Security__ApiKeys__0__Name=soar \
  -e Security__ApiKeys__0__Secret=REPLACE_WITH_RANDOM_API_KEY_SECRET \
  "$IMAGE" >/dev/null 2>&1 || refusal=$?
[ "$refusal" -eq 1 ] || fail "started with a published template secret (exit $refusal, 124 means it kept running)"
grep -q "Refusing to start" <<<"$(docker logs "$ID-bad" 2>&1)" || fail "no explanation for refusing to start"
pass "refuses to start with a published template secret"

# --- Hardened container ---------------------------------------------------------------------------------------
docker network create "$ID-net" >/dev/null
docker volume create "$ID-data" >/dev/null
docker run -d --name "$ID-api" --network "$ID-net" --network-alias ninelives-api "${HARDENING[@]}" \
  --health-interval 1s -v "$ID-data:/data" -p 127.0.0.1::8080 \
  -e Security__SessionEncryptionKeyBase64="$SESSION_KEY" \
  -e Security__RequireAuthForMetrics=true \
  -e Security__ApiKeys__0__Name=smoke \
  -e Security__ApiKeys__0__Secret="$API_KEY" \
  -e Security__ApiKeys__0__Roles__0=PlatformAdmin \
  -e Kasm__DryRunMode=true \
  -e Cyberbro__Enabled=false \
  "$IMAGE" >/dev/null
wait_healthy
pass "healthy with a read-only root filesystem and no capabilities"

API="http://$(docker port "$ID-api" 8080/tcp | head -1)"
AUTH=(-H "X-Api-Key: $API_KEY")
JSON=(-H "Content-Type: application/json")

curl -sf "$API/healthz" | grep -q '"isNativeAot":true' || fail "binary is not Native AOT"
pass "runs as Native AOT"

expect_status "readiness" 200 "$API/readyz"
expect_status "console assets" 200 "$API/app.js"
expect_status "cases need authentication" 401 "$API/api/v1/cases"
expect_status "metrics need authentication" 401 "$API/metrics"
expect_status "metrics with a key" 200 "${AUTH[@]}" "$API/metrics"
expect_status "developer sign-in is disabled" 403 -X POST "${JSON[@]}" -d '{"email":"a@b.c"}' "$API/api/v1/auth/dev-login"
expect_status "malformed JSON" 400 -X POST "${AUTH[@]}" "${JSON[@]}" -d '{bad' "$API/api/v1/cases"

# Exercises SQLite, source-generated JSON and the chamber lifecycle in the compiled binary.
CASE="$(curl -sf -X POST "${AUTH[@]}" "${JSON[@]}" "$API/api/v1/cases" \
  -d '{"title":"smoke","targetUrl":"https://1.1.1.1/","runCyberbro":false,"runPhishingInspection":false,"launchDetonationChamber":true}')"
CHAMBER="$(grep -o 'chm-[a-z0-9]*' <<<"$CASE" | head -1)"
[ -n "$CHAMBER" ] || fail "case creation did not launch a chamber: $CASE"
pass "creates a case and launches a chamber"
expect_status "quarantine" 200 -X POST "${AUTH[@]}" "$API/api/v1/chambers/$CHAMBER/quarantine"
expect_status "quarantined chamber refuses tokens" 423 -X POST "${AUTH[@]}" "$API/api/v1/chambers/$CHAMBER/token"
expect_status "burn" 200 -X POST "${AUTH[@]}" "$API/api/v1/chambers/$CHAMBER/burn"

# --- Data survives a restart ----------------------------------------------------------------------------------
docker restart -t 10 "$ID-api" >/dev/null
API="http://$(docker port "$ID-api" 8080/tcp | head -1)"
wait_healthy
curl -sf "${AUTH[@]}" "$API/api/v1/chambers/$CHAMBER" | grep -q '"status":"Burned"' || fail "chamber was lost on restart"
curl -sf "${AUTH[@]}" "$API/api/v1/audit/verify" | grep -q '"isValid":true' || fail "audit chain is invalid after restart"
pass "cases and the audit chain survive a restart"

# --- Backup of the running service, restored into an empty volume ----------------------------------------------
docker exec "$ID-api" /app/NineLives.Api --backup /data/backup.db >/dev/null || fail "backup of a running container"
docker volume create "$ID-restored" >/dev/null
RESTORE=(docker run --rm "${HARDENING[@]}" -v "$ID-restored:/data" -v "$ID-data:/backup:ro" "$IMAGE" --restore)
if "${RESTORE[@]}" /backup/audit.jsonl >/dev/null 2>&1; then fail "restored a file that is not a database"; fi
"${RESTORE[@]}" /backup/backup.db >/dev/null || fail "restore into an empty volume"
docker run -d --name "$ID-restored" "${HARDENING[@]}" --health-interval 1s -v "$ID-restored:/data" -p 127.0.0.1::8080 \
  -e Security__SessionEncryptionKeyBase64="$SESSION_KEY" \
  -e Security__ApiKeys__0__Name=smoke \
  -e Security__ApiKeys__0__Secret="$API_KEY" \
  -e Security__ApiKeys__0__Roles__0=PlatformAdmin \
  -e Kasm__DryRunMode=true \
  "$IMAGE" >/dev/null
RESTORED="http://$(docker port "$ID-restored" 8080/tcp | head -1)"
for _ in $(seq 1 40); do curl -sf -o /dev/null "$RESTORED/healthz" && break; sleep 0.5; done
curl -sf "${AUTH[@]}" "$RESTORED/api/v1/chambers/$CHAMBER" | grep -q '"status":"Burned"' || fail "restored data is missing"
curl -sf "${AUTH[@]}" "$RESTORED/api/v1/audit/verify" | grep -q '"isValid":true' || fail "restored audit chain is invalid"
if "${RESTORE[@]}" /backup/backup.db >/dev/null 2>&1; then fail "replaced the database of a running container"; fi
curl -sf "${AUTH[@]}" "$RESTORED/api/v1/audit/verify" | grep -q '"isValid":true' || fail "the refused restore has changed something"
docker rm -f "$ID-restored" >/dev/null
pass "backs up while running, restores into an empty volume, and refuses to replace a database in use"

# --- Production Caddyfile -------------------------------------------------------------------------------------
# Copied rather than mounted, because the Docker context may be another machine.
docker create --name "$ID-caddy" --network "$ID-net" -p 127.0.0.1::80 \
  -e NINELIVES_DOMAIN=http://localhost -e CADDY_TLS_DIRECTIVE= "$CADDY_IMAGE" >/dev/null
docker cp -q "$ROOT/deploy/caddy/Caddyfile" "$ID-caddy:/etc/caddy/Caddyfile"
docker start "$ID-caddy" >/dev/null
PORT="$(docker port "$ID-caddy" 80/tcp | head -1 | sed 's/.*://')"
for _ in $(seq 1 20); do curl -s -o /dev/null "http://localhost:$PORT/healthz" -H "Host: localhost" && break; sleep 0.5; done

header() { # path name
  curl -s -D - -o /dev/null -H "Host: localhost" "http://localhost:$PORT$1" | tr -d '\r' | grep -i "^$2:" || true
}
CSP="$(header / Content-Security-Policy)"
[ "$(wc -l <<<"$CSP")" -eq 1 ] || fail "duplicate CSP headers behind Caddy: $CSP"
grep -q "script-src 'self';" <<<"$CSP" || fail "Caddy weakened the script policy: $CSP"
grep -qi "SAMEORIGIN" <<<"$(header /cyberbro X-Frame-Options)" || fail "Caddy blocks the embedded threat intel preview"
[ -z "$(header / Server)" ] || fail "Server header is exposed"
pass "Caddy keeps the application's security headers"

for path in "/chambers/chm-smoke?token=smoke-secret" "/chambers/chm-smoke/?token=smoke-secret&usr=ana&pwd=smoke-secret"; do
  curl -s -o /dev/null -H "Host: localhost" "http://localhost:$PORT$path"
done
sleep 1
LOG="$(docker logs "$ID-caddy" 2>&1)"
grep -q "token=REDACTED" <<<"$LOG" || fail "Caddy did not log the chamber requests"
if grep -q "smoke-secret" <<<"$LOG"; then fail "Caddy logs chamber access tokens"; fi
pass "Caddy keeps chamber access tokens out of its log"

# --- Production egress proxy ----------------------------------------------------------------------------------
docker create --name "$ID-squid" --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add DAC_OVERRIDE \
  --security-opt no-new-privileges:true -p 127.0.0.1::3128 "$SQUID_IMAGE" >/dev/null
docker cp -q "$ROOT/deploy/squid/squid.conf" "$ID-squid:/etc/squid/squid.conf"
docker start "$ID-squid" >/dev/null
EGRESS="http://$(docker port "$ID-squid" 3128/tcp | head -1)"

via_proxy() { curl -s -g --noproxy '' -o /dev/null -w '%{http_code}' --max-time 10 --proxy "$EGRESS" "$1" || true; }
for _ in $(seq 1 40); do [ "$(via_proxy http://127.0.0.1/)" = 403 ] && break; sleep 0.5; done
for target in http://127.0.0.1/ http://10.0.0.5/ http://169.254.169.254/latest/meta-data/ http://168.63.129.16/ \
  "http://[::1]/" "http://[fd00::1]/" "http://[2002:a00:1::]/" "http://[64:ff9b::a9fe:a9fe]/" \
  http://metadata.google.internal/ http://ninelives-api:8080/ http://1.1.1.1:22/; do
  code="$(via_proxy "$target")"
  [ "$code" = 403 ] || fail "the egress proxy answered $code for $target"
done
pass "the egress proxy refuses internal addresses, metadata services and other ports"
code="$(via_proxy http://1.1.1.1/)"
[ "$code" != 403 ] && [ "$code" != 000 ] || fail "the egress proxy answered $code for a public site"
pass "the egress proxy lets ordinary web traffic through"

echo "All container smoke checks passed."

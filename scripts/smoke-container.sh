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

COMPOSE=(docker compose -p "$ID" --project-directory "$ROOT" -f "$ROOT/docker-compose.yml" --env-file "$ROOT/.env.example" --profile neko)

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- container logs ---"
    docker logs --tail 40 "$ID-api" 2>&1 || true
    docker logs --tail 20 "$ID-caddy" 2>&1 || true
    docker logs --tail 20 "$ID-squid" 2>&1 || true
  fi
  docker rm -f "$ID-api" "$ID-caddy" "$ID-squid" "$ID-bad" "$ID-restored" "$ID-chamber" "$ID-det-probe" "$ID-docker" "$ID-kasm" "$ID-with-kasm" >/dev/null 2>&1 || true
  SECURITY_SESSION_ENCRYPTION_KEY_BASE64=x "${COMPOSE[@]}" down >/dev/null 2>&1 || true
  docker volume rm "$ID-data" "$ID-restored" "$ID-certs" >/dev/null 2>&1 || true
  docker network rm "$ID-net" "$ID-det-net" >/dev/null 2>&1 || true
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
SUBNET="$(docker network inspect "$ID-net" --format '{{(index .IPAM.Config 0).Subnet}}')"
docker volume create "$ID-data" >/dev/null
docker run -d --name "$ID-api" --network "$ID-net" --network-alias ninelives-api "${HARDENING[@]}" \
  --health-interval 1s -v "$ID-data:/data" -p 127.0.0.1::8080 \
  -e Security__SessionEncryptionKeyBase64="$SESSION_KEY" \
  -e Security__RequireAuthForMetrics=true \
  -e Security__ApiKeys__0__Name=smoke \
  -e Security__ApiKeys__0__Secret="$API_KEY" \
  -e Security__ApiKeys__0__Roles__0=PlatformAdmin \
  -e Security__TrustedProxyCidrs__0="$SUBNET" \
  -e Security__TrustedProxyCidrs__1= \
  -e Kasm__DryRunMode=true \
  -e Cyberbro__Enabled=false \
  "$IMAGE" >/dev/null
wait_healthy
pass "healthy with a read-only root filesystem and no capabilities"

FILES="$(docker export "$ID-api" | tar --numeric-owner -tvf - app)"
if grep -qE '\.(dbg|pdb)$' <<<"$FILES"; then fail "the image has debug symbols"; fi
# "0/0" from GNU tar, and "0 0 0" from the one of macOS
if grep -vqE '^[^ ]+ +(0/0|0 +0 +0) ' <<<"$FILES"; then fail "the program can change its own files"; fi
pass "has only the program and the console, and the program cannot change them"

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
# The names of the parameters come from metadata that a native build could have lost
expect_status "known parameters" 200 "${AUTH[@]}" "$API/api/v1/cases/queue?status=all&sort=created&createdAfter=2026-01-01&limit=5"
expect_status "unknown parameter" 400 "${AUTH[@]}" "$API/api/v1/cases/queue?state=all"
expect_status "wrong value of a parameter" 400 "${AUTH[@]}" "$API/api/v1/cases/queue?limit=ten"
expect_status "unknown field" 400 -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"title":"a","runCyberbroo":false}' "$API/api/v1/cases"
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

LEDGER="$(mktemp -d)"
curl -sf "${AUTH[@]}" "$API/api/v1/audit/export/cef?complete=true" -o "$LEDGER/ledger.cef" || fail "export of the ledger"
docker cp -q "$ID-api:/data/audit.jsonl" "$LEDGER/audit.jsonl"
for export in ledger.cef audit.jsonl; do
  python3 "$ROOT/scripts/verify-ledger.py" "$LEDGER/$export" >/dev/null || fail "the ledger in $export cannot be verified without NineLives"
  rm "$LEDGER/$export"
done
rmdir "$LEDGER"
pass "an auditor can verify the exported ledger without NineLives"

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

# --- Kasm with the certificate that it makes for itself -----------------------------------------------------------
# It has no list of names, only "CN=" and the name of the host, and no authority.
CERTS="$(mktemp -d)"
openssl req -x509 -nodes -days 2 -newkey rsa:2048 -keyout "$CERTS/kasm.key" -out "$CERTS/kasm.crt" -subj "/O=None/CN=kasm" 2>/dev/null
docker volume create "$ID-certs" >/dev/null
docker create --name "$ID-kasm" --network "$ID-net" --network-alias kasm --network-alias other -v "$ID-certs:/certs" "$CADDY_IMAGE" >/dev/null
docker cp -q "$ROOT/scripts/kasm-stand-in.Caddyfile" "$ID-kasm:/etc/caddy/Caddyfile"
docker cp -q "$CERTS/." "$ID-kasm:/certs"
rm "$CERTS/kasm.key" "$CERTS/kasm.crt"; rmdir "$CERTS"
docker start "$ID-kasm" >/dev/null
launch_in_kasm() { # certificate-folders host
  docker rm -f "$ID-with-kasm" >/dev/null 2>&1 || true
  docker run -d --name "$ID-with-kasm" --network "$ID-net" "${HARDENING[@]}" --tmpfs /data:uid=1654 -v "$ID-certs:/certs:ro" -p 127.0.0.1::8080 \
    -e Security__SessionEncryptionKeyBase64="$SESSION_KEY" \
    -e Security__ApiKeys__0__Name=smoke \
    -e Security__ApiKeys__0__Secret="$API_KEY" \
    -e Security__ApiKeys__0__Roles__0=PlatformAdmin \
    -e SSL_CERT_DIR="$1" -e Kasm__BaseUrl="https://$2:8443" -e Kasm__PublicBaseUrl=https://kasm.example.com \
    -e Kasm__ApiKey=key -e Kasm__ApiKeySecret=secret -e Cyberbro__Enabled=false \
    "$IMAGE" >/dev/null
  local api
  api="http://$(docker port "$ID-with-kasm" 8080/tcp | head -1)"
  for _ in $(seq 1 40); do curl -sf -o /dev/null "$api/healthz" && break; sleep 0.5; done
  curl -s "${AUTH[@]}" "${JSON[@]}" "$api/api/v1/chambers/launch" -d '{"caseId":"CASE-ADHOC"}'
}
ANSWER="$(launch_in_kasm /etc/ssl/certs:/certs kasm)"
grep -q '"status":"Running"' <<<"$ANSWER" || fail "no chamber in a Kasm whose certificate is trusted: $ANSWER"
ANSWER="$(launch_in_kasm /etc/ssl/certs kasm)"
grep -q "UntrustedRoot" <<<"$ANSWER" || fail "an untrusted certificate of Kasm: $ANSWER"
ANSWER="$(launch_in_kasm /etc/ssl/certs:/certs other)"
grep -q "RemoteCertificateNameMismatch" <<<"$ANSWER" || fail "a certificate of Kasm for another name: $ANSWER"
docker rm -f "$ID-with-kasm" "$ID-kasm" >/dev/null
pass "accepts the certificate of Kasm only when it is trusted and has the right name, and says which is wrong"

# --- Production Caddyfile -------------------------------------------------------------------------------------
# Copied rather than mounted, because the Docker context may be another machine.
start_caddy() { # more arguments for the container
  docker rm -f "$ID-caddy" >/dev/null 2>&1 || true
  docker create --name "$ID-caddy" --network "$ID-net" -p 127.0.0.1::80 \
    -e NINELIVES_DOMAIN=http://localhost -e CADDY_TLS_DIRECTIVE= "$@" "$CADDY_IMAGE" >/dev/null
  docker cp -q "$ROOT/deploy/caddy/Caddyfile" "$ID-caddy:/etc/caddy/Caddyfile"
  docker start "$ID-caddy" >/dev/null
  PORT="$(docker port "$ID-caddy" 80/tcp | head -1 | sed 's/.*://')"
  for _ in $(seq 1 20); do curl -s -o /dev/null "http://localhost:$PORT/healthz" -H "Host: localhost" && break; sleep 0.5; done
}

newest_refusal() {
  local answer
  answer="$(curl -sf "${AUTH[@]}" "$API/api/v1/audit?limit=1&q=auth.api_key.rejected")" || fail "the ledger cannot be read"
  grep -oE '"sequenceId":[0-9]+|"sourceIp":"[^"]*"' <<<"$answer" || true
}

# This computer stands for a proxy in front, which says that a request is from 198.51.100.7. NineLives writes a refusal
# to the ledger after the answer, so this waits for the entry of its own request and never reads the one before.
address_in_ledger() {
  local before after
  before="$(newest_refusal)" || exit 1
  curl -s -o /dev/null -H "Host: localhost" -H "X-Forwarded-For: 198.51.100.7" -H "X-Api-Key: wrong" "http://localhost:$PORT/api/v1/cases"
  for _ in $(seq 1 40); do
    after="$(newest_refusal)" || exit 1
    if [ "$after" != "$before" ]; then
      grep '"sourceIp"' <<<"$after"
      return
    fi
    sleep 0.25
  done
  fail "a wrong API key behind Caddy did not reach the ledger within 10 seconds"
}
start_caddy -e CADDY_TRUSTED_PROXIES_OPTION="trusted_proxies static $SUBNET"
ADDRESS="$(address_in_ledger)"
[ "$ADDRESS" = '"sourceIp":"198.51.100.7"' ] || fail "the ledger does not have the address that a trusted proxy names: $ADDRESS"
start_caddy
ADDRESS="$(address_in_ledger)"
[ "$ADDRESS" != '"sourceIp":"198.51.100.7"' ] || fail "anybody can choose the address that the ledger has"
pass "the ledger has the address of the client behind a trusted proxy, and nobody else can choose one"

# A missing header and a missing answer are different faults, so the second one says so
header() { # path name
  local answer
  answer="$(curl -sS -D - -o /dev/null -H "Host: localhost" "http://localhost:$PORT$1" | tr -d '\r')" || true
  [[ "$answer" == HTTP/*\ [234]* ]] || echo "Caddy answered $1 with '$(head -1 <<<"$answer")'" >&2
  grep -i "^$2:" <<<"$answer" || true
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

# --- A chamber that a hostile page has taken over ---------------------------------------------------------------
CHAMBER="$(curl -sf -X POST "${AUTH[@]}" "${JSON[@]}" "$API/api/v1/chambers/launch" -d '{"caseId":"CASE-ADHOC"}' | grep -o 'chm-[a-z0-9]*' | head -1)"
docker create --name "$ID-chamber" --network "$ID-net" --network-alias "ninelives-$CHAMBER" "$CADDY_IMAGE" >/dev/null
docker cp -q "$ROOT/scripts/hostile-chamber.Caddyfile" "$ID-chamber:/etc/caddy/Caddyfile"
docker start "$ID-chamber" >/dev/null
BASE="http://localhost:$PORT/chambers/$CHAMBER"
VISIT=(-s --max-time 5 -H "Host: localhost" "${AUTH[@]}" -H "Cookie: session-of-the-analyst=1")
for _ in $(seq 1 20); do ANSWER="$(curl "${VISIT[@]}" -D - "$BASE/" | tr -d '\r')"; grep -q "I am the chamber" <<<"$ANSWER" && break; sleep 0.5; done
grep -q "I am the chamber" <<<"$ANSWER" || fail "the chamber did not answer: $ANSWER"
if grep -q "session-of-the-analyst" <<<"$ANSWER"; then fail "a chamber sees the cookies of the console"; fi
if grep -qiE "^(set-cookie|clear-site-data|refresh|report-to|nel|x-something-new):|max-age=0" <<<"$ANSWER"; then fail "a chamber has a say in the address of the console: $ANSWER"; fi
CSP="$(grep -i "^content-security-policy:" <<<"$ANSWER")"
[ "$(wc -l <<<"$CSP")" -eq 1 ] || fail "a chamber has a policy of its own: $CSP"
grep -q "default-src 'none'.*connect-src localhost/chambers/$CHAMBER/ " <<<"$CSP" || fail "the page of a chamber can call the API: $CSP"
if grep -q "allow-downloads" <<<"$CSP"; then fail "a chamber is allowed to push downloads to the analyst: $CSP"; fi
grep -qi "^permissions-policy:.*clipboard-read=().*clipboard-write=()" <<<"$ANSWER" || fail "a chamber is not blocked from host clipboard sync: $ANSWER"
expect_status "a chamber cannot redirect to the API" 502 "${VISIT[@]}" "$BASE/away"
expect_status "a page of a chamber can be loaded again" 304 "${VISIT[@]}" "$BASE/unchanged"
expect_status "cookies that a chamber has planted are removed" 431 -H "Host: localhost" -H "Cookie: planted=$(head -c 13000 /dev/zero | tr '\0' x)" "http://localhost:$PORT/"
pass "a hostile chamber stays away from the console"

# --- A compromised chamber on detonation_net cannot reach the console through Caddy -----------------------------
docker network create "$ID-det-net" >/dev/null
DET_SUBNET="$(docker network inspect "$ID-det-net" --format '{{(index .IPAM.Config 0).Subnet}}')"
docker rm -f "$ID-caddy" >/dev/null 2>&1 || true
docker create --name "$ID-caddy" --network "$ID-net" -p 127.0.0.1::80 \
  -e NINELIVES_DOMAIN=http://localhost -e CADDY_TLS_DIRECTIVE= -e DETONATION_NET_CIDR="$DET_SUBNET" "$CADDY_IMAGE" >/dev/null
# Mirror docker-compose.yml: attach detonation_net before start with lower gateway priority so host return traffic stays on frontend_net.
docker network connect --gw-priority -1 "$ID-det-net" "$ID-caddy"
docker cp -q "$ROOT/deploy/caddy/Caddyfile" "$ID-caddy:/etc/caddy/Caddyfile"
docker start "$ID-caddy" >/dev/null
PORT="$(docker port "$ID-caddy" 80/tcp | head -1 | sed 's/.*://')"
for _ in $(seq 1 20); do curl -s -o /dev/null "http://localhost:$PORT/healthz" -H "Host: localhost" && break; sleep 0.5; done
# Host/frontend traffic still works
expect_status "frontend client still reaches console" 200 -H "Host: localhost" "http://localhost:$PORT/"
expect_status "frontend client still reaches healthz" 200 -H "Host: localhost" "http://localhost:$PORT/healthz"
# A container on detonation_net must get 403 for every console/API/SAML/health endpoint
CADDY_DET_IP="$(docker inspect "$ID-caddy" --format "{{(index .NetworkSettings.Networks \"$ID-det-net\").IPAddress}}")"
docker run --rm --name "$ID-det-probe" --network "$ID-det-net" "$CADDY_IMAGE" sh -ec '
  for path in / /app.js /healthz /saml/metadata /api/v1/cases; do
    code="$(wget -q -S -O - --header="Host: localhost" "http://'"$CADDY_DET_IP"'$path" 2>&1 | awk "/^  HTTP\// { print \$2; exit }")"
    [ "$code" = "403" ] || { echo "detonation_net got HTTP $code for $path" >&2; exit 1; }
  done
' || fail "a container on detonation_net reached Caddy console pages"
pass "a chamber on detonation_net cannot reach the console through Caddy"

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

# --- Proxy in front of Docker, for the Neko backend -------------------------------------------------------------
SECURITY_SESSION_ENCRYPTION_KEY_BASE64="$SESSION_KEY" "${COMPOSE[@]}" run -d --no-deps --name "$ID-docker" docker-proxy >/dev/null 2>&1 || fail "the Docker proxy was not created"
sleep 3
[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$ID-docker")" = "true 0" ] || fail "the Docker proxy does not run: $(docker logs --tail 3 "$ID-docker" 2>&1)"
pass "the Docker proxy starts with a read-only filesystem"

echo "All container smoke checks passed."

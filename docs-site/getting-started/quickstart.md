# Quickstart & Deployment

NineLives supports three streamlined ways to run: **Local Development with Built-In SAML 2.0 Test IdP**, **Production Hardened Docker Compose with Kasm Workspaces CE**, and **Local .NET 11 Native AOT Build & Playwright E2E**.

## Option 1: Local Development Stack (Built-In SAML 2.0 Test IdP)

Run the full control plane locally alongside a pre-configured `kristophjunge/test-saml-idp` identity provider and local dev bootstrap authentication:

```bash
git clone https://github.com/jusso-dev/ninelives.git
cd ninelives

# Copy environment template (never commit .env!)
cp .env.example .env

# Launch full stack + local test SAML 2.0 IdP on http://localhost:8081
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

Once running:

| Service | Local URL | Notes |
| :--- | :--- | :--- |
| **NineLives API & SOC Console** | `http://localhost:8080` | Full enterprise control plane UI & REST API |
| **Liveness Health Endpoint** | `http://localhost:8080/healthz` | Runtime, Native AOT status, and integration health |
| **Readiness / Audit Chain Probe** | `http://localhost:8080/readyz` | Verifies SHA-256 audit hash-chain integrity (`503` on tamper) |
| **Local SAML 2.0 Test IdP** | `http://localhost:8081` | `user1` / `user1pass` → `SocAnalyst` · `user2` / `user2pass` → `PlatformAdmin` |

::: warning Development Overlay Only
`docker-compose.dev.yml` enables `Security__EnableDevBootstrapAuth=true` and `Security__RequireHttpsCookies=false`, and trusts a certificate whose private key is public. The stack listens on this computer only. Detonation chambers are simulated. **Never** include `docker-compose.dev.yml` in production deployments.
:::

## Option 2: Production Hardened Deployment (with Kasm Workspaces CE)

For production or homelab deployments using **Kasm Workspaces Community Edition** as the primary detonation backend:

```bash
cp .env.example .env

# 1. Generate a 256-bit AES-GCM master session encryption key
openssl rand -base64 32
```

Populate `.env` (stored with mode `0600` or injected from a secret manager / Azure Key Vault):

```dotenv
SECURITY_SESSION_ENCRYPTION_KEY_BASE64=<32-byte-base64-key>
# Your own domain, in all of these
NINELIVES_DOMAIN=soar.example.com
SAML2_ENTITY_ID=https://soar.example.com/saml/metadata
SAML2_ACS_URL=https://soar.example.com/saml/acs
SAML2_SLO_URL=https://soar.example.com/saml/slo
SENTINEL_PUBLIC_PORTAL_BASE_URL=https://soar.example.com
# An empty value gets a certificate from Let's Encrypt. Without this line, Caddy signs one itself.
CADDY_TLS_DIRECTIVE=
CADDY_ACME_EMAIL=security@example.com

# Enterprise SAML 2.0 SSO, from the metadata of your identity provider
SAML2_ENABLED=true
SAML2_IDP_ENTITY_ID=https://sts.windows.net/<tenant-id>/
SAML2_IDP_SSO_URL=https://login.microsoftonline.com/<tenant-id>/saml2
SAML2_IDP_SLO_URL=https://login.microsoftonline.com/<tenant-id>/saml2
SAML2_IDP_SIGNING_CERT_PEM=-----BEGIN CERTIFICATE-----\n<base64>\n-----END CERTIFICATE-----
SAML2_REQUIRE_MAPPED_ROLE=true
SAML2_ALLOW_IDP_INITIATED=false

# Your primary domain. It is never blocked or published, and the analysis notices who imitates it.
DEFENDER_PROTECTED_DOMAIN=example.com

# Kasm Workspaces CE Developer API (Settings -> Developers -> Add API Key)
KASM_ENABLED=true
KASM_BASE_URL=https://kasm.example.com
KASM_PUBLIC_BASE_URL=https://kasm.example.com
KASM_API_KEY=<kasm-developer-api-key>
KASM_API_KEY_SECRET=<kasm-developer-api-secret>
```

Bring up the hardened stack:

```bash
# Standard production compose (external Kasm Workspaces CE server)
docker compose up -d --build

# Optional single-host lab/homelab overlay including Kasm CE container
# (Kasm setup wizard on :3000, Kasm UI/API on :8443)
docker compose -f docker-compose.yml -f docker-compose.kasm.yml up -d --build
```

### An API key for Kasm

In Kasm, open **Settings → Developers → Add API Key**, and put the key and its secret into `KASM_API_KEY` and `KASM_API_KEY_SECRET`. A new key has no permissions, and every launch fails without them. Edit it and add these on the tab **Permissions**:

| Permission | What NineLives does with it |
| :--- | :--- |
| `User` and `Users Auth Session` | Starts, checks and ends sessions. |
| `Images View` | Finds the images of the browsers. Not needed when you name them with `KASM_FIREFOX_IMAGE_ID` and the like. |
| `Sessions View` | Notices when a session has already ended, so that its place is free again. |

### Trusting the certificate of Kasm

NineLives only talks to a Kasm server whose certificate it can verify, and there is no setting to skip the check. A new Kasm server, also the one of the overlay, has signed its certificate itself, so every launch fails with `502`. Give Kasm a certificate that your organisation trusts, or save the certificate (or the one of your own authority) in a folder and name the folder in `docker-compose.override.yml`:

```bash
mkdir -p certs
openssl s_client -connect kasm.example.com:443 -servername kasm.example.com </dev/null | openssl x509 > certs/kasm.crt
openssl x509 -in certs/kasm.crt -noout -subject -ext subjectAltName -fingerprint -sha256   # compare it with the server
```

```yaml
services:
  ninelives-api:
    environment:
      SSL_CERT_DIR: /etc/ssl/certs:/certs
    volumes:
      - ./certs:/certs:ro
```

The name in `KASM_BASE_URL` must be one of those in the certificate. With several `-f` options, Compose does not read the override file by itself: add `-f docker-compose.override.yml`.

::: warning Upgrading a stack that already runs `docker-proxy`
Compose does not stop a service that moved into a profile, so the old proxy would keep running on the network it shares with Cyberbro. Remove it once, before `docker compose up`:

```bash
docker rm -f ninelives-docker-proxy
```

With the Neko backend, then start the stack with `--profile neko` to create it again on its own network.
:::

::: tip Legacy Docker / `m1k1o/neko` Fallback
If you need to revert to the legacy Docker/`m1k1o/neko` WebRTC chamber orchestrator instead of Kasm Workspaces CE, set `KASM_ENABLED=false` and start the stack with `docker compose --profile neko up -d`. The profile adds `tecnativa/docker-socket-proxy`, which only `ninelives-api` can reach, with `EXEC=0`, `SECRETS=0`, `IMAGES=0`, `VOLUMES=0`, `SYSTEM=0`, `SWARM=0`, and `BUILD=0`.

- Pull the images of the browsers first, because NineLives must not do it: `docker pull ghcr.io/m1k1o/neko/firefox:latest`, and the same for `chromium` and `tor-browser`. They have about 2 GB each.
- Set `NEKO_PUBLIC_BASE_URL` to `https://<your domain>/chambers`, and `NEKO_WEBRTC_NAT1TO1` to the IP address at which your analysts reach this host.
- The picture comes over UDP. Let the ports 52000 to 52199 through, or the page of a chamber keeps waiting for it.
- Chambers have the same address as the console here. The Caddy file of this repository [keeps them apart](/actions/detonation-chambers#chambers-of-the-neko-backend). Any other proxy has to do the same.
:::

Before you give it to your team, work through the [operations runbook](/getting-started/operations): the go-live checklist, monitoring, backup and upgrades.

## Option 3: Local .NET 11 Build, Unit Tests & Playwright E2E Suite

Requires the **.NET 11 SDK** and **Node.js 22+**.

```bash
# 1. Restore and run full .NET unit, SAML, RBAC & Threat-Model remediation tests
dotnet restore NineLives.slnx
dotnet test NineLives.slnx --configuration Release

# 2. Run all Playwright Chromium E2E enterprise journeys
#    (Zero-Leak Gate, SAML 2.0 XMLDSig, SocViewer, SocAnalyst, DetonationOperator,
#     PlatformAdmin, Sentinel HMAC + Replay TM-05, CSRF TM-04, Responsive, Guided Demo,
#     Case Inspector Drawer, and Admin Workspace Quarantine)
cd tests/e2e
npm ci
npx playwright install chromium
npm run typecheck
npx playwright test

# 3. Compile single-file .NET 11 Native AOT binary locally
cd ../..
dotnet publish src/NineLives.Api/NineLives.Api.csproj \
  -c Release \
  /p:PublishAot=true \
  /p:InvariantGlobalization=true \
  /p:StripSymbols=true
```

## Verifying Your Deployment

After startup, verify the health and audit-chain readiness endpoints. In production, only Caddy is published, so use your own address. The development stack answers at `http://localhost:8080`.

```bash
base=https://soar.example.com

# Check liveness, Native AOT status, and active detonation provider
curl -s "$base/healthz" | jq

# Verify SHA-256 hash-chain integrity (returns 200 when intact, 503 on tamper)
curl -s "$base/readyz" | jq

# Download SAML 2.0 Service Provider Metadata XML for Entra ID / IdP import
curl -s "$base/saml/metadata"
```

See the complete **[Configuration & Environment Variable Reference](/reference/configuration)** for every supported setting across `Security`, `Saml2`, `Kasm`, `Neko`, `Cyberbro`, `Sentinel`, and `Storage`.

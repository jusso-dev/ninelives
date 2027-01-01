# Install it

NineLives supports four ways to run: **Local Development with Built-In SAML 2.0 Test IdP**, **Production Hardened Docker Compose with Kasm Workspaces CE**, **[Disconnected / Offline Installation without Internet](/getting-started/offline-installation)**, and **Local .NET 11 Native AOT Build & Playwright E2E**.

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
| **Liveness Health Endpoint** | `http://localhost:8080/healthz` | Runtime, Native AOT status, and which integrations are switched on |
| **Readiness / Audit ledger Probe** | `http://localhost:8080/readyz` | Verifies SHA-256 audit hash-chain integrity (`503` on tamper) |
| **Local SAML 2.0 Test IdP** | `http://localhost:8081` | `user1` / `user1pass` → `SocAnalyst` · `user2` / `user2pass` → `PlatformAdmin` |

::: warning Development Overlay Only
`docker-compose.dev.yml` enables `Security__EnableDevBootstrapAuth=true` and `Security__RequireHttpsCookies=false`, and trusts a certificate whose private key is public. The stack listens on this computer only. Detonation chambers are simulated. **Never** include `docker-compose.dev.yml` in production deployments.
:::

## Option 2: Production Hardened Deployment (with Kasm Workspaces CE)

### What you need

| | |
| :--- | :--- |
| **Server** | Linux with **Docker Engine 28.0+** and **Docker Compose 2.33.1+** (required for network `gw_priority` isolation; older Compose versions fail with `Additional property gw_priority is not allowed`), 4 CPU cores and 8 GB of memory. The containers may use up to 5 GB together, and building the image needs some, too. A small reported email takes about 15 KB with its entries in the ledger, so the database stays small. Plan 20 GB of disk for images, logs and the database, plus your backups. |
| **Processor** | x86-64, or Arm. Cyberbro, which asks the threat intelligence services, only exists for x86-64. On Arm, Docker Desktop emulates it. On a server, `docker run --privileged --rm tonistiigi/binfmt --install amd64` adds that. Without it, everything but the lookups works, and the log of `cyberbro` says `exec format error`. |
| **Browsers for detonation** | A Kasm server on a host of its own, with *Firefox*, *Chromium* (or *Chrome*) and *Tor Browser* installed under **Workspaces**. For a trial, it can also run [on the same host](#kasm-on-the-same-host). Everything else works without it. A company needs a [paid licence](#what-it-costs). |
| **Name** | A DNS name such as `soar.example.com` for the server, and a certificate for it. |
| **In Microsoft Entra ID** | Somebody who may create an enterprise application. For Sentinel and Defender, also somebody who may give consent for the tenant. |

### What it costs

| | |
| :--- | :--- |
| **NineLives** | Nothing. It is open source under the MIT licence, and comes without support. |
| **Two servers** | One for NineLives, and one for Kasm |
| **Kasm Workspaces** | Its Community Edition is free for [tests, non-profit organisations and non-commercial use](https://docs.kasm.com/docs/reference/license), with up to five sessions. A company needs a paid licence for daily work. Without Kasm, everything works except the chambers. |
| **Threat intelligence** | Each service has its own terms. The free API of VirusTotal is for [non-commercial use](https://docs.virustotal.com/docs/difference-public-private). |
| **Azure**, with Sentinel | The runs of the Logic Apps, a Key Vault, and the volume of the audit ledger in Log Analytics, which is about 1 KB for each entry |
| **Microsoft licences** | Defender for Endpoint for blocks and searches on devices, Defender for Office 365 Plan 2 for searches in mailboxes. Both are in Microsoft 365 E5. |

Open these in your firewall:

| Direction | Port | What for |
| :--- | :--- | :--- |
| In | 443 TCP and UDP | The console and the API, for your team, Sentinel's playbooks and Prometheus |
| In | 80 TCP, from the internet | Only when Let's Encrypt makes the certificate |
| Out | 443 to `login.microsoftonline.com`, `graph.microsoft.com`, `api.security.microsoft.com`, `management.azure.com` and `*.ingest.monitor.azure.com` | Sentinel and Defender, when you turn them on |
| Out | 443 to the host in the address of your workflow | [Messages to Teams](/integrations/teams), when you want them |
| Out | 443 to your Kasm server | Detonation. The browsers of your analysts need to reach it, too. |
| Out | 80 and 443 to every website | Opening reported links, and the services that Cyberbro asks |
| Out | 443 to `ghcr.io` and `docker.io` | Images |

NineLives sends nothing to its authors. If your servers only reach the internet through a proxy, see [Behind an outbound proxy](/getting-started/operations#behind-an-outbound-proxy).

### In this order

1. **Download the release.** No Entire account is required; releases and container images are published on GitHub:

   ```bash
   git clone --branch v1.2.18 --depth 1 https://github.com/jusso-dev/ninelives.git
   cd ninelives
   ```

   Optionally verify the published container image before pulling it:

   ```bash
   gh attestation verify oci://ghcr.io/jusso-dev/ninelives:1.2.18 --repo jusso-dev/ninelives
   ```

2. **Settings.** Copy the template, and keep it readable for you alone:

   ```bash
   cp .env.example .env && chmod 600 .env
   openssl rand -base64 32   # the session key
   ```

   These are enough for the first start. Everything else in the template can wait:

   ```dotenv
   NINELIVES_VERSION=1.2.18
   SECURITY_SESSION_ENCRYPTION_KEY_BASE64=<the output of the command above>
   # The name of the server. The addresses for the sign-in follow from it.
   NINELIVES_DOMAIN=soar.example.com
   # Empty gets a certificate from Let's Encrypt. Without this line, Caddy signs one itself.
   CADDY_TLS_DIRECTIVE=
   # Your primary domain. It is never blocked or published, and the analysis notices who imitates it.
   DEFENDER_PROTECTED_DOMAIN=example.com
   ```

3. **Start it.** On x86-64 Linux, pull the published image and start the stack:

   ```bash
   docker compose pull && docker compose up -d --no-build
   ```

   On Arm (or when building from source), build the image locally instead: `docker compose up -d --build`.

   Then look at what NineLives says about its settings:

   ```bash
   docker logs ninelives-api 2>&1 | grep "Configuration warning"
   ```

   It warns that nobody can sign in yet. NineLives refuses to start in Production if the session key, API key, webhook secret, metrics/block-list token holds a `REPLACE_WITH_` placeholder, if `EnableDevBootstrapAuth=true`, or if `SAML2_IDP_SIGNING_CERT_PEM` uses the published development test IdP certificate.

4. **Sign-in.** Follow [the guide for Entra ID](/integrations/saml-entra-id#_3-configuring-microsoft-entra-id). It uploads the metadata of your running server, gives your team their roles, and ends with these lines for `.env`:

   ```dotenv
   SAML2_IDP_ENTITY_ID=https://sts.windows.net/<tenant-id>/
   SAML2_IDP_SSO_URL=https://login.microsoftonline.com/<tenant-id>/saml2
   SAML2_IDP_SLO_URL=https://login.microsoftonline.com/<tenant-id>/saml2
   SAML2_IDP_SIGNING_CERT_PEM=<base64 certificate body on one line>
   ```

   To convert a downloaded `.cer` or `.pem` file cleanly into a single-line value for `.env` (without breaking `.env` parsing on embedded newlines):

   ```bash
   grep -Ev '^-----(BEGIN|END) CERTIFICATE-----' idp-signing.cer | tr -d '\r\n'
   ```

   Whoever has the app role `NineLives.PlatformAdmin` is an administrator. There is no first account and no password.

5. **Detonation.** Create [an API key for Kasm](#an-api-key-for-kasm):

   ```dotenv
   KASM_BASE_URL=https://kasm.example.com
   KASM_PUBLIC_BASE_URL=https://kasm.example.com
   KASM_API_KEY=<key>
   KASM_API_KEY_SECRET=<secret>
   ```

6. **Apply** the settings with `docker compose up -d --no-build` (or `docker compose up -d` if built locally). It starts only what has changed. Sign in, open **System**, and choose **Check Connections**. Then launch a chamber.

7. **Connect** [Sentinel](/integrations/sentinel-soar), [Defender](/integrations/defender) and [threat intelligence](/actions/live-threat-intel) as you need them.

8. **Before you give it to your team,** work through the [operations runbook](/getting-started/operations): the go-live checklist, monitoring, backup and upgrades.

### First week with a reporting mailbox

1. On Monday give one administrator **PlatformAdmin**, two investigators **SocAnalyst**, one browser operator **DetonationOperator** and a reporting lead **SocViewer** for read-only review. Assign the matching [app roles](/integrations/saml-entra-id) in your identity provider. The lead needs SocAnalyst instead to correct decisions. Keep **SoarAutomation** for the playbook. Ask each person to sign in and check their access. If a person cannot sign in, check their assignment and the role claim before changing defaults.
2. Follow [Before you start](/integrations/sentinel-soar#_1-before-you-start) for the API key and [Playbook C](/integrations/sentinel-soar#playbook-c-emails-that-users-report-ninelives-reported-email-json) for a dedicated reporting mailbox. Test with a harmless message. Check the mailbox category and find the case by subject in **Cases**. If missing, check the playbook run, mailbox scope and key access. A retry with the same message ID should return the existing case.
3. Have one analyst acknowledge the report and another close it and [send the final reply](/actions/investigation-cases#answer-a-reporter). On Friday [review the first week](/actions/reports#review-the-first-week) with the team.

### A certificate of your own

Let's Encrypt has to reach the host from the internet. Otherwise, use a certificate from the authority of your organisation:

1. Put the certificate, followed by those of any intermediate authorities, into `tls/soar.crt`, and its key into `tls/soar.key`. Caddy runs with few rights and reads the key only when it belongs to `root`:

   ```bash
   sudo chown root:root tls/soar.key && sudo chmod 400 tls/soar.key
   ```

2. Give Caddy the folder in `docker-compose.override.yml`:

   ```yaml
   services:
     caddy:
       volumes:
         - ./tls:/tls:ro
   ```

3. Set `CADDY_TLS_DIRECTIVE=tls /tls/soar.crt /tls/soar.key` in `.env`, and run `docker compose up -d`.

Caddy does not notice a new file. After you have replaced the certificate, run `docker compose restart caddy`.

### An API key for Kasm

In Kasm, open **Settings → Developers → Add API Key**, and put the key and its secret into `KASM_API_KEY` and `KASM_API_KEY_SECRET`. A new key has no permissions, and every launch fails without them. Edit it and add these on the tab **Permissions**:

| Permission | What NineLives does with it |
| :--- | :--- |
| `User` and `Users Auth Session` | Starts, checks and ends sessions, and keeps quarantined ones. |
| `Images View` | Finds the images of the browsers. Not needed when you name them with `KASM_FIREFOX_IMAGE_ID` and the like. |
| `Sessions View` | Notices when a session has already ended, so that its place is free again. |

### Trusting the certificate of Kasm

NineLives only talks to a Kasm server whose certificate it can verify, and there is no setting to skip the check. A new Kasm server has signed its certificate itself, so every launch fails with `gave no secure connection` and `UntrustedRoot`. Give Kasm a certificate that your organisation trusts, or save the certificate (or the one of your own authority) in a folder and name the folder in `docker-compose.override.yml`:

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

When Kasm gets another certificate later, save it the same way and run `docker compose restart ninelives-api`. NineLives reads the folder only when it starts.

The name in `KASM_BASE_URL` must be one of those in the certificate. Otherwise the message ends with `RemoteCertificateNameMismatch`. In a certificate that Kasm has made itself, the name is that of its host, which `-subject` shows after `CN=`.

The browsers of your analysts open Kasm too, so they need to trust the certificate as well.

### Kasm on the same host

`docker-compose.kasm.yml` adds Kasm to the stack. It runs in a privileged container, so somebody who breaks out of a browser session is on the host of NineLives. Use this for a trial, or in a lab.

1. Set these in `.env`, with your own domain. Leave the API key as it is for now.

   ```dotenv
   # From now on, every "docker compose" command includes Kasm. Add ":docker-compose.override.yml" if you have one.
   COMPOSE_FILE=docker-compose.yml:docker-compose.kasm.yml
   KASM_BASE_URL=https://kasm:8443
   KASM_PUBLIC_BASE_URL=https://soar.example.com:8443
   ```

2. Start Kasm alone, and read the token of its setup wizard:

   ```bash
   docker compose up -d kasm
   docker logs ninelives-kasm 2>&1 | grep -A1 "setup token"
   ```

3. The wizard sets the password of the administrator, so only the host itself reaches it. From your computer, use a tunnel, and open `https://localhost:3000/#token=<token>`:

   ```bash
   ssh -L 3000:localhost:3000 you@soar.example.com
   ```

   Choose the passwords, and *Firefox*, *Chromium* and *Tor Browser* as workspaces. The installation downloads several gigabytes.

4. Sign in at `https://soar.example.com:8443` as `admin@kasm.local`, create [the API key with its permissions](#an-api-key-for-kasm), and put it into `.env`.

5. Let NineLives trust the certificate. The first command takes it directly from Kasm, and the second must show `CN=kasm`:

   ```bash
   mkdir -p certs && docker exec ninelives-kasm cat /opt/kasm/current/certs/kasm_nginx.crt > certs/kasm.crt
   openssl x509 -in certs/kasm.crt -noout -subject
   ```

6. Start the rest with `docker compose up -d --build`, and launch a chamber. The chamber opens in a new tab, where each browser asks once whether to trust the certificate of Kasm.

7. [Close your network to the sessions](/getting-started/operations#what-a-browser-session-can-reach).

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
- Apply the host firewall rules in [Architecture → Neko chambers](/architecture/overview#production-linux-host-firewall-hardening-docker-user) (`iptables`, `ufw`, `firewalld`, or `nftables` using `DROP` or ICMP `REJECT`, blocking both TCP and UDP). On air-gapped or perimeter-firewalled hosts without direct access to `1.1.1.1:443`/`8.8.8.8:443` or an `OUTBOUND_PROXY_URL`, also set `NEKO_FIREWALL_PROBE_TARGET` (e.g. `10.0.0.53:53` or your corporate proxy `ip:port`) so the firewall probe can positively verify that chambers cannot reach your internal network.
- The picture comes over UDP. Let the ports 52000 to 52199 through, or the page of a chamber keeps waiting for it.
- Chambers have the same address as the console here. The Caddy file of this repository [keeps them apart](/actions/detonation-chambers#chambers-of-the-neko-backend). Any other proxy has to do the same.
:::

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
# Also with firefox, or with webkit, the engine of Safari:
# npx playwright install firefox && NINELIVES_E2E_BROWSER=firefox npx playwright test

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

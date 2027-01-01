<p align="center">
  <img src="./docs/assets/ninelives-banner.png" alt="NineLives: Burn a life, not an endpoint. The overview of the console with cases that wait for an owner." width="100%" />
</p>

# NineLives

**Triage and browser isolation for security teams that work with Microsoft Sentinel and Defender.**

[![Documentation](https://img.shields.io/badge/Docs-GitHub_Pages-0B5CD7)](https://jusso-dev.github.io/ninelives/)
[![Microsoft Sentinel](https://img.shields.io/badge/Microsoft-Sentinel-0B5CD7)](./docs-site/integrations/sentinel-soar.md)
[![Microsoft Defender](https://img.shields.io/badge/Microsoft-Defender_XDR-0B5CD7)](./docs-site/integrations/defender.md)
[![SAML 2.0](https://img.shields.io/badge/SSO-SAML_2.0-0B5CD7)](./docs-site/integrations/saml-entra-id.md)
[![.NET 11 Native AOT](https://img.shields.io/badge/.NET_11-Native_AOT-101F38)](https://dotnet.microsoft.com/)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-101F38)](./LICENSE)

When someone reports a suspicious email, NineLives inspects the message, supported attachments and selected links. Analysts see a verdict, the evidence behind it and recorded gaps. They can open a page in a separate browser and request that the session be destroyed after use.

| | |
| :--- | :--- |
| **Triage** | Reported emails, files, links and text become cases, with a verdict, the reasons for it, and the MITRE ATT&CK techniques behind it. Incidents from Sentinel arrive on their own. |
| **Isolation** | Firefox, Chromium or Tor Browser in [Kasm Workspaces](https://www.kasmweb.com/), with a time limit and quarantine. NineLives requests teardown and retries known failures with a workspace ID. Confirm uncertain outcomes on the Kasm host. |
| **Response** | Configured integrations can send findings to Sentinel, search licensed Defender data for selected indicators and email copies, and request blocks on managed devices. Check the search limits and the response from Microsoft. |
| **Evidence** | A verifiable hash chain records successful sign-ins, full case reads, case changes, chamber operations and server-side export requests. Empty CEF pages and pages containing only the requester’s own `audit.export` entries add no entry. Repeated refusals are sampled. Every signed-in role can read all cases. A `case.read` entry identifies the account requesting cases, indicators or reply drafts. It cannot prove a person saw it. Queue summaries, local printing and receipt of a download are outside that record. Cases can be exported as HTML, STIX 2.1 or JSON. |

**What it is not:** NineLives reads files and never runs them, so it does not replace a sandbox that shows what a program does. A chamber is a browser for links. There is one server with one database, and no cluster. For a company, the browsers need a [paid licence of Kasm](#status-and-help).

[Quickstart](#quickstart) · [Documentation](https://jusso-dev.github.io/ninelives/) · [Threat model](./docs/THREAT_MODEL.md) · [Changelog](./CHANGELOG.md)

[![What phishing triage should have been: play the film, 51 seconds](./docs/film/cover.png)](https://films.middler.io/ninelives)

[Watch the film](https://films.middler.io/ninelives) (51 seconds) — [what is real in it, what is made up, and the music credit](./docs/film/README.md).

## The console

| Every verdict comes with its reasons | The queue, with what is urgent first |
| :---: | :---: |
| ![An open case with the reasons for its verdict](./docs-site/public/screenshots/04-case-inspector-drawer.png) | ![The queue of cases with verdicts and risk scores](./docs-site/public/screenshots/17-investigation-cases-queue.png) |

| Disposable browsers | Who has met an indicator, and what is blocked |
| :---: | :---: |
| ![The list of isolated browsers](./docs-site/public/screenshots/03-kasm-chambers-and-cases.png) | ![Devices and users that met the indicators of a case](./docs-site/public/screenshots/21-exposure-and-response.png) |

| An isolated Firefox, streamed from Kasm Workspaces | A record that shows when somebody changes it |
| :---: | :---: |
| ![A Firefox session in Kasm Workspaces with its control panel open](./docs-site/public/screenshots/07-live-kasm-firefox-workspace.png) | ![The audit ledger with an entry opened](./docs-site/public/screenshots/06-audit-and-rbac.png) |

## Architecture

![Analysts reach NineLives through Caddy, and the disposable browsers directly on the server of Kasm. NineLives opens links itself, and asks threat intelligence through Cyberbro and Squid.](./docs/diagrams/architecture.svg)

One program with a SQLite database, Caddy in front, Cyberbro for threat intelligence, and Kasm on a server of its own. The guide has [the networks and the firewall](./docs-site/architecture/overview.md), [ARCHITECTURE.md](./docs/ARCHITECTURE.md) the code, and the [threat model](./docs/THREAT_MODEL.md) what can go wrong.

## What it does

| | |
| :--- | :--- |
| **Emails and files** | Reads them without running anything: attachments in archives and disk images, Office, PDF, OneNote, shortcuts, scripts, QR codes, and the original of a forwarded or reported email. Each verdict has its reasons, and a list of what could not be checked. |
| **Links** | The server checks eligible links and follows permitted redirects. It refuses private addresses. Review skipped links, early stops and any missing page or certificate evidence. |
| **Threat intelligence** | [Cyberbro](https://github.com/stanfrbd/cyberbro) asks VirusTotal, AbuseIPDB, ThreatFox, Google Safe Browsing and others, with your keys |
| **Disposable browsers** | Kasm sessions record the initial target and who was issued access. Later browsing and destinations are outside the NineLives ledger. |
| **Teamwork** | A queue with owners, grouped identical campaign reports, shared handover notes, conflicts that nobody overlooks, reports of the same email closed together with individual drafted answers per reporter, and figures for a month |
| **Microsoft Sentinel** | Three playbooks for incidents, alerts and [emails that people report in Outlook](./docs-site/integrations/sentinel-soar.md). Comments, indicators and a copy of the ledger go back. |
| **Microsoft Defender** | Who has met an indicator or got the same email, blocks on devices that Defender for Endpoint manages, and removing emails. [Each needs a permission of its own.](./docs-site/integrations/defender.md) |
| **Microsoft Teams** | [A message](./docs-site/integrations/teams.md) about a dangerous case that nobody has yet |
| **Sign-in** | SAML 2.0 with Entra ID or another provider, and five roles |
| **Audit ledger** | Each entry includes the previous hash. See [which operations are recorded and sampled](./SECURITY.md#what-protects-what) before using it as evidence. |
| **Exports** | A case as a report, STIX 2.1 or JSON, the queue as CSV, the ledger as CSV or CEF |

CI exercises keyboard navigation and automated axe checks on the overview, case drawer, queue and other console views. The dark theme gets a contrast check. Human screen-reader testing and a complete WCAG 2.2 AA assessment are still outstanding.

## Status and help

Releases, source archives and attested container images (`ghcr.io/jusso-dev/ninelives`) are published on [GitHub](https://github.com/jusso-dev/ninelives/releases), and what changed for you is in the [changelog](./CHANGELOG.md). It is a project of one person, without commercial support. Ask questions and report problems as [issues](https://github.com/jusso-dev/ninelives/issues), and vulnerabilities as [SECURITY.md](./SECURITY.md) says.

**Try the parts that you need in your own tenant before you rely on them.** See [Verification evidence](./docs-site/getting-started/evidence.md) for the exact commit, end-to-end test results, and what remains untested. So far, they were tested like this:

| Part | Tested with |
| :--- | :--- |
| The console, the API, the ledger, backups and upgrades | Automated tests, Chromium, Firefox and WebKit (the engine of Safari), and the containers as they are shipped |
| Sign-in | A test identity provider, and not with a real Entra ID tenant |
| Sentinel and its playbooks | Stand-ins for Azure. The queries were checked with Microsoft's own parser. |
| Defender, also the search in mailboxes and removing emails | Stand-ins that answer as Microsoft's documentation says |
| Messages to Teams | A stand-in |
| Kasm Workspaces | A real server with an earlier version, and a stand-in since |
| Cyberbro | The real program, without keys for the services behind it |

**How good the verdicts are** was measured for ordinary mail and files, and [not for real phishing](./docs-site/getting-started/overview.md#how-good-are-the-verdicts). Reports shows it for your own cases.

**What it costs to run** is in the [quickstart](./docs-site/getting-started/quickstart.md#what-it-costs). NineLives itself is free, but Kasm's Community Edition is only for tests, non-profit organisations and non-commercial use.

## Where the code is

Primary development is hosted on [Entire](https://entire.com/et/jusso-dev/ninelives). Releases, documentation, container images (`ghcr.io/jusso-dev/ninelives`), and security advisories are published on [GitHub](https://github.com/jusso-dev/ninelives) so teams can install NineLives without an Entire account.

## Quickstart

### Option 1: Docker Compose (Local Development + Built-In SAML 2.0 Test IdP)

```bash
git clone https://github.com/jusso-dev/ninelives.git
cd ninelives

# Copy environment template (never commit .env!)
cp .env.example .env

# Launch full stack + local test SAML 2.0 IdP on http://localhost:8081
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

- **NineLives API & SOC Console:** `http://localhost:8080`
- **Health Endpoint:** `http://localhost:8080/healthz`
- **Local SAML 2.0 IdP:** `http://localhost:8081` (`user1`/`user1pass` -> `SocAnalyst`, `user2`/`user2pass` -> `PlatformAdmin`)

### Option 2: Production (with Kasm Workspaces)

```bash
cp .env.example .env
# 1. Pin NINELIVES_VERSION=1.2.18 and set SECURITY_SESSION_ENCRYPTION_KEY_BASE64=$(openssl rand -base64 32)
# 2. Configure NINELIVES_DOMAIN, SAML2_* (Entra ID), SENTINEL_*, and the API of Kasm:
#    KASM_ENABLED=true
#    KASM_BASE_URL=https://kasm.example.com
#    KASM_PUBLIC_BASE_URL=https://kasm.example.com
#    KASM_API_KEY=...
#    KASM_API_KEY_SECRET=...
#    CADDY_TLS_DIRECTIVE=        (empty: a certificate from Let's Encrypt instead of one that Caddy signs itself)
# Upgrading an older stack? Remove its Docker socket proxy first: docker rm -f ninelives-docker-proxy
docker compose pull && docker compose up -d --no-build
# On Arm (AWS Graviton, Apple Silicon) or to build from source instead: docker compose up -d --build
```

The [quickstart](./docs-site/getting-started/quickstart.md) has the settings for the first start, the permissions of the API key, and how to [run Kasm on the same host](./docs-site/getting-started/quickstart.md#kasm-on-the-same-host) for a trial.

> **Upgrading from v1.1.1 (or v1.1.0)?** Follow the [upgrade steps](./docs-site/getting-started/operations.md#upgrade) and **redeploy `deploy/sentinel/NineLives-Reported-Email.json`** in Azure — container upgrades do not update Logic App playbooks.

### Option 3: Build & Test Locally with .NET 11 SDK & Playwright E2E

```bash
dotnet restore NineLives.slnx
dotnet test NineLives.slnx --configuration Release

# Run full Playwright Chromium E2E suite (enterprise journeys: SSO, RBAC, detonation, quarantine, Sentinel HMAC, case handling, reported emails, responsive layout)
cd tests/e2e
npm ci
npx playwright install chromium
npm run typecheck
npx playwright test
# Also with firefox, or with webkit, the engine of Safari:
# npx playwright install firefox && NINELIVES_E2E_BROWSER=firefox npx playwright test

cd ../..

# Test the production container image (Native AOT, read-only, no capabilities, behind Caddy)
docker build -t ninelives:ci-test . && scripts/smoke-container.sh ninelives:ci-test

# Run every CI workflow step and security audit on a clean checkout of HEAD
scripts/verify-ci.sh

# Compile Native AOT binary locally
dotnet publish src/NineLives.Api/NineLives.Api.csproj \
  -c Release \
  /p:PublishAot=true \
  /p:InvariantGlobalization=true \
  /p:StripSymbols=true
```

## API

Everything that the console does, scripts can do with an API key and the same roles. The [reference](./docs-site/reference/api.md) has every endpoint, its permission and its errors.

## Documentation

The [guide](https://jusso-dev.github.io/ninelives/) is for everybody who works with NineLives, by role and by task. Its source is in [`docs-site/`](./docs-site/).

- **Operate it:** [checks before you go live, monitoring, backup, upgrades](./docs-site/getting-started/operations.md) and [every setting](./docs-site/reference/configuration.md)
- **Connect it:** [Entra ID](./docs-site/integrations/saml-entra-id.md), [Sentinel](./docs-site/integrations/sentinel-soar.md), [Defender](./docs-site/integrations/defender.md), [Teams](./docs-site/integrations/teams.md)
- **Approve it:** [threat model](./docs/THREAT_MODEL.md), [security](./SECURITY.md) and [personal data](./docs-site/architecture/personal-data.md)
- **Change it:** [the code](./docs/ARCHITECTURE.md) and the [design of the console](./design.md)

## Licence

MIT Licence. Copyright (c) 2026 Justin Middler (`jusso-dev`). See [`LICENSE`](./LICENSE).

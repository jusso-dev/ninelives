# Verification evidence

What was tested for **v1.1.1** (building on published `v1.1.0` commit `bac9d0b` plus Test Round 1 real-user and adversarial hardening fixes on 29 December 2026), the observed results, and what remains untested.

## Automated checks

| Check | Scope | Result |
| :--- | :--- | :--- |
| **.NET Release build & unit/security suite** | `dotnet build` + `dotnet test NineLives.slnx -c Release` (static analysis, SAML XMLDSig, RBAC, pre-binding auth enforcement, SSRF, chamber lifecycle, startup hardening, 191 ordinary business texts, nested reports, HTML report completeness, audit hash chain) | Pass (0 warnings, 0 failures) |
| **C# formatting** | `dotnet format NineLives.slnx --verify-no-changes` | Pass |
| **Native AOT publish & Playwright E2E** | Compiled single-file Native AOT binary tested with all 18 Playwright browser journeys (Chromium; Firefox & WebKit last verified on `599ec67`) | Pass |
| **Sentinel ARM templates & playbooks** | `scripts/check-sentinel-templates.py` & `scripts/test-sentinel-playbooks.py` | Pass |
| **Container hardening smoke suite** | `scripts/smoke-container.sh` (non-root chiseled image, read-only rootfs, `cap_drop: [ALL]`, template-secret refusal, Caddy security headers & token redaction, hostile chamber isolation, Squid SSRF egress blocks, Kasm TLS pinning, Docker socket proxy, live backup/restore) | Pass |
| **Dependency & secret audits** | `dotnet list package --vulnerable --include-transitive`, `npm audit` (`docs-site`, `tests/e2e`), tracked-file secret scan, Compose security invariants, Caddyfile validation, `shellcheck scripts/*.sh` | Pass (0 vulnerabilities, 0 leaked secrets) |
| **Documentation site build** | `npm --prefix docs-site run docs:build` | Pass |

## Production end-to-end walkthrough & Test Round 1

Run against fresh published-release installations following [Install it](/getting-started/quickstart) and [Operate it](/getting-started/operations), using stand-ins for Microsoft (Entra ID, Graph, Defender), Kasm Workspaces (stateful TLS stand-in), and a custom-certificate SAML 2.0 IdP:

| Scenario | Result |
| :--- | :--- |
| **Refusal of unsafe production config** | NineLives exited with code `1` and refused to start when given `REPLACE_WITH_*` secrets or the published development `test-saml-idp` certificate (raw, PEM, or PEM with comments). |
| **Published `v1.1.0` image verification** | Verified SLSA provenance (`gh attestation verify`), unauthenticated GHCR pull (`ghcr.io/jusso-dev/ninelives:1.1.0`), fresh install from GitHub tag `v1.1.0`, `/healthz` (`isNativeAot: true`), `/readyz` (`200`), `/metrics` (`401`/`200`), `/saml/metadata`, Caddy CSP/HSTS headers, and live `--backup -`. |
| **Real-user SOC shift** | Exercised live in Chromium: multi-email shift (nested forwarded `.eml`, attachment-less email, false-positive correction), case takeover & "Changes by others" notification, Kasm chamber launch/open/burn, Defender 3-mailbox soft-delete and single-mailbox `Put Back` (`moveToInbox`), HTML report export, Admin SAML misconfiguration error page, role demotion while signed in + immediate session revocation under **Access control**, and **Audit ledger** date/outcome filtering. Found and fixed 3 user issues in `v1.1.1`: HTML reports now include removed/restored uncertain copies, `"Reported Phishing:"` and multi-level nested forwarded emails keep reporter linkage, and closing a tab with unsaved notes warns via `beforeunload`. |
| **Adversarial & security checks** | Tested live against `v1.1.0`: browser UI & HTML report XSS/Bidi encoding (held), CSV formula neutralization (held), 17 SSRF edge cases including decimal/hex/octal/IPv6-mapped/NAT64/6to4/WireServer/single-label/userinfo (all 17 blocked), chamber network isolation and 7 Squid SSRF blocks (held), 10 SAML attacks including XSW, replay, cross-browser login CSRF, XXE, expiry, wrong audience, and open-redirect `RelayState` (all held), cross-origin CSRF `Origin` check (blocked `403`), RBAC across all 4 roles and scoped API keys (held), 15-level nested `.eml` and 30 MiB zip bomb (bounded, never `Benign`), email HTML comment / zero-width / SVG / `data:` URI / padding checks (none called `Benign`), and modified/deleted-row SQLite backup restore refusal (refused exit `1`). Found and fixed 1 security issue in `v1.1.1`: authentication and RBAC now run before Minimal API JSON body binding so unauthenticated, revoked, or low-role callers receive `401`/`403` instead of `400` schema errors. |
| **Crash recovery, outages, backup/restore & upgrade** | Across two `SIGKILL` crashes of `ninelives-api` (a `Terminating` chamber during a Kasm destroy outage and a 1-minute TTL chamber expiring while crashed), the startup reaper destroyed both sessions in `<1s` and wiped `accessUrl` in SQLite. Cyberbro/Microsoft outages degraded safely and recovered cleanly. Live `--backup -` and `--restore -` preserved data and the audit hash chain. Upgrading from a local pre-release `1.0.9` build to `1.1.0` preserved all cases, chambers, and the 61-entry hash chain. |

After tagging `v1.1.1`, `.github/workflows/release.yml` runs `scripts/smoke-container.sh` on the published `linux/amd64` container image, attests its build provenance, and publishes `ghcr.io/jusso-dev/ninelives:1.1.1`.

## What is untested

- **Live Microsoft 365 / Azure tenant:** Entra ID SAML sign-in, Logic Apps execution in Azure, Sentinel comment/TI write-back, Sentinel DCR audit shipping, and Defender live hunting/blocking/mailbox removal were tested against stand-ins, not a real Microsoft tenant.
- **Live commercial Kasm Workspaces server:** Chamber orchestration was tested against a stateful TLS Kasm stand-in (and an earlier Kasm CE server); a trial against your own Kasm server and host firewall rules is required before go-live.
- **Live Microsoft Teams workflow channel:** Tested against a stand-in, not a live Teams tenant.
- **External threat intelligence API keys:** Cyberbro ran live on the internal network without commercial third-party keys (VirusTotal, AbuseIPDB, ThreatFox, Google Safe Browsing, MDE).
- **Real-world phishing corpus & third-party penetration test:** Verdicts were measured on synthetic business/phishing samples, and no external security audit has been performed.

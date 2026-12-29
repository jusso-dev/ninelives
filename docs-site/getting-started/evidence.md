# Verification evidence

What was tested for **v1.1.0** (built on commit `0741c56` plus the v1.1.0 hardening and release documentation changes on 29 December 2026), the observed results, and what remains untested.

## Automated checks

| Check | Scope | Result |
| :--- | :--- | :--- |
| **.NET Release build & unit/security suite** | `dotnet build` + `dotnet test NineLives.slnx -c Release` (static analysis, SAML XMLDSig, RBAC, SSRF, chamber lifecycle, startup hardening, 191 ordinary business texts, audit hash chain) | Pass (0 warnings, 0 failures) |
| **C# formatting** | `dotnet format NineLives.slnx --verify-no-changes` | Pass |
| **Native AOT publish & Playwright E2E** | Compiled single-file Native AOT binary tested with the 18 Playwright browser journeys (Chromium; Firefox & WebKit last verified on `599ec67`) | Pass |
| **Sentinel ARM templates & playbooks** | `scripts/check-sentinel-templates.py` & `scripts/test-sentinel-playbooks.py` | Pass |
| **Container hardening smoke suite** | `scripts/smoke-container.sh` (non-root chiseled image, read-only rootfs, `cap_drop: [ALL]`, template-secret refusal, Caddy security headers & token redaction, hostile chamber isolation, Squid SSRF egress blocks, Kasm TLS pinning, Docker socket proxy, live backup/restore) | Pass |
| **Dependency & secret audits** | `dotnet list package --vulnerable --include-transitive`, `npm audit` (`docs-site`, `tests/e2e`), tracked-file secret scan, Compose security invariants, Caddyfile validation, `shellcheck scripts/*.sh` | Pass (0 vulnerabilities, 0 leaked secrets) |
| **Documentation site build** | `npm --prefix docs-site run docs:build` | Pass |

## Production end-to-end walkthrough

Run against a fresh installation following [Install it](/getting-started/quickstart) and [Operate it](/getting-started/operations), using stand-ins for Microsoft (Entra ID, Graph, Defender), Kasm Workspaces (stateful TLS stand-in), and a custom-certificate SAML 2.0 IdP:

| Scenario | Result |
| :--- | :--- |
| **Refusal of unsafe production config** | NineLives exited with code `1` and refused to start when given `REPLACE_WITH_*` secrets or the published development `test-saml-idp` certificate. |
| **Fresh production install** | Came up healthy in ~6 seconds (`isNativeAot: true`), `/readyz` returned `200`, `/metrics` returned `401` anonymously and `200` with `SECURITY_METRICS_TOKEN`. |
| **SAML 2.0 sign-in & 4-role RBAC** | `SocViewer`, `SocAnalyst`, `DetonationOperator`, and `PlatformAdmin` signed in via XMLDSig assertions from a freshly generated IdP certificate; unauthorised endpoints returned `403`. |
| **Outlook report → verdict → removal** | `NineLives-Reported-Email.json` playbook analysed a reported credential-phishing email (`Malicious`, risk 95) and marked it in the mailbox; `SocAnalyst` found 3 certain copies and was refused `403` on removal; `PlatformAdmin` soft-deleted all 3 in one Graph call; case closed and HTML report & standalone `scripts/verify-ledger.py` verified on CEF and `audit.jsonl`. |
| **Disposable browser open, burn & crash recovery** | `DetonationOperator` launched and opened a Firefox chamber in the Kasm stand-in (holding simulated cookies/downloads), then burned it: Kasm returned `404 Gone` with 0 live sessions and NineLives refused further tokens. Across two `SIGKILL` crashes of `ninelives-api` (one with a `Terminating` chamber after a Kasm destroy outage, one with a 1-minute TTL chamber expiring while crashed), the immediate startup reaper destroyed both sessions in `<1s` on restart. Direct SQLite inspection confirmed all 3 burned chambers had an empty `accessUrl`. |
| **Service outage & recovery** | Stopping `cyberbro` and failing Microsoft caused **Check Connections** and `ninelives_connection_failing` to report the failure while triage and Defender degraded safely without 5xx errors; both recovered cleanly when restarted. |
| **Live backup & restore** | `--backup -` succeeded while running; `--restore -` rolled back a post-backup case, preserved pre-backup cases and chambers, recorded `platform.restore`, and kept the SHA-256 hash chain valid. |
| **Upgrade with existing data** | Upgrading the running container from a local pre-release `1.0.9` image to `1.1.0` preserved all cases, burned chambers, and a valid 61-entry audit hash chain. |

After tagging `v1.1.0`, `.github/workflows/release.yml` runs `scripts/smoke-container.sh` on the published `linux/amd64` container image, attests its build provenance, and publishes `ghcr.io/jusso-dev/ninelives:1.1.0`.

## What is untested

- **Live Microsoft 365 / Azure tenant:** Entra ID SAML sign-in, Logic Apps execution in Azure, Sentinel comment/TI write-back, Sentinel DCR audit shipping, and Defender live hunting/blocking/mailbox removal were tested against stand-ins, not a real Microsoft tenant.
- **Live commercial Kasm Workspaces server:** Chamber orchestration was tested against a stateful TLS Kasm stand-in (and an earlier Kasm CE server); a trial against your own Kasm server and host firewall rules is required before go-live.
- **Live Microsoft Teams workflow channel:** Tested against a stand-in, not a live Teams tenant.
- **External threat intelligence API keys:** Cyberbro ran live on the internal network without commercial third-party keys (VirusTotal, AbuseIPDB, ThreatFox, Google Safe Browsing, MDE).
- **Real-world phishing corpus & third-party penetration test:** Verdicts were measured on synthetic business/phishing samples, and no external security audit has been performed.

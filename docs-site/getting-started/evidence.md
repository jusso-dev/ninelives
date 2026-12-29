# Verification evidence

What was tested for **v1.2.1** (on 30 December 2026), the observed results, and what remains untested.

## Automated checks

For `v1.2.1`, every check below was run on a clean `git archive` checkout of the exact release commit via `scripts/verify-ci.sh`. In GitHub Actions, `.github/workflows/ci.yml` runs on pull requests and pushes to `main`, `.github/workflows/security-audit.yml` runs weekly and on demand, and `.github/workflows/release.yml` runs `scripts/smoke-container.sh` before publishing a release image:

| Check | Scope | Result |
| :--- | :--- | :--- |
| **.NET Release build & unit/security suite** | `dotnet build` (`TreatWarningsAsErrors`) + `dotnet test NineLives.slnx -c Release` (3,879 tests covering static analysis, SAML XMLDSig, RBAC, pre-binding auth enforcement, SSRF, chamber lifecycle & End Sessions cutoff, Neko firewall probe & launch refusal, cross-case duplicate Defender removal refusal, 40-report campaign grouping, open-redirect smuggling resistance, display-name greeting normalization, 191 ordinary business texts, nested reports, HTML report completeness, audit hash chain) | Pass (0 warnings, 0 failures) |
| **C# formatting** | `dotnet format NineLives.slnx --verify-no-changes` | Pass |
| **Native AOT publish & Playwright E2E** | Compiled single-file Native AOT binary tested with all 18 Playwright browser journeys in Chromium (`NINELIVES_API_BINARY`), plus all 18 journeys in Firefox and WebKit against the managed Release build (`NINELIVES_API_DLL`), including WCAG 2.2 AA accessibility and keyboard-only journeys | Pass (Chromium, Firefox & WebKit) |
| **Sentinel ARM templates & playbooks** | `scripts/check-sentinel-templates.py` & `scripts/test-sentinel-playbooks.py` (including 1,200-report campaign flood scheduling) | Pass |
| **Container hardening smoke suite** | `scripts/smoke-container.sh` (non-root chiseled image, read-only rootfs, `cap_drop: [ALL]`, template-secret refusal, Caddy security headers, token redaction & `detonation_net` `403` isolation, hostile chamber isolation, Squid SSRF egress blocks, Kasm TLS pinning, Docker socket proxy, live backup/restore) | Pass |
| **Dependency & security audits** | `dotnet list package --vulnerable --include-transitive`, `npm audit` (`docs-site`, `tests/e2e`), Compose security invariants (`gw_priority`, isolated networks), Caddyfile validation, `shellcheck scripts/*.sh` | Pass (0 vulnerabilities) |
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

When `v1.2.1` is tagged, `.github/workflows/release.yml` builds the `linux/amd64` container image (`ninelives:release-test`), runs `scripts/smoke-container.sh` against it, and only on success pushes and attests `ghcr.io/jusso-dev/ninelives:1.2.1`.

## Test Round 3

Run against fresh installations of the published `v1.2.0` image (`ghcr.io/jusso-dev/ninelives:1.2.0`) on a dedicated Linux VM (`Docker 29.5.2`, `Compose 5.8.0`) with a custom-certificate SAML 2.0 IdP, real `ghcr.io/m1k1o/neko/firefox:latest`, stateful stand-ins for Kasm, Cyberbro, Microsoft Entra/Graph/Defender, Sentinel, and Teams, and Playwright Chromium:

| Tried | Result |
| :--- | :--- |
| **205-report campaign wave + 3 newsletters + 1 more-dangerous same-subject mail + 1 user-note report in Chromium** | Dangerous attachment mail and user-note report stood out separately; newsletters grouped cleanly. **Fixed:** `+N more` count showed `+197` instead of `+202` on a 205-report row and checking the row silently selected 200 without noting the 5 remaining reports; both now show exact counts and cap notices. |
| **Corporate display-name greetings (`Jane Smith <jsmith@...>`) & short-word mailboxes (`it@...`)** | **Fixed:** Display-name greetings (`Hello Jane,`) and `it@...` previously shattered identical campaigns into separate rows; `EmailFingerprint` now normalizes outer-report display names while excluding common stopwords and security-relevant nouns. |
| **Fresh Linux Neko install with forgotten host firewall rules** | Start-up probe detected missing `INPUT`/`DOCKER-USER` rules in `<1s` and cleared cleanly once the documented `iptables` rules were applied. **Fixed:** `DetonationOperator` previously saw no warning in **Detonation chambers** and could launch an unfirewalled chamber; NineLives now shows a warning banner to `chambers:launch` roles and refuses launches (`503 SandboxNotIsolated`, audited) until rules pass. |
| **Open-redirect & fragment smuggling into harmless campaign groups (`?to=https://evil.invalid`, `%68%74%74%70%73%3a%2f%2f`, `?dest=evil.invalid/steal`, `#https://evil.invalid`, `?next=/steal`)** | **Fixed:** All collided with harmless links on ordinary domains because query/fragment was stripped unconditionally. Embedded URLs, schemes, paths, and external domain/file values now remain part of `EmailFingerprint`. |
| **Full disk (`/data` 1 MB tmpfs), Cyberbro down/500/nonsense HTML/nonsense JSON/empty results, Defender timeout halfway through removal, Teams timeout** | Held: no verdict ever became `Benign` when checks failed or returned nonsense; full disk returned `503 StorageUnavailable` with a plain-English message; timed-out Defender removal stayed retryable and appeared as unconfirmed in HTML reports. |
| **Hostile XSS/Bidi/CSV-formula text in handover notes, group titles, and reply drafts; low-role RBAC (`ReadOnlyAuditor`, `DetonationOperator`, `SocAnalyst`) on new `v1.2.0` endpoints** | Held: `window.__xss` never fired across grouped queue, inline expand, or drawer; CSV formulas prefixed with `'`; HTML reports encoded and stripped Bidi; all unauthorized role calls returned `403` and colleague-assigned cases stayed untouched in bulk close. |
| **Cross-case duplicate-removal guard abuse, chamber pool exhaustion (`5/5` + 6th rejected `503`), End Sessions concurrent burn, and old SAML/chamber tokens after `--restore -`** | Held: cross-case duplicate removal refused `400` naming prior case, put-back re-enabled removal cleanly, 6th chamber returned `503 ChamberLimitReached`, End Sessions burned all 5 Kasm sessions concurrently freeing the pool immediately, and restoring a pre-End-Sessions backup into the same volume kept both the old SAML session and old chamber `ephemeralToken` rejected (`401 SessionEnded`). |

## Hardening & campaign grouping verification (v1.2.0)

Verified via clean-checkout CI runs (`scripts/verify-ci.sh`), container smoke tests (`scripts/smoke-container.sh`, including live backup & restore), Playwright journeys in Chromium, Firefox, and WebKit, and pre-upgrade database backfill tests:

| Area | Result |
| :--- | :--- |
| **End Sessions chamber cutoff & revocation** | Verified: ending a user's sessions persists their session cutoff across restarts and restores, rejects previously issued chamber tokens and cookies, tracks direct `forward_auth` chamber openings, destroys all `Running` and `Provisioning` chambers concurrently (leaving quarantined chambers locked), and reports degraded outcomes with manual cleanup instructions when an interrupted launch has no upstream ID. |
| **Caddy `detonation_net` isolation & Neko firewall probe** | Verified in `scripts/smoke-container.sh` and unit tests: requests originating from `detonation_net` receive `403` from Caddy while `frontend_net` traffic (`gw_priority: 100` vs `0`) reaches console and `/healthz`; `NekoFirewallChecker` probes both `INPUT` and `DOCKER-USER` rules at start-up and on **Check Connections**, reporting missing or unverifiable rules cleanly. |
| **Cross-case duplicate Defender email removal guard** | Verified: trigger-maintained `case_removed_emails` table with crash-safe backfill and Unicode case-insensitive recipient lookup refuses duplicate soft-deletes across different cases of the same campaign (`400` naming actor, timestamp, and case ID) while keeping put-back, unconfirmed removals, and fresh >1-hour mailbox searches retryable. |
| **Campaign queue grouping, handover notes & per-reporter replies** | Verified by unit and integration tests (including a 40-report phishing campaign) and by Playwright browser journeys (Chromium, Firefox, and WebKit, exercising a 3-report campaign with two identical reports and one differing report): identical untouched or jointly handed-over reports collapse into one queue row (`Group identical reports`), differing links/verdicts, reporter messages, and individually edited/annotated cases stand out separately, shared handover notes (`Added a handover note`) keep campaigns grouped without backdating `FirstLookUtc`, single and bulk campaign closures preserve per-reporter reply drafts (with unverified senders returning `to: null` in the replies API), and legacy open/closed/custom-titled reported-email cases backfill automatically on upgrade. |

## Test Round 2

Run against a fresh installation of the published `v1.1.1` image, with stand-ins for Microsoft, a SAML identity provider with its own certificate, and real Neko chambers (Chromium). Six people signed in through SAML in a browser.

| Tried | Result |
| :--- | :--- |
| **Handing 23 open cases to the next shift**, also with the keyboard only | Held. The person who takes over sees them under **Changed by others** and **Assigned to you**. Space on "select all", one Tab and Enter lead to the bulk actions. |
| **A connection that is lost during a removal, and a second tab** | The removal went through and was recorded. **Fixed:** the second tab asked Defender again, and the case then named the second administrator. |
| **A wrong verdict after removal and blocking:** reopen, close as false positive, put back while Microsoft fails, retry | Held. The closing form offers to remove the block and to put the emails back. |
| **A manager's report for last month, and one case for a client** | Held. **Export Without Notes** says what was done, including a block that is still active. |
| **Expired client secret, a new SAML certificate, moving to another host** | Secret and certificate held. **Fixed:** the guide for moving did not name your own certificates and override file. |
| **A flood of 1,200 copies of one report** | **Fixed:** a different report behind them waited hours, because the playbook took the oldest first. |
| **A real email of a colleague reported to have it deleted** | The email was Benign, but the confirmation did not say so. **Fixed:** it does now. |
| **A chamber whose browser is taken over:** API, Cyberbro, Docker proxy, other chambers, metadata, private addresses | Held. Without the [documented firewall rules](/architecture/overview#production-linux-host-firewall-hardening-docker-user), it reaches the internet and the services of the host directly; with them, only through Squid. It can open the console's own address like any visitor. |
| **What one investigation leaves for the next** | Neko chambers leave nothing behind. **Fixed:** Kasm sessions now never load a persistent profile. Tested with a stand-in, not with a real Kasm server. |
| **Pages that show a scanner something harmless** (built by scripts, or waiting for a click) | Held: none was Benign. The link inspector presents itself as a current browser. |
| **Hostile text in the Teams card, the Sentinel comment and the reply to the reporter** | Held: addresses are defanged and formatting is stripped. |

## What is untested

- **Live Microsoft 365 / Azure tenant:** Entra ID SAML sign-in, Logic Apps execution in Azure, Sentinel comment/TI write-back, Sentinel DCR audit shipping, and Defender live hunting/blocking/mailbox removal were tested against stand-ins, not a real Microsoft tenant.
- **Live commercial Kasm Workspaces server:** Chamber orchestration was tested against a stateful TLS Kasm stand-in (and an earlier Kasm CE server); a trial against your own Kasm server and host firewall rules is required before go-live.
- **Live Microsoft Teams workflow channel:** Tested against a stand-in, not a live Teams tenant.
- **External threat intelligence API keys:** Cyberbro ran live on the internal network without commercial third-party keys (VirusTotal, AbuseIPDB, ThreatFox, Google Safe Browsing, MDE).
- **Real-world phishing corpus & third-party penetration test:** Verdicts were measured on synthetic business/phishing samples, and no external security audit has been performed.

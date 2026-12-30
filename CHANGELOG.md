# Changelog

What changes for the people who run NineLives, use its API or act on its verdicts. The commits have the details.

## 1.2.10 (2026-12-31)

Patch release from Test Round 11 (auditing Round 10 fallout across non-standard web-port phishing links and redirects, outbound proxy outages and HTTP `407` sign-in challenges, and mid-stream export revocation completeness; real-user journeys for an analyst returning after three weeks of leave, a SOC lead explaining a missed phishing case to management, and a `PlatformAdmin` taking over an installation with no handover; and adversarial probes for BiDi-spoofed/misleading emails, chamber credential/evasion traps, and read-only/unauthenticated chamber-authorization oracles against published `v1.2.9`).

### Before you upgrade

- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.
- **No breaking changes from `v1.2.9`.** Optional new setting: `Security__AllowedOutboundWebPorts__0` (default empty) lets a `PlatformAdmin` allow extra public web ports beyond `80, 443, 8080, 8443` while keeping all internal-IP and non-web infrastructure port blocks enforced.

### Security & Detection Hardening

- **Closed chamber existence and quarantine oracle on `GET /api/v1/chambers/{chamberId}/authorize`.** Unauthenticated callers and read-only keys (`SocViewer`) previously received distinct `404 NotFound`, `403 ChamberQuarantined`, `403 ChamberUnavailable`, and `401 Unauthorized` responses before credentials were validated. `HandleChamberAuthorize` now verifies the chamber token, chamber cookie, or `chambers:access` session **before** looking up the chamber, returning uniform `401`/`403` to unauthorized callers regardless of whether the chamber exists, is running, or is quarantined.
- **Unicode bidirectional override detection (`NL-MAIL-017 Email_Uses_Direction_Override`) and stripping.** Emails (`.eml` and `.msg`) using hidden Unicode directional override or isolate characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`, including HTML numeric entities) in headers, subjects, body, or attachment names now trigger a `High`-severity rule mapped to MITRE ATT&CK `T1036.002` (*Right-to-Left Override*) so stealth BiDi-spoofed messages cannot end as `Unknown (0/100)` or `Benign`. Overlong subjects (>180 chars) are truncated in the email summary finding so real alerts stay visible, and BiDi/invisible characters are stripped from manual case titles, comments, and extracted URLs.
- **Detonation chamber credential-trap and sandbox-evasion safety notice in the console.** The **Detonation chambers** view and **Open Chamber** toast now remind analysts never to enter real passwords or MFA codes inside a chamber and note that some phishing kits detect sandboxes and serve harmless decoys.

### Fixed

- **Non-standard web-port links (`SsrfGuard`, `CaseExplainer`, and configurable `Security:AllowedOutboundWebPorts`).** Redirects from standard ports (`:80`/`:443`) to non-standard ports (e.g., `:8444`) previously kept `httpStatusCode = 302`, causing **Not Checked** (`CaseExplainer.ListGaps`) to stay empty. Every SSRF-blocked link (direct or redirected) now appears explicitly under **Not Checked** explaining that the link was not opened, why, and how to inspect it safely (Threat Intelligence lookup, isolated external browser, or allowing a legitimate public port via `Security:AllowedOutboundWebPorts` while well-known non-web service ports such as `22`, `25`, `2375`, `3306`, `6379`, and `10250` and all private/internal IPs stay refused).
- **Outbound proxy HTTP `407` authentication detection and automatic outage recovery.** `ConnectionChecker` previously opened only a raw TCP socket to `OUTBOUND_PROXY_URL`, reporting green even when the proxy demanded authentication (`HTTP 407 Proxy Authentication Required`), and `ConnectionWatchService` did not watch `Outbound proxy` so a 2-minute outage stayed red until manually re-checked. `CheckOutboundProxyAsync` now sends a minimal `HEAD http://invalid.invalid/` probe (with Basic `Proxy-Authorization` when credentials are set in the proxy URL) to catch `HTTP 407` refusals, and `ConnectionWatchService` runs a non-blocking startup probe plus 2-minute automatic recovery retries for failing connections including `Outbound proxy`.
- **Mid-stream export interruption is now unmistakable in `GET /api/v1/audit/export/cef?complete=true`.** Complete CEF exports now send `X-NineLives-Last-Sequence-Id` in the response headers before streaming begins, and if an administrator ends the caller's session mid-download, NineLives writes `# INCOMPLETE: NineLives stopped this export at sequence <N> of <M> because the session ended.` before aborting the stream.
- **Returning from leave (`GET /api/v1/cases/changes?days=1..90`).** **Changed by others** previously hardcoded a 14-day window, hiding colleague reassignments and closures from week 1 of a 3-week leave. Added `?days=1..90` (default `14`) and a lookback selector (`Last 14 / 30 / 60 / 90 days`) in Overview so analysts returning from extended leave can see everything colleagues changed or reassigned while they were away.
- **Missed-phishing management review (`CaseReport` & Case Drawer).** HTML investigation reports (`GET /api/v1/cases/{caseId}/export/report`) and the Case Detail drawer now surface the **First closed** / **Earlier decision before reopening** details (when, by whom, initial classification, automated verdict/risk at the time, and comment) plus how many other users reported the same email (`otherCampaignReports`) alongside mailbox search results.
- **Admin takeover visibility in **System** (`GET /api/v1/system`).** Added **Background jobs** (`jobs` — every scheduled background loop and its cadence/state) and **Secrets and credentials** (`secrets` — presence and environment-variable names only, never values) plus `Allowed outbound web ports` under **Settings in force**, paired with a **"Taking over an installation (no handover)"** checklist in [PlatformAdmin](/roles/platform-admin).

## 1.2.9 (2026-12-31)

Patch release from Test Round 10 (auditing Round 9 fallout across sibling campaign redaction, 200-case nightly re-check bursts in **Changed by others**, and `createdFrom` vs `createdAfter` script documentation; real-user first-time Linux installation with custom TLS cert/outbound proxy/stand-in SAML IdP mistakes, 400-report phishing exercise + lookalike attack, and mid-shift departed analyst handover; and adversarial SSRF odd-port/IPv6/DNS-rebinding, exercise imitation, and mid-download session-revocation probes against published `v1.2.8`).

### Before you upgrade

- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.

### Security & Detection Hardening

- **SSRF guard now restricts outbound link inspection and chamber targets to standard web ports (`80`, `443`, `8080`, `8443`).** `SsrfGuard.ValidateUrlAsync` previously permitted any TCP port `1–65535`, allowing `PhishingInspector` to open connections (and burn 10-second timeouts) against non-web ports such as `:22`, `:25`, `:2375`, `:6379`, and `:10250`. Both initial links and redirect hops are now blocked unless their port is `80`, `443`, `8080`, or `8443` (matching `deploy/squid/squid.conf`'s `Safe_ports`).
- **Mid-download `End Sessions` revocation now aborts streaming full-ledger exports (`GET /api/v1/audit/export/cef?complete=true`) and blocks in-flight CSV exports.** `ExportWholeLedgerAsync` now re-checks `ISessionRevocationStore` before each 1,000-entry batch and aborts the HTTP response immediately if an administrator ended the user's sessions mid-download; `GET /api/v1/cases/export.csv` and `GET /api/v1/audit/export.csv` also re-check session revocation right after the query finishes before returning data.

### Fixed

- **Nightly `Re-check Links` bursts on hundreds of old closed cases no longer evict urgent active cases from `Changed by others`.** `GET /api/v1/cases/changes` previously let 200 closed-case re-checks fill all 50 slots and push live open-case reassignments and colleague notes completely off the feed. Bulk campaign re-checks (`Re-checked …`, `Case verdict raised to …`) now collapse into one entry per campaign (`(N identical reports)`), and active/direct colleague changes are always prioritized ahead of closed-case automated re-check alerts (with `Malicious` re-checks ranked ahead of `Suspicious`).
- **Large phishing exercises (>200 identical reports) no longer bury a real lookalike attack inside `others` or dead-end `Reply to Reporters` at 200.** `GET /api/v1/cases/{caseId}/same-email` previously counted identical reports beyond the 200-case batch limit as `others` (`"200 more open reports differ"`), masking a single real lookalike attack. It now queries open untouched campaign matches directly, returning `moreIdentical` separately from truly differing `others`. `GET /api/v1/cases/{caseId}/same-email/replies` now orders unanswered reporters first and returns `unansweredTotal`, so marking the first 200 verified reporters answered immediately loads the remaining waiting reporters instead of stalling on already-answered rows.
- **Shift-handover follow-up filters for unsent reporter replies and half-done email removals.** Added `needsFollowUp=reply` (closed reported-email cases whose reporter has not yet been answered) and `needsFollowUp=removal` (cases with partial, unconfirmed, or failed Defender mailbox removals while copies remain in mailboxes) to `GET /api/v1/cases/queue`, `GET /api/v1/cases/export.csv`, and the **Cases → Status → Needs follow-up** menu so a team lead covering for a departed analyst can find every pending reply and incomplete removal in two clicks.
- **`Remove Personal Details` now warns explicitly when sibling cases in the same campaign still hold copies.** `POST /api/v1/cases/{caseId}/redact-personal-data` now records the count of untouched sibling campaign cases in the `X-NineLives-Other-Campaign-Cases` response header, the case activity note, and the `case.personal_data.redacted` ledger entry (`otherCampaignCasesNotChanged`), and the console shows a warning toast reminding the administrator to review sibling cases in **Cases (All statuses)**.
- **Outbound proxy (`OUTBOUND_PROXY_URL`) validation, visibility, and reachability check.** Startup validation now warns in logs and **System → Settings to correct** when `OUTBOUND_PROXY_URL` (`HTTPS_PROXY`/`HTTP_PROXY`) is missing its `http://`/`https://` scheme or points to container loopback (`127.0.0.1`/`localhost`) without ever echoing embedded credentials; **System → Settings** now displays the sanitized proxy address; and **System → Check Connections** probes TCP reachability to the configured proxy.

## 1.2.8 (2026-12-30)

Patch release from Test Round 9 (auditing `v1.2.7`'s personal-data redaction across every storage/export/replay surface, pre-redaction backup restore, closed-case `Re-check Links` escalation, 1,500-case upgrade backfill & `SIGKILL` recovery, night-shift 40-report Playwright handover, month-end/DST management report reconciliation, and adversarial campaign-hijack / insider / explanation-steering / stolen-SOAR-key probes against published `v1.2.7`).

### Before you upgrade

- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.

### Fixed

- **Personal-data redaction now also scrubs Manual/Sentinel case titles and uploaded filenames across the case, search index, exports, and SOAR replays.** `POST /api/v1/cases/{caseId}/redact-personal-data` previously left non-email case titles (such as `"Impossible travel for …"`) and uploaded filenames (`artifactAnalyses[].fileName`, `containedIn`, `rawInput`) untouched, allowing employee names to remain in **Cases** search, CSV/HTML/STIX exports, and `externalId` SOAR replays. Redaction now replaces all case titles with neutral placeholders (`Reported email (personal details removed)`, `Sentinel incident #N (personal details removed)`, or `Case (personal details removed)`) and renames artifacts to `redacted-N.<ext>` (updating `containedIn`, `rawInput`, and filename mentions in `findings`/`reasons`) while preserving file hashes, threat indicators, rules, verdicts, chambers, Defender blocks, and analyst decisions. [Personal data](docs-site/architecture/personal-data.md) and the confirmation dialog now explicitly list every field that stays on purpose (including threat URLs that may carry tracking parameters and the immutable audit ledger).
- **`--restore` now warns and records when restoring a backup brings back previously redacted personal details.** `DatabaseMaintenance.CompareAsync` previously warned only about `case.delete` (`deletedCasesThatAreBack`) and was silent when a backup predated `case.personal_data.redacted`. Restoring now lists every affected case ID on stderr (advising the operator to repeat **Remove Personal Details**) and records `redactedCasesThatAreBack` in the `platform.restore` audit entry.
- **Re-checking links on a closed harmless case that now looks harmful alerts the analyst who closed it.** `CaseChange.For` (`GET /api/v1/cases/changes`, shown under **Overview → Changed by others**) now surfaces `Re-checked …: Malicious`/`Suspicious` (as well as `Inspected` and `Looked up` findings) to the analyst who originally closed the case, and the console displays a prominent warning toast reminding the analyst to review and reopen the case if needed.
- **Monthly management reports, Cases date filters, and Download CSV now agree across exact midnight UTC boundaries.** Added inclusive `createdFrom` (`>=`, matching `closedFrom` and `/api/v1/reports/period`'s `from`) to `GET /api/v1/cases/queue` and `GET /api/v1/cases/export.csv`, and switched **Cases → From** and **Reports → Download CSV** from strict `createdAfter` (`>`) to `createdFrom` (`>=`) so cases created at `00:00:00Z` on the first day of a period are no longer counted in **Reports** while silently omitted from **Cases** and CSV exports. `createdAfter` remains strictly exclusive (`>`) for script cursor pagination.

## 1.2.7 (2026-12-30)

Patch release from Test Round 8 (checking `v1.2.5`/`v1.2.6`'s distinct-hash cap, fail-closed timeouts, and pre-`v1.2.4` `.ics` calendar invitations; real-user 6-month operator, messy analyst mail, and Privacy Officer SAR/redaction journeys; and adversarial SSRF, Neko chamber-to-chamber lateral isolation, spoofed reporting, stolen API key / revoked session, and mid-flight `SIGKILL` chamber residue tests against published `v1.2.6`).

### Before you upgrade

- **Automatic start-up search-index rebuild:** On first start after upgrading to `v1.2.7`, NineLives automatically rebuilds the `case_values` search index in 200-case batches to include stored email body text (`artifactAnalyses[].email.text`), `Reply-To` headers (`email.replyTo`), and pasted manual text (`rawInput`), so Privacy Officer Subject Access Request searches find people mentioned anywhere inside a case. No manual migration is required; [take a backup first](docs-site/getting-started/operations.md#backup).
- **Pre-`v1.2.4` calendar invitation (`.ics`) cases:** NineLives now detects stored `Benign` `.ics` cases that had no links opened (created in `v1.2.3` or earlier) automatically at start-up and surfaces them in **System → Settings to correct** and as a banner in **Cases** (**Show Them**). Open each listed case and click **Re-check Links** (`POST /api/v1/cases/{caseId}/recheck-links`) to inspect its links while preserving any previously recorded `FirstResolution`.
- **Legacy Neko users (`KASM_ENABLED=false`, `NEKO_DRY_RUN_MODE=false`):** See [Architecture → Neko chambers](docs-site/architecture/overview.md#production-linux-host-firewall-hardening-docker-user) for the optional chamber-to-chamber lateral isolation override (`com.docker.network.bridge.enable_icc: "false"` plus host `DOCKER-USER` allow rules limited to `caddy <-> chamber:8080` and `chamber -> egress-proxy:3128`) so a compromised browser container cannot reach sibling chambers on `10.219.3.0/26`.
- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.

### Added

- **Safe personal-data redaction on open or closed cases (`POST /api/v1/cases/{caseId}/redact-personal-data`).** A `PlatformAdmin` (`cases:delete`) can now click **Remove Personal Details** below **Details** on any case — even while the case is `Open` with a running detonation chamber, active Defender indicator blocks, or removed mailbox copies — to erase the reporter's name and message, email headers/subject/body preview, `IocType.Email` indicators, pasted `rawInput`, Defender exposure sightings, non-removed mailbox copies, `"Reported by ..."` activity lines, and `campaignKey` while keeping threat indicators, file hashes, verdicts, chambers, Defender blocks, and analyst decisions intact. Uses `PRAGMA secure_delete=ON`, truncates the WAL, schedules free-space cleanup on next start, and records `case.personal_data.redacted` in the SHA-256 ledger (keeping only scrubbed references for actively removed mailbox copies so Defender can still return them within 30 days).
- **Pre-`v1.2.4` `.ics` surfacing & one-click `Re-check Links` (`POST /api/v1/cases/{caseId}/recheck-links`).** `GET /api/v1/cases/queue` now returns `uncheckedCalendarInvites` and supports `needsRecheck=ics` (also supported on `/api/v1/cases/export.csv`), `GET /api/v1/system` warns when any pre-`v1.2.4` `Benign` `.ics` case still has unchecked links, **Cases** shows a banner with **Show Them**, and the case drawer offers **Re-check Links** (`inspect:url` and `cases:update`) to inspect unchecked (or all) HTTP/HTTPS links and update verdict/reasons while keeping `Status`, `Resolution`, and `FirstResolution` intact (auditing `case.links.rechecked`).

### Fixed

- **Case search now finds text stored in email bodies, `Reply-To` headers, and pasted manual input.** `CaseIndex` previously omitted `artifactAnalyses[].email.text`, `artifactAnalyses[].email.replyTo`, and `rawInput`, causing Privacy Officer SAR searches for names or employee IDs that appeared only in an email body or manual paste to return `0` matches. All three are now indexed and kept in sync by SQLite triggers (and removed immediately when personal details are redacted).
- **Fail-closed analysis timeouts now name the timed-out part, list unread files, and tell the analyst what to do next.** Added `ArchiveProblem.TimedOut` so archives that run out of time are no longer mislabeled as `ArchiveProblem.Limit` (`"went beyond the limits for one upload"`). `StaticArtifactAnalyzer` and `ArchiveFiles.DescribeProblems` now name the specific timed-out file, list up to 5 unread archive entries or email attachments (with `+N more`), prevent `CaseExplainer` from collapsing distinct timed-out parts into `(2 times)`, and tell the analyst to upload the file again when the server is less busy or upload unread items separately.

## 1.2.6 (2026-12-30)

Follow-up performance hardening from live verification of published `v1.2.5` against the Round 7 10 MB uniform hex-character and nested ZIP-bomb workloads.

### Security & Detection Hardening

- **Eliminated remaining multi-megabyte uniform-text scanning hotspots in `IocExtractor` and `Lures`.** Replaced `Sha256Regex`/`Sha1Regex`/`Md5Regex` lookbehind regex scans in `IocExtractor.Extract` with a single linear `O(N)` span scan (`ExtractHexHashes`), short-circuited delimiter-gated regex passes (`://`, `%`, `@`, `.`, `:`) when the delimiter is absent, skipped `Lures.InFile` regex passes on pure-letter padding runs (`>100` ASCII letters with no links or phone numbers), and enforced `AnalysisBudget.IsOutOfTime` fail-closed in `FindRequests` and `StaticArtifactAnalyzer.AnalyzeFile` (recording an `AnalysisGap` whenever a file times out). Together with `v1.2.5`'s `EncodedText` linear hex scanner, warm `IocExtractor.Extract` on 4 MB of `'A'`s dropped from `565 ms` to `43 ms`, and full `StaticArtifactAnalyzer.Analyze` on 10 MB of `'A'`s dropped from `1.19s` to `0.53s` on native hardware (and `10 MB` of `'Z'`s to `0.19s`).

## 1.2.5 (2026-12-30)

Patch release from Test Round 7 (regression audit of `v1.2.4`'s cloaking exemptions, pre-upgrade `.ics` cases, audited Cyberbro live-proxy routes, and `/readyz` under short storage hiccups; real-user 60-report shift handover, 2-day-later false-positive reversal, and monthly team-lead reporting in Playwright Chromium; and adversarial hostile-mail availability, output injection, colleague-targeting, and insider tampering tests against published `v1.2.4`).

### Before you upgrade

- **Pre-`v1.2.4` calendar invitation (`.ics`) cases:** Cases created in `v1.2.3` or earlier from `.ics` calendar invitations keep their stored `Benign` verdict after upgrading (their `Not checked` list says `The link was not opened.`). To re-check them after upgrading, search `.ics` in **Cases** (with status **All**), open any `Benign` `.ics` case whose **Not checked** list notes an unvisited link, and click **Inspect** on its indicator (or call `POST /api/v1/inspect/url` with `caseId`).
- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.

### Security & Detection Hardening

- **Closed brand-lookalike, unowned-ccTLD, and SSO-detour bypasses in repeat-check cloaking exemptions.** `PhishingInspector.AreExpectedRepeatDestinations` now checks `BrandImpersonation.Find` (including `Defender:ProtectedDomains` names and punycode IDN hosts) before applying the regional-TLD fallback—blocking lookalike pairs (`micros0ft.com` ↔ `micros0ft.de`, `xn--pypal-4ve.com` ↔ `xn--pypal-4ve.de`), unowned brand ccTLD pairs (`docusign.eu` ↔ `docusign.cn`), and unowned organisation ccTLD pairs (`contoso.co.uk` ↔ `contoso.de`). It also rejects SSO sign-in redirects whose origin impersonates a known brand or protected domain, whose redirect chain detours through an unrelated host, or whose query or fragment callback parameters (`redirect_uri`, `continue`, `returnUrl`, `retURL`, `startURL`, `post_logout_redirect_uri`, `wreply`, `RelayState`, etc.) on any hop point to an unrelated external domain.
- **Eliminated a 23-second plain-text / 46-second nested-ZIP CPU stall that could starve SOC triage.** Replaced `EncodedText.HexText()`'s backtracking regex (`[0-9A-Fa-f]{130,2000000}`) with a single-pass `O(N)` span scan and enforced `AnalysisBudget.IsOutOfTime` (failing closed with an `AnalysisGap` whenever triggered) across `EncodedText.Decode`, `ArchiveFiles.ReadContent`, and `StaticArtifactAnalyzer.AnalyzeContents`. A 10 MB uniform hex-character file and four concurrent 11 KB nested ZIP bombs now complete in under a second instead of stalling concurrent honest triage for ~46 seconds.
- **Audit redactor now redacts bare `token=`, `sig=`, `jwt=`, and `auth_token=` query secrets.** `Redactor.KeyValueSecretRegex()` now matches bare `token`, `sig` (e.g. Azure SAS signatures), `jwt`, and `auth_token` parameters alongside `access_token`/`password`/`secret`, preventing query-token leakage in `cyberbro.live_ui.analyze` and other audit entries while preserving host, path, and non-secret parameters.
- **Confirmed colleagues take priority as grouped campaign representatives and unverified senders are clearly labeled.** `SqliteAuditAndCaseStore.QueryCasesAsync` (`groupCampaigns=true`) now prefers verified reporters (`isReporterConfirmed: true`) when choosing a campaign group's representative row (so an unverified report cannot hijack a confirmed wave's representative slot), and the console appends `(unverified sender)` next to unverified reporters inside grouped queue rows.
- **Cases CSV export defangs untrusted URLs in titles, notes, reporter names, and reporter messages.** `GET /api/v1/cases/export.csv` now applies `CaseExplainer.DefangText` to `Title`, `Last note`, `Reported by`, and `Message of the reporter` alongside RFC 4180 formula escaping so spreadsheet clients (Excel, Google Sheets) cannot auto-linkify attacker URLs.

### Fixed

- **Reopening or overturning a closed case clears stale reporter-answered status and drafts a correction reply.** Reopening a closed case (`Closed` → `Open`/`InProgress`) or directly re-closing it with a different classification (`FalsePositive` → `TruePositive`) now clears `ReporterAnswer` (while preserving the earlier `Answered the reporter` entry in case history) so analysts see that the reporter needs a follow-up. `ReporterReply.For` now generates an `Update on your report:` draft noting that the finding has changed whenever the reporter had previously been answered before a decision reversal.
- **Bulk campaign handovers no longer flood `Changed by others`.** `SqliteAuditAndCaseStore.GetChangesByOthersAsync` (`GET /api/v1/cases/changes`) now collapses multiple changes sharing the same `campaignKey`, actor, and summary (such as assigning 60 identical reports with a handover note) into a single entry (e.g. `Added a handover note (60 identical reports)`), preventing a wave handover from pushing unrelated colleague changes past the 50-item cap.
- **Monthly management reports now surface reopened and overturned analyst decisions.** `PeriodReport` (`GET /api/v1/reports/period`) and `PeriodTotals` (`before`) now include `reopened` and `changedDecision` counts, and **Reports** notes them alongside automated verdict accuracy so team leads can report both automated and reversed analyst verdicts.

## 1.2.4 (2026-12-30)

Patch release from Test Round 6 (upgrading `v1.2.2 -> v1.2.3` with scoped API keys, 3,000-case search-index rebuild and mid-backfill `SIGKILL` recovery, repeat-check honest redirect sweep, Day-1 analyst browser workflow, lawyer/police evidence verification, Friday-night full-disk recovery, and adversarial phishing/oracle/lowest-rights/audit-hiding testing against published `v1.2.3`).

### Before you upgrade

- **Scoped Defender API keys without `cases:read`:** Starting in `v1.2.3`, Defender endpoints omit `exposure`, `emailCopies`, and `defenderBlocks` (`OnlyOutcome`) for API keys lacking `cases:read`. In `v1.2.4`, NineLives warns at start-up (and in **System**) for any API key scoped to `defender:hunt` or `defender:block` without `cases:read`; add `cases:read` if your automation reads those fields. The shipped Sentinel playbooks (`NineLives-AutoTriage-Phishing.json`, `NineLives-Malware-Detonation.json`, `NineLives-Reported-Email.json`) do not need `cases:read`.
- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.

### Security & Detection Hardening

- **Outbound phishing link inspections no longer leak W3C `traceparent`/`tracestate`/`baggage` headers.** `PhishingInspector.CreateHardenedHandler` now sets `ActivityHeadersPropagator = null`, removing the `.NET` distributed-tracing header that previously fingerprinted NineLives to any phishing server inspecting top-level navigation headers.
- **Calendar invitation (`.ics`) phishing links are now visited and never silently rated `Benign`.** `StaticArtifactAnalyzer.IsAboutItsLinks` now includes `Calendar Invitation` (`.ics`) files so their URLs are inspected when link inspection is enabled and rate `Unknown` (never `Benign`) when left unvisited.
- **Direct Cyberbro live-proxy submissions and exports are now recorded in the audit ledger.** `POST /analyze` now logs `cyberbro.live_ui.analyze` (scanning the full submitted payload, decoding form fields cleanly, and recording body size plus up to 50 defanged indicators sent to external engines) and `GET /export/{analysisId}` / `GET /api/results/{analysisId}` log `cyberbro.live_ui.export`, closing the pass-through audit blind spot for `enrich:cyberbro` callers.

### Fixed

- **Repeat link checks no longer raise false cloaking alarms on honest regional, brand, protected-domain, or SSO sign-in redirects.** `PhishingInspector.AreExpectedRepeatDestinations` now recognizes same-owner hosts, same-brand domains (respecting `BrandImpersonation`'s non-owned ccTLD exclusions), domains in `Defender:ProtectedDomains` (e.g. `contoso.com` ↔ `contoso.eu`), same non-brand vendor domains across `.com` and national ccTLDs (e.g. `vendor.com` ↔ `vendor.co.uk`/`.de`, excluding hosters and suspicious TLDs), and benign redirects from a non-hoster original link's own site to fixed single-host SSO identity providers (`login.microsoftonline.com`, `accounts.google.com`, `appleid.apple.com`, `login.salesforce.com`, etc.), while multi-tenant IdP subdomains, cross-tenant hosters, unowned brand/org TLDs, suspicious TLDs, and unrelated domain switches still raise `Benign` → `Suspicious`.
- **Standalone URL inspection and chamber launches now unwrap mail security link wrappers.** `IocExtractor.CompleteLink` now calls `LinkWrappers.Unwrap` (trimming wrapped whitespace) so pasting Microsoft Safe Links, Proofpoint, Barracuda, Symantec, Trend Micro, Sophos, Trellix, or Cisco wrapped links into `POST /api/v1/inspect/url`, **Check Link or Text**, or **Open Link in Chamber** inspects the real destination instead of falsely flagging the wrapper's hostname and cross-domain redirect.
- **`/readyz` reflects full-disk write failures and post-cleanup recovery immediately.** Live SQLite storage failures now update the cached storage health immediately (instead of waiting up to 30 seconds for the next probe), and the first successful write after freeing disk space clears the cached failure immediately.
- **Clearer operator and analyst guidance.** Added startup warnings for scoped Defender keys lacking `cases:read`, documented how analysts capture screenshots and URLs from sealed Neko chambers when downloads and clipboard sync are blocked, and documented freeing space before running `--backup -` on a 100%-full `/data` volume.

## 1.2.3 (2026-12-30)

Patch release from Test Round 5 (upgrading `v1.2.1 -> v1.2.2` on air-gapped networks, real-world international email charset sweep, concurrent multi-analyst & stale-tab testing, stand-in Microsoft integrations & outage burst recovery, Privacy Officer SAR/erasure workflow, and adversarial chamber, cloaking, scoped API key, and export testing against published `v1.2.2`).

### Before you upgrade

- **Automatic start-up search-index rebuild:** On first start after upgrading to `v1.2.3`, NineLives automatically rebuilds the `case_values` search index to add Microsoft Defender sighting users/devices, Defender email-copy recipients, and reporter names so privacy / Subject Access Request searches find every case holding data about an employee. No manual migration is needed; [take a backup first](docs-site/getting-started/operations.md#backup).
- **Updated `deploy/caddy/Caddyfile` (and `Caddyfile.homelab`):** Check out the `v1.2.3` tag (`git fetch --tags && git checkout v1.2.3`) and recreate Caddy (`docker compose up -d --no-build --no-deps --force-recreate caddy`) so the stricter chamber `Content-Security-Policy` (removing `allow-downloads`) and `Permissions-Policy` (blocking host clipboard sync and screen capture) take effect.
- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.

### Security & Sandbox Hardening

- **Scoped Defender and Sentinel API keys without `cases:read` no longer receive confidential case payloads.** `POST /api/v1/cases/{caseId}/defender/hunt`, `/defender/emails`, `/defender/block`, `/defender/unblock`, `/defender/emails/remove`, `/defender/emails/return`, and `POST /api/v1/sentinel/incidents/ingest` now apply `AnswerFor` (matching `PATCH /api/v1/cases/{caseId}`), returning only the outcome summary (`OnlyOutcome`) when the caller lacks `cases:read` instead of leaking raw inputs, indicators, email text, evidence, or analyst notes. Full roles (`SocAnalyst`+, `SoarAutomation`, and HMAC webhooks) are unaffected.
- **Hardened Neko chambers against chamber-to-analyst host clipboard, download, pop-up, and notification attacks.** `deploy/caddy/Caddyfile` removes `allow-downloads` from the `/chambers/*` CSP `sandbox` directive and adds `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), clipboard-write=(), display-capture=()` so a compromised chamber cannot push files into the analyst's host Downloads folder or read/overwrite the analyst's workstation clipboard on tab focus. `NekoChamberOrchestrator` also hardens Firefox and Chromium `policies.json` inside each chamber container to block pop-ups, browser notifications, password saving, and (in Chromium) file downloads.
- **Repeat link checks that switch destination domains now flag potential cloaking.** When a link is re-inspected on a case and resolves to a different registrable domain than an earlier inspection, `DetonationWorkflowService` records a finding noting the destination-host change and raises a `Benign` result to `Suspicious` (while keeping the stronger verdict/score if a malicious site was later taken down, and ignoring same-registrable-domain CDN host shifts).

### Fixed

- **Real-world international email charsets and identity `Content-Transfer-Encoding` variants no longer produce false `Unknown` verdicts.** `EmailParser` now recognizes standard mailer aliases (`cp932`, `ms932`, `cp936`, `cp949`, `cp950`, `big-5`, `euc_jp`, `euc_kr`, `macroman`, `windows1250`–`windows1258`, `win1250`–`win1258`, `iso8859-*`, `iso_8859-*`, `latin2`–`latin5`, `latin7`, `latin9`) and identity transfer-encoding variants (`7-bit`, `8-bit`, `none`, and parameter-suffixed headers such as `7bit; charset=utf-8`), while genuinely unknown or malformed charsets and encodings still fail closed as `Unknown`.
- **Privacy / Subject Access Request searches now find employees in Defender sightings, email copies, and reporter records.** `CaseIndex` now indexes `exposure.sightings[].user`, `exposure.sightings[].device`, `emailCopies.copies[].recipient`, and `reporter.name`, so searching an employee's address, name, or device in the queue finds cases where they appear only in Defender telemetry or mailbox copies.
- **Air-gapped Neko firewall warning includes concrete `NEKO_FIREWALL_PROBE_TARGET` examples.** The refusal message when no off-host reference target is reachable now includes concrete `ip:port` examples (`10.0.0.5:3128` or `192.168.1.1:53`) in logs, `/api/v1/system`, and the console banner.

## 1.2.2 (2026-12-30)

Patch release from Test Round 4 (legacy Neko firewall compatibility across `nftables`/`ufw`/`firewalld`/air-gapped hosts, day-1 analyst reopen & shift-lead monthly reporting walkthroughs, and adversarial malformed-email/TNEF/audit testing against published `v1.2.1`).

### Before you upgrade

- **Legacy Neko users on air-gapped or perimeter-firewalled hosts (`KASM_ENABLED=false`, `NEKO_DRY_RUN_MODE=false`):** NineLives now verifies that the host itself can reach at least one egress reference target before treating a chamber timeout as proof that `DOCKER-USER` (or equivalent forward filtering) is active. If your host has no direct internet access to `1.1.1.1:443` / `8.8.8.8:443` and no `OUTBOUND_PROXY_URL`, set `NEKO_FIREWALL_PROBE_TARGET` (`Neko:FirewallProbeTarget`, default empty) to an internal `ip:port` or `host:port` reachable from the host (such as your corporate DNS server, router, or proxy) so NineLives can confirm chambers cannot reach your internal network.
- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.

### Security & Sandbox Hardening

- **Eliminated three Neko firewall probe bypasses (air-gapped LAN exposure, partial `INPUT` rules, and TCP-only `DOCKER-USER`).** `NekoFirewallChecker` now: (1) confirms at least one reference target (`Neko:FirewallProbeTarget`, `OUTBOUND_PROXY_URL`, or `1.1.1.1:443`/`8.8.8.8:443`) is reachable from the host itself and fails closed if none is reachable so an air-gapped host without `DOCKER-USER` never silently passes; (2) probes up to 4 additional Docker bridge gateway IPs on the host (e.g. `docker0`, `frontend_net`) plus port `22` so partial `INPUT -d <detonation-gateway>` rules leaving other host IPs exposed are caught; and (3) probes raw UDP DNS (`1.1.1.1:53`, `8.8.8.8:53`) so TCP-only `DOCKER-USER` rules leaving raw UDP egress open are caught.
- **Unreadable `winmail.dat` (TNEF) containers and unrecognized email encodings can no longer look `Benign`.** `TnefFile.Read` now rejects truncated containers, trailing unread bytes, and invalid TNEF attribute levels with an `AnalysisGap` (`Unknown` verdict instead of `Benign`). `EmailParser` now flags unrecognized `Content-Transfer-Encoding` values and unrecognized character sets with an `AnalysisGap` (keeping verdict `Unknown` instead of `Benign` and excluding them from `EmailFingerprint` campaign grouping).

### Fixed

- **Alternative Linux firewalls (`iptables -j REJECT`, `ufw reject`, `firewalld`, `nftables`) and custom Docker bridge names work cleanly with the Neko firewall guard.** The probe now inspects Linux `IP_RECVERR` (`MSG_ERRQUEUE`) to distinguish firewall ICMP `DEST_UNREACH` rejections from unprotected host TCP RST replies, stopping false lockouts on properly protected `REJECT` hosts, and reads `com.docker.network.bridge.name` so warnings report the real kernel interface name instead of a nonexistent `br-<id>`.
- **Duplicate `Content-Transfer-Encoding` headers on `multipart/*` emails no longer hide attachments.** When a `multipart/*` part carries both `7bit` and `base64` (or `quoted-printable`), `EmailParser` now decodes with the actual transfer encoding instead of only the first header, unpacking hidden attachments cleanly; `DecodeBase64` also splits chunked padding followed by digit-only Base64 runs.

## 1.2.1 (2026-12-30)

Patch release from Test Round 3 (real-user campaign wave, fresh Linux Neko install, outage/full-disk stress, and adversarial testing against published `v1.2.0`).

### Before you upgrade

- **Legacy Neko users (`KASM_ENABLED=false`, `NEKO_DRY_RUN_MODE=false`):** NineLives now refuses to launch Neko chambers (`503 SandboxNotIsolated`) while the host `INPUT`/`DOCKER-USER` firewall probe reports missing or unverifiable rules. Apply the documented `iptables` rules (the next launch re-verifies automatically without a restart), or set `NEKO_ALLOW_UNVERIFIED_FIREWALL=true` (default `false`) only in non-production test environments without Linux `iptables`.
- **Existing `v1.2.0` campaign groups:** The `EmailFingerprint` improvements below apply to reports analysed after upgrading to `v1.2.1`. Existing stored fingerprints and pre-upgrade campaign groups remain unchanged unless those reports are re-analysed.
- **Upgrading from `v1.1.1` or `v1.1.0`?** You still **must** redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure for the newest-unread report scheduling fix.

### Security & Sandbox Hardening

- **Prevented open-redirect and fragment smuggling into harmless campaign groups (for newly analysed reports).** `EmailFingerprint` previously stripped all query strings and fragments from links on ordinary domains, allowing a dangerous link such as `?to=https://evil.invalid`, `?dest=evil.invalid/steal`, `?next=/steal`, `#https://evil.invalid`, `?to=tel%3A%2B12025550123`, or percent-encoded equivalents to share a `campaignKey` with a harmless email. Query strings and fragments are now stripped only when they carry harmless per-recipient tracking parameters (including percent-encoded recipient emails such as `?u=jsmith%40example.com`), while any embedded URL, URI scheme, path, IP literal, Unicode IDN, or external domain/file target stays part of the fingerprint (pre-upgrade stored fingerprints and groups are unchanged unless re-analysed).
- **Fail-closed Neko chamber launch guard & operator warning banner.** When `KASM_ENABLED=false` and `NEKO_DRY_RUN_MODE=false` and `Neko:AllowUnverifiedFirewall` is `false` (default), NineLives now surfaces the Neko firewall warning to `DetonationOperator` and `PlatformAdmin` directly in **Detonation chambers** (via `nekoFirewallWarning` on `GET /api/v1/auth/status` and `GET /api/v1/rbac/me`) and blocks launching Neko chambers (`POST /api/v1/chambers/launch` returns `503 SandboxNotIsolated`, audited as `chamber.launch.blocked`; case-creation and Sentinel auto-detonation record the refusal in `detonationError`) until the live firewall probe succeeds (passing probes are cached for 5 minutes and re-checked automatically).

### Fixed

- **Corporate display-name greetings and short-word mailboxes no longer shatter campaign groups.** `EmailFingerprint` now normalizes words from the outer report wrapper's display name (such as `Hello Jane,` for `Jane Smith <jsmith@example.com>`) so personalized phishing waves collapse cleanly, while excluding common short words (`it`, `hr`, `in`, `to`, etc.) and security-relevant nouns (`payroll`, `security`, `finance`, etc.) so mailboxes like `it@example.com` or `payroll@example.com` neither split campaigns nor strip meaningful words.
- **Accurate reporter counts and cap notices for campaign groups over 200 reports.** In the queue console, groups with more than 200 identical reports now compute `+N more` from the full `campaignCount` rather than the 200-item `groupedCases` slice, and both the selection bar and bulk-close confirmation explicitly tell analysts how many remaining reports stay in the queue for a second pass.

## 1.2.0 (2026-12-30)

Minor release adding campaign queue grouping with shared handover notes and per-reporter replies, cross-case duplicate email removal protection, immediate chamber cutoff on **End Sessions**, Caddy `detonation_net` isolation, and automatic start-up Neko firewall verification.

### Before you upgrade

- **Docker Engine 28.0+ and Docker Compose 2.33.1+ are required.** `docker-compose.yml` uses `gw_priority` on Caddy's networks so published host traffic always enters via `frontend_net` while `detonation_net` is refused with `403`.
- **Automatic start-up backfills:** On first start after upgrading from `v1.1.2` or earlier, NineLives automatically populates `campaignKey` (for open and closed reported-email cases, including manually-titled cases) and `case_removed_emails` (for cross-case duplicate removal protection) in bounded batches. No manual database migration is needed; [take a backup first](docs-site/getting-started/operations.md#backup).
- **Upgrading from `v1.1.1` or `v1.1.0`?** You **must** also redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure to receive the newest-unread report scheduling fix from `v1.1.2` (container upgrades do not update Logic App playbooks).

### Features

- **Identical campaign reports grouped into a single queue row.** Active cases reported from the same email campaign (matching whole-email fingerprint, sender, `Reply-To`, authentication, matched rules, static verdict, and case-level verdict) now collapse into one queue row (`groupCampaigns=true`, on by default in the console with a **Group identical reports** toggle) showing **`N identical reports`** and an inline **Show N reports** expand view. Any report that differs in content, sender, rules, or verdict, any report where a user wrote a message, or any case opened/worked on individually stands out as its own row. Selecting a grouped row lets analysts hand over all identical reports together with one shared **Handover note** (`POST /api/v1/cases/assign` now accepts optional `comment`, recorded as `Added a handover note` without backdating `FirstLookUtc`) — keeping them grouped for the next shift — or close them together (automatically chunked into 200-case batches with partial-failure reconciliation) while every reporter retains an individual reply draft and answer status (`GET /api/v1/cases/{caseId}/same-email/replies`). Existing open and closed reported-email cases are automatically backfilled with `campaignKey` in bounded batches at start-up.

### Security & Sandbox Hardening

- **Duplicate email removals are now refused across cases of the same campaign.** If a copy (`networkMessageId`, `recipient`) has already been confirmed removed in another case (open or closed), requesting its removal from a second case of the same campaign is refused with `400`, naming who removed it, when, and in which case ID, without sending a duplicate remediation to Defender. Put-back, unconfirmed removals, and fresh searches >1 hour later that still show the email in the mailbox remain retryable.
- **"End Sessions" now cuts off open chamber tabs immediately.** Ending a person's sessions (`POST /api/v1/sessions/end` or **Access control → End Sessions**) now also invalidates all chamber access tokens and cookies issued to them before that moment (persisted across restarts and restores), tracks direct `forward_auth` chamber openings, and destroys every `Running` or `Provisioning` chamber they launched or opened concurrently so already-streaming Kasm or Neko browser tabs stop immediately. Already-quarantined chambers stay locked under quarantine. `EndSessionsResult` now includes `chambersEnded`, `chambersFailed`, `chambersNeedingManualCleanup`, and `manualCleanupInstructions`.
- **Neko chambers can no longer reach the console through Caddy.** `deploy/caddy/Caddyfile` and `deploy/caddy/Caddyfile.homelab` now refuse every request originating from `detonation_net` (`{$DETONATION_NET_CIDR:10.219.3.0/26}`) with `403`, and Compose assigns `frontend_net` higher gateway priority (`gw_priority: 100` vs `0`, requiring Docker Engine 28.0+ / Docker Compose 2.33.1+) so published host traffic never enters via `detonation_net`.
- **Start-up and on-demand Neko host firewall verification.** When running the legacy Neko backend (`KASM_ENABLED=false` and `NEKO_DRY_RUN_MODE=false`), NineLives now runs a short-lived hardened probe container on `ninelives_detonation_net` at start-up (and on **System → Check Connections**) to verify that both the host `INPUT` and `DOCKER-USER` iptables rules are in place, surfacing clear warnings in startup logs, **System → Settings to correct**, **System → Connections**, and `/metrics` (`ninelives_connection_failing`) whenever rules are missing or unverifiable.

### Documentation

- Added prominent upgrade instructions in `docs-site/getting-started/operations.md`, `docs-site/integrations/sentinel-soar.md`, and `README.md` calling out the mandatory `v1.1.1 -> v1.1.2` redeployment of `deploy/sentinel/NineLives-Reported-Email.json`.
- Caught up documentation across `docs-site/` and `docs/THREAT_MODEL.md` for all changes since 25 December (pre-binding auth enforcement, Defender duplicate-removal refusal and benign-email warning, acted-on uncertain copies in HTML reports, Delete Case location, `beforeunload` draft guard, Mimecast links, `.xlsb`/LibreOffice/PDF/PGP decoders, `PlatformAdmin` Access control & System panels, `RolePermissionMatrix`, and `scripts/verify-ci.sh`).

## 1.1.2 (2026-12-29)

Patch release from Test Round 2, again real-user and adversarial testing, against published `v1.1.1`.

### Before you upgrade

- **Deploy the playbook for reported emails again,** `deploy/sentinel/NineLives-Reported-Email.json`, to get the change below.

### Fixed

- **In a case, an email that somebody has removed is not removed a second time.** A tab or a list from before could ask Defender again, and the case then named the second person, not the first. NineLives now refuses, says who was faster and when, and the console shows the current list. Two cases about the same campaign keep lists of their own.
- **A new report no longer waits behind a campaign.** The playbook took the oldest reports first, 10 in five minutes, so after 500 copies a different email waited more than four hours. Each run now takes some of the newest unread reports, too. While more reports arrive than a run takes, some of them still wait.
- **Chambers never load a persistent profile.** With `KASM_DEFAULT_USER_ID` set and a workspace that keeps profiles, cookies and downloads of one investigation were there in the next.
- **Removing an email that NineLives found nothing harmful in says so** before you confirm. Somebody can report a real email of a colleague to have it deleted.
- **The guide for moving to another server** named too little to copy: your own certificate, the certificate of Kasm and your override file were missing.

## 1.1.1 (2026-12-29)

Patch release from Test Round 1 (live real-user and adversarial verification against published `v1.1.0`):

- **Enforce authentication and RBAC before JSON body binding.** Unauthenticated, revoked, or low-privilege requests to protected endpoints now return `401 Unauthorized` or `403 Forbidden` before ASP.NET Core parses or validates JSON request bodies (preventing `400` schema errors before authorization).
- **Include acted-on uncertain email copies in HTML investigation reports.** When an administrator removes or puts back mailbox copies that were matched heuristically (`Not certain`), those mailboxes and their removal/restoration actions now appear in both **Who got the email** and **What was done** in the exported HTML report.
- **Preserve reporter linkage on `"Reported Phishing:"` and nested forwarded emails.** Reporting wrappers with `"Reported Phishing:"` / `"Reported Junk:"` / `"Reported Spam:"` / `"Reported:"` subjects are now recognised as reports, and nested forwarded `.eml` messages inside a report stay linked to the reporting employee.
- **Warn before closing a tab with unsaved notes or closing findings.** The SOC console now triggers a browser `beforeunload` prompt when the signed-in analyst has unsaved draft text, preventing accidental loss on tab or window close while keeping drafts out of persistent disk storage.

## 1.1.0 (2026-12-29)

First published release, with attested `linux/amd64` container images on GitHub Container Registry (`ghcr.io/jusso-dev/ninelives:1.1.0`) and source releases on GitHub so teams can install NineLives without an Entire account.

If you are upgrading from an earlier local or source build, the existing database is read as it is; [take a backup first](docs-site/getting-started/operations.md#backup).

### Before you upgrade

- **Releases and container images are published on GitHub** (`github.com/jusso-dev/ninelives` and `ghcr.io/jusso-dev/ninelives:1.1.0`), while primary development remains on Entire (`entire://aws-ap-southeast-2.entire.io/et/jusso-dev/ninelives`). You no longer need an Entire CLI or account to install or upgrade NineLives.
- **The published development SAML IdP certificate is refused in Production.** NineLives now refuses to start in Production if `Saml2__IdpSigningCertificatesPem` contains the `kristophjunge/test-saml-idp` certificate from `docker-compose.dev.yml`, whose private key is public.
- **Burned, failed and terminated chambers wipe their stored session URL from SQLite,** so Kasm session bearer tokens never remain in the database or in backups after destruction.
- **Immediate chamber cleanup on startup.** After a crash or restart, `ChamberReaperService` now sweeps immediately on startup (instead of waiting 30 seconds) to finish destroying `Terminating` or expired chambers.
- **Read the pages on [architecture](docs-site/architecture/overview.md) and [threats](docs-site/architecture/threat-model.md) again.** They promised more than NineLives does with Kasm: Squid does not see the links that NineLives opens, and nothing limits what a Kasm session can reach until you close your network to its server.
- **Behind a gateway or load balancer, set `TRUSTED_PROXY`** to its network. The ledger had its address for everybody.
- **Look at your licence of Kasm.** Its Community Edition is for tests, non-profit organisations and non-commercial use. Earlier versions of this documentation recommended it for daily work without saying so. See [what it costs](docs-site/getting-started/quickstart.md#what-it-costs).
- **The database must be on a local disk.** Earlier versions of the documentation recommended Azure Files, on which SQLite does not work. NineLives writes an error to its log when it finds its database on a network drive. Move it to a managed disk: make a backup, and restore it there.
- **Set `DEFENDER_PROTECTED_DOMAIN` to your own domain, even without Defender.** The analysis now also uses it to notice sites, senders and links that imitate your organisation, and to tell your file servers from others. Hunts in Defender leave your own sites out; before, they found everybody who had opened one.
- **`/metrics` needs a token.** Set `SECURITY_METRICS_TOKEN`, and give it to [Prometheus](docs-site/getting-started/operations.md#monitoring). An API key or a session with `audit:read` works too, but such a key can also read every case. Set `Security__RequireAuthForMetrics=false` only if nobody else can reach the port.
- **Your threat intelligence keys now reach Cyberbro.** They had names that it does not read, so its engines answered without them or not at all. Its requests also go through the egress proxy now. `CYBERBRO_URLHAUS_API_KEY` is not used any more.
- **The Kasm overlay publishes Kasm on `8443:8443`.** The old mapping `8443:443` did not reach it. NineLives also has to [trust the certificate of Kasm](docs-site/getting-started/quickstart.md#trusting-the-certificate-of-kasm).
- **The Kasm overlay never worked as it was described,** because the certificate of Kasm had a random name in it. The [new steps](docs-site/getting-started/quickstart.md#kasm-on-the-same-host) start with Kasm alone. A Kasm that you have set up before keeps its old certificate, so give it one for the name in `KASM_BASE_URL`. Kasm also has a network of its own now, and there are [rules that close your network](docs-site/getting-started/operations.md#what-a-browser-session-can-reach) to the browsers in it. Without such rules, a hostile page can reach what the Kasm host can.
- **The development stack listens on this computer only.** It has a sign-in without a password. If you have ever started it on a network that others use, assume that they could use it as an administrator, through the ports 80 and 443.
- **Remove `CADDY_ACME_EMAIL=security@example.com` from `.env`,** or put in a real address. Let's Encrypt gives no certificate to one at `example.com`, which was the default. No address is needed. The [quickstart](docs-site/getting-started/quickstart.md#a-certificate-of-your-own) also says how to use a certificate of your own.
- **If you used the firewall commands from the architecture page, replace them.** They left the direct way out of a chamber open. Restoring a protected backup and running the Sentinel playbooks need a step that the documentation left out, too.
- **The API refuses fields and parameters that it does not know,** with `400` and their name. Before, a misspelt one was ignored: a filter selected every case, and a protection did nothing. Check your own clients. Those in `deploy/sentinel` send only what exists. The error code for too many requests is `RateLimitExceeded` now, like all others, and every error has a `correlationId`. The [reference](docs-site/reference/api.md) lists the codes.
- **`GET /api/v1/audit` refuses `afterSequenceId` together with a filter.** Before, it left the filter out and returned the whole ledger.
- **The API refuses numbers that are out of range,** such as `limit=500` where 200 is the most. Before, a script got 200 and believed that it had everything. `changedWithinHours=0` selected every case.
- **The image is 72 MB instead of 199.** It had the debug symbols of the program in it. The program can no longer change its own files either, also where the file system is not read-only.
- **NineLives starts on Arm,** such as AWS Graviton or a newer Mac. The image of Cyberbro only exists for x86-64, and `docker compose up` stopped at its download. [What it needs there](docs-site/getting-started/quickstart.md#what-you-need).
- **The containers have limits.** NineLives gets 2 GB of memory (`NINELIVES_MEMORY_LIMIT`), the others 1 GB each.
- **`Security__AllowedCorsOrigins` is gone.** It never had an effect. NineLives only answers its own console and API clients.
- **`Cyberbro__DefaultEngines` and `Security__TrustedProxyCidrs` replace the defaults.** Before, your entries were added to them, so a service that you left out still got your indicators. If you set either, name everything that you need.
- **People without a NineLives role cannot sign in,** also when `Saml2__RequireMappedRole` is not set. Compose already refused them. Elsewhere, everybody in your tenant could read every case. Give them a group or an app role, or set it to `false`.
- **A full disk is noticed.** Nobody could sign in then, and every check stayed green. `/readyz` answers `503`, two [new metrics](docs-site/getting-started/operations.md#monitoring) give warning, the log says so, and people read what is wrong instead of "An unexpected error occurred".
- **Restoring takes one command,** on an empty host, too: `--restore -` reads the backup from the standard input, so no copy of it has to go into the volume or stays there. The copy of the ledger for log collectors is set aside, because its numbers would have started again in the middle.
- **Change your backup script.** The one in the runbook could replace the last good backup with one whose ledger somebody had changed. [Take the new one.](docs-site/getting-started/operations.md#backup)
- **A restart is not noticed any more.** Caddy lets requests wait until NineLives is there again. Before, they failed, once for 15 seconds.
- **Changes do not wait for `audit.jsonl` any more.** NineLives opened the file for each entry of the ledger, and a virus scanner that looks at every opened file held up each change, once for 13 seconds. The file now follows in the background.
- **Backups can go straight to your disk.** `--backup -` leaves no copy in the volume, where one more stayed every day. The [new script](docs-site/getting-started/operations.md#backup) also deletes old ones. When somebody has changed the ledger, the backup is written and answers `2`; before, there was none at all. The messages of both commands go to the standard error output now.
- **Look at the log after the start.** NineLives now warns about a setting whose name it does not know, a role that does not exist, a certificate that cannot be read, and an address of the template. It does not start in Production with a session key of the wrong length; before, it stopped with a stack trace.
- **After a restore, ended sessions stay ended.** When the replaced database is damaged, NineLives says that you need a new session key.
- **A sign-in ends in the browser that started it.** If yours moves between browsers, set `SAML2_REQUIRE_SAME_BROWSER=false`.
- **The first start prepares the database for faster searches.** This takes a minute or so for 50,000 cases and needs about half as much disk space again. The log says so, and the service answers when it is done. A search now also finds the names of files, and capital and small letters no longer matter in words such as "Übersicht".

### Verdicts

Check the rules and playbooks that act on a verdict. The same file can get another one than before.

- **Benign now means that everything was read.** A file, email or page with something that was not opened or not understood is Unknown, and a finding says what it was. This concerns encrypted files, damaged archives, scripts that fetch their commands, Python and PHP files, and pages that show nothing without their scripts.
- **An incident or a text with links to more than ten sites is no longer Benign** when the ten that were opened are harmless, also when somebody adds a harmless file. It is Unknown, as an email already was. The case says how many links were not opened.
- **More is opened:** the files in archives, disk images, 7-Zip and cabinet files, `winmail.dat`, OneNote sections, Office documents, PDFs and Outlook messages, the original of a pasted or attached email, the files that links lead to, and files with a password when the email names it or when it is `infected`, the usual one for samples.
- **QR codes are read,** in pictures, PDF, Office and RTF documents, and also when an email draws them with letters, table cells, boxes or an SVG picture. Their links are visited like all others, and an email whose code opens the site of somebody else has the new rule `NL-MAIL-016`. Before, such an email was Unknown at best.
- **Phishing without a harmful link is noticed:** codes for another device, applications that want access to a mailbox, telephone numbers to cancel a payment, gift cards and changed bank details.
- **Files for a Mac, a phone, Linux and developers are read:** Terminal settings, saved addresses, configuration profiles, `.desktop` files, AppleScript, and projects that run commands when someone opens, installs or builds them. A profile that takes over a device has the new rule `NL-YARA-029`.
- **A link to an address inside your network is Unknown,** not Suspicious or Malicious. Intranet pages are in ordinary emails and shortcuts.
- **Links to addresses inside a network are no longer published,** exported or offered for blocking. They are the same in every organisation.
- **Threat intelligence is asked better questions.** Cyberbro passed over the domain of a link, so VirusTotal and Google Safe Browsing were only asked about the exact address, which nobody knows when it is new. It also asked about half of an IPv6 address. Names and links inside your network, and the part of a link that can name the victim, are no longer sent.
- **Less is flagged:** ordinary programs, documents, signed files and login pages, and in emails: names of commands that nobody is asked to run, links of newsletters, services that write for somebody, notices of your own teams and of Adobe Sign, and bank details that have not changed. Your own teams are recognised by `Defender__ProtectedDomains`, so set your domains there.
- **A phishing page counts for what it does,** also at a hoster such as `pages.dev`, whose sites can now be blocked and searched for, and also when it passes the real sign-in page on, as kits that defeat a second factor do.
- **A sender cannot write the result of its own checks any more.** Some mail servers repeat the whole address of the sender in their results, and one such as `dmarc=pass@evil.example` counted as passed. So a stranger with the address of a colleague in **From** could look confirmed, when your domain has no DMARC. Results only count now where the server has written them.
- **A colleague's address from outside is Unknown when nothing confirms it.** Without DMARC for your domain, everybody can write it into **From**, and the email was Benign even when your mail server had only confirmed the stranger who sent it. A service that writes in your name needs a DKIM key of your domain.
- **An email with two senders is no longer Benign.** Mail programs differ in which one they show, and NineLives took the first. With a second `From`, a second address or a space in front of the colon, a stranger who had passed every check could look like a confirmed colleague. What your mail server has checked counts only for the domain that it names. An email that came without the address of a sender is Unknown. What stands behind an address or in a remark counts as a name, because mail programs show it. A case, its report and its comment in Sentinel now name every sender; before, they had the first, and none when the first line was empty.
- **Every address that gets the answers is checked and shown.** NineLives read one address in `Reply-To`, so a familiar one could hide another. The others are now under **Replies go to** and among the indicators, and a service that writes in the name of somebody is only excused when answers go to nobody else.
- **An email with two subjects is read with both, and is not Benign.** Mail programs differ in which one they show. NineLives read the first, so a harmless one could hide the other. All `To` lines are in the case now, too.
- **Indicators in a STIX export end 30 days after the last change of the case,** as they do in Sentinel. Without an end, MISP or OpenCTI could keep an address for good that somebody else has by now. ATT&CK techniques have the same dates in every export, as STIX demands.
- **A mail gateway that Exchange trusts no longer makes every sender look forged.** When it changes emails, their checks fail, and Exchange writes that it accepts them (`compauth=pass reason=130`). They are Unknown at best. If a gateway stands in front of your Exchange Online, read [what to set there](docs-site/actions/artifact-analysis.md#reported-emails).
- **Links that Proofpoint has rewritten lead to the right address again,** also when they have a `#`, `%` or `+` in them. Proofpoint writes `*` for these, and NineLives left it there, so it opened, judged and reported another address. Those of `urldefense.us` are turned back, too.
- **Links of Mimecast are known under its new address,** `mimecastprotect.com`. An ordinary link to a page of your own no longer raises an alarm because Mimecast has replaced it, and a QR code that leads through Mimecast is not taken for one of a well-known site. Links that Trellix (once FireEye) has rewritten are turned back into the original.
- **When the analysis of an email runs out of time, the case says so.** Before, it said that the email had too many attachments. Upload it again when the server has less to do.
- **Links go to Sentinel, STIX and Defender as a browser sends them,** without what follows a `#`. In a phishing link that often is the address of the victim. It was published with the link, no log could match it, and a block in Defender had no effect. Where only that part tells one page of a big site from another, as in Telegram or Gmail, the link cannot be blocked, on the list for the firewall either: it would have blocked the site for everybody.
- **Emails are read in every way in which mail programs save them.** A file of Apple Mail (`.emlx`), a mailbox file (`.mbox`) with several emails, and an email with `>From` or the mark of an editor in front of it lost the checks of its sender, or was read as plain text and could be Benign. Each email in a mailbox file is analysed now. So is each email in a digest, which does not say that its parts are emails, and the page that Gmail (AMP) or a watch shows instead of the ordinary one. Text in UTF-16 is read under any name of the character set.
- **An email or file that is encrypted with PGP is Unknown,** and not Benign.
- **Uuencoded files (`.uue`, `.uu`) are unpacked.** WinRAR opens them with a double click. They were read as text and could be Benign.
- **A file that announces a payment and wants a call to stop it is no longer Benign.** Fraudsters attach such an invoice as a PDF or Word file, because the email then says nothing suspicious. The words of the email itself are read across the lines of its source, too: when a mail program had broken them in the wrong place, the same text was Benign. It does not help to hide letters or words between the others, to use letters that only look like the usual ones, to cut a sentence into lines or cells, or to give the number only in a link that dials it.
- **Letters with changed bank details, codes for another device and requests for access are no longer Benign.** The rules for these looked at the words of an email only, and fraudsters attach the letter as a PDF or Word file. A file has no sender, so the verdict is Unknown, and the finding says what to do. The same goes for invitations.
- **Requests to send a password or a code are no longer Benign,** in an email or in a file. A document that wants its reader to paste something into the window for commands is no longer Benign either.
- **An email or page that hides something in the middle of its words is no longer Benign.** It is only done to get past a filter, and the finding names such a word.
- **The text on the pages of a PDF is read as a person reads it,** so a link that is only printed there is found. In the file, it is in pieces of a few letters, and often in numbers.
- **An email that announces a payment and wants a call to stop it is no longer harmless because its sender is genuine.** Fraudsters write their number into the note of a real invoice or appointment, and PayPal, Docusign or Google send it. Such an email is Unknown when the number is for those who did not authorise the payment, or, from a service that sends notes of others, for those who want to cancel it. From a private mailbox it stays Suspicious. This works in English, German, French, Spanish, Italian and Dutch.
- **The text of a link is read as a person reads it.** An address in wide letters, written backwards behind a mark that turns it around, or with a Cyrillic letter in the name of a well-known site or of yours no longer hides that the link leads somewhere else.
- **“Contoso IT Support” from a stranger is not Benign any more.** The name in front of the address was only compared with known brands, and now with that of your organisation, too. It counts when it stands alone, with a department such as IT or HR, or as an address. Such an email is Unknown, because some services write for you like that. A sender with your whole domain in front of another one (`contoso.com.garden.example`) is Suspicious. Both need your domains in `DEFENDER_PROTECTED_DOMAIN`.
- **A site in a frame is opened and judged,** when it fills the page or stands almost alone in it. Hacked pages often show a sign-in page like that, and were Benign. The same goes for a page that sends its visitor on without `url=`, which browsers follow, or only after more than 30 seconds when there is little to read. When the server does the latter with a header, the link is Unknown.
- **Macros in documents of LibreOffice are found,** also those that start when the document is opened, and links that start another program (DDE). Packed documents (`.odt`, `.ods`, `.odp`) with them were Benign. Those that are a single file (`.fodt`, `.fods`, `.fodp`) are now read as documents, with the files in them. Extensions (`.oxt`), which a double click installs, and databases (`.odb`) count like other programs when an email brings them.
- **Links in the formulas of an OpenDocument spreadsheet (`.ods`) are found,** as they were in Excel files. In both, the texts of a formula are put together, so that `HYPERLINK("https://sign-"&"in.example/")` gives the whole address. The same goes for tables that are a text (`.csv`, `.slk`). When the name of the site comes from another cell, the file is Unknown.
- **Binary workbooks (`.xlsb`) are read.** The links in their cells, formulas and comments, and programs that they start (DDE), were passed over, and such a file was Benign.
- **Diagrams of draw.io are read,** also those in an SVG or PNG picture. Their pages are compressed, so a link in one was passed over. So were links in the notes of a PNG picture that are compressed, in reports of Power BI (`.pbix`), and in text files inside of an Office document.
- **Links in old Excel files (`.xls`) are the right ones.** The sign behind a link in the file was often taken for a part of it, so `https://sign-in.example/a` became `https://sign-in.example/aB`. That address was opened, judged and offered for blocking. Check blocks that you made from such a file. Links that a document of Word (`.rtf`) has in its properties or a page has in an attribute could have such an end, too.
- **The page that comes with an error is read.** Browsers show it like any other, and some phishing kits send their sign-in page with a 404 or 403, because scanners stop there. Without such a sign, the link is Unknown as before.
- **The playbooks for Sentinel pass on more of an incident:** the one for phishing also file hashes and domains, such as the attachment of an email that Defender has reported, and the one for malware also IP addresses. Deploy both again to get this.
- **The comment in a Sentinel incident says why,** what could not be checked, and what was blocked in Defender. Before, it said “Unknown” without a reason, which reads as an all-clear to somebody who does not see the console. The message in Teams says that the checks could not decide, and what is missing, instead of “Not judged yet”. HTML and bold text in the name of a sender do not get into it.
- **The sender checks of an attached email** only count when one of your people has attached or reported it. Anyone else can have written them, so the email is Unknown at best when it says that it is from your organisation.
- **A forwarded email is Unknown at best,** because its sender checks are about the user who forwarded it. So is an email or a shortcut with a link to a site that was not visited.
- **A scanned document without readable text is Unknown,** also when the scanner names a font in it, and so is a photo in the format of an iPhone (HEIC).
- What added to the risk is explained: detection rules in `matchedRules`, everything else in `reasons`.

### Detonation chambers

- **A quarantined chamber is kept for 24 hours.** It was destroyed when its own time was over, after 15 minutes by default, although the guide called it a hold for the evidence. Its time goes on after a release, and NineLives tells Kasm that the session is still needed, which would otherwise end it after an hour without a connection. `KASM_QUARANTINE_HOLD_HOURS` changes this. The reason is empty now; before, "Suspected egress policy breach or forensic hold" went into the ledger when nobody changed it.
- **A session can no longer run without a record.** Before, one could, when Kasm answered with an error or NineLives was stopped at the wrong moment. A launch that fails after Kasm was asked for the session is in the ledger now, with the reason and what to look for in Kasm.
- **Burn and quarantine lock a chamber at once,** and not only when Kasm has answered. An expired chamber gives out no link.
- **A session that Kasm does not report as running within 60 seconds is ended,** and the launch fails. Before, it was called running after 30 seconds. If your server needs longer, set `KASM_POLL_READY_TIMEOUT_SECONDS` (up to 180).
- **A session that ended in Kasm gives its place back.** Give the API key of Kasm the permission `Sessions View` for this. Without it, everything else works as before.
- **The Neko backend works.** Its proxy in front of Docker stopped at once, because it could not write its configuration, nobody was told the password that the browser asks for, and the link to look at was never opened. Now a chamber opens the link, and whoever opens the chamber is signed in. If you use another proxy than the Caddy of the Compose stack, it must separate chambers from the console, see TM-34 in the [threat model](docs/THREAT_MODEL.md).
- A slow Kasm holds up only the launch that waits for it. Chambers that were started before you changed between Kasm and Neko can still be burned.

### What becomes of a confirmed case

- **Whoever closes a case as a true positive says which of its indicators are malicious.** Exports, Sentinel and the block list get exactly these. Before, only what a check had found bad was published, so a phishing page that was gone when NineLives looked was never heard of again.
- **A [block list for firewalls and proxies](docs-site/integrations/own-tools.md#a-list-for-the-firewall)** has what people have confirmed in the last 30 days, as plain text with a token of its own (`SECURITY_BLOCK_LIST_TOKEN`). An indicator is gone from it as soon as the decision changes.
- **What an analyst has not named is withdrawn from Sentinel** with the next write-back.
- **A script cannot change the decision of a person any more:** to close such a case again or to reopen it is refused with `409`. Adding a file to a case with an API key needs `cases:update`.
- **The hash of a reported email is no longer published.** Each copy has another one, so it matched nothing.
- **A new page, [Connect your own tools](docs-site/integrations/own-tools.md),** has tested recipes for alerts, mail gateways, ticket systems, firewalls and other SIEMs.

### Microsoft Sentinel and Outlook

- **An alert without a link starts no browser.** The playbook for malware alerts opened an empty one, and the comment in Sentinel called it a detonation. The case says now that only the hash of the file is known, and the answer has the reason in `detonationError`.
- **An incident that Sentinel calls High is at the top of the queue,** like a severity that a person has chosen. With nothing in it that could be checked, it was below newsletters.
- **A system-assigned managed identity works** with the template of `.env`. Its zeros in `SENTINEL_CLIENT_ID` stood for an identity that does not exist, so Sentinel and Defender refused everything. NineLives also gets its token where Container Apps and App Service offer it, and warns at the start when its identity or the destination of the ledger cannot work.
- **Two new measurements in `/metrics`, with [alerts for them](docs-site/getting-started/operations.md#monitoring):** `ninelives_audit_unshipped_seconds` says how long the ledger has not reached Sentinel, for example because a secret has expired. The alert before waited for 500 entries, which can take weeks. `ninelives_saml_certificate_days_left` warns before your identity provider changes its certificate, and so does the log at the start.
- **The table for the ledger deploys in a workspace of another region** than its resource group, with the new parameter `Location`. The [guide](docs-site/integrations/sentinel-soar.md) now has every step in the order in which it works, with the identity and its roles.
- **New playbook `NineLives-Reported-Email.json`:** it takes the emails that users report in Outlook from your reporting mailbox, has them analysed in full, and marks each one with the verdict. It needs access to that one mailbox only, and a mailbox that is used for nothing else. See the [guide](docs-site/integrations/sentinel-soar.md).
- The playbook for phishing incidents also passes on the sender, the subject and the links of the emails in an incident, and raises the severity when the same incident comes a second time. Deploy both older playbooks again: they also relied on an expression that Microsoft does not document.
- A case for a reported email is named after that email, and its history says who reported it. The queue says how many open reports have the same subject, and those with the same email can be closed together.
- The search of the queue finds emails by their subject and by the names of the sender and of who reported them, not only by their addresses.
- A colleague who reports an email is no longer among the indicators of the case, once `DEFENDER_PROTECTED_DOMAIN` is set.
- The comment in Sentinel names the sender, the subject and the sender checks of an email, and who reported it. Like the case, it says when somebody else can have written these checks, or have used the name of a colleague.

### Messages to Teams

- **NineLives can write to a channel of Microsoft Teams** when a playbook has brought in a dangerous case that nobody has yet, or when a colleague has written something with their report. A campaign is one message and not forty. It is off until you set `NOTIFICATIONS_WEBHOOK_URL` to the address of a [workflow](docs-site/integrations/teams.md). An administrator can send a test message from **System**.

### The console

- **The console can be used with the contrast themes of Windows.** Every button looked as if it had the focus, and nothing showed the current page, the open tab or the bars of the chart. At 400 % zoom, the header of a case no longer takes the room of the case.
- **A quarantine asks first,** says how many chambers it locks and whose they are, and needs a reason. Before, one click on **Quarantine All Running** locked everybody out, and the ledger had a reason that nobody had given.
- **The queue, the chambers and the ledger are cards on tablets and small laptops,** where the tables were cut off. The table of permissions fits on a small laptop, and long names do not push anything out of view.
- **The console was tested in Firefox and in WebKit, the engine of Safari,** with the same journeys as in Chromium.
- **Somebody tried out NineLives with the keyboard and what a screen reader says.** All of the daily work was possible, and ten things are better now: the warning about a chamber that ends is read out over an open case, buttons say which chamber or indicator they are about, a jump to another page says where it led, and a filter says what it found, also when that is nothing.
- **Errors stand at their field,** and the keyboard goes on at the result, at the error or at the button that was pressed.
- **The ledger says in words what happened,** with the exact name below for whoever writes a rule about it.
- **A new case with a chamber leads to the chamber,** and says how long it runs.
- **Dark colours for the night.** The console follows the system, and the account menu has a choice. What is printed stays light.
- **A file can be dropped anywhere on the page to check it.** Before, the browser opened a file that somebody dropped next to the field, on the computer of the analyst.
- **The list of chambers says who started each and for which case,** asks before somebody burns the chamber of a colleague or one that is quarantined, counts down every second, and can be read on a phone. A running chamber can get 15 more minutes (`POST /api/v1/chambers/{chamberId}/extend`), up to 8 hours in all, and whoever works in one is warned two minutes before it ends. The overview lists those that run now, for the handover.
- **The record of a chamber names who opened it, and not only who started it.** The history of the case has who started, opened, quarantined and burned it, also when it was started from Triage. The report no longer says that no link was opened when somebody has looked at one in a chamber.
- **The ledger finds links as the console shows them** (`hxxps://a[.]example`), and links with an `&`.
- **The overview says what others have changed in your cases,** for example when somebody gives you a case, takes one over or corrects your decision. An entry disappears when you open the case.
- **A search for several words finds them in different places of a case,** for example a person and a word of the title, when nothing has them next to each other.
- **A new page "Reports"** says what became of the cases of a month or any other period: how many were threats, how long it took, what the automated verdict was worth, and which rules raise false alarms. It can be printed, and it compares no people. `GET /api/v1/reports/period` has the same figures.
- **A case says why it has its verdict right below the buttons,** then whether it was seen before, and the reply to the reporter last. On a phone, the reasons were two screens down.
- **A wave of one email no longer hides everything else on the overview.** It is one row, and a few more for colleagues who wait for an answer.
- **A finding is not lost when a colleague closes the case first.** The case shows it, and you can add it as a note.
- **Signing in with a second account in another tab** no longer lets the first tab act with it, while it still shows the first name. It says so and loads again.
- **Three times as many requests a minute for people who are signed in,** because each open tab asks for new lists by itself. API keys and unknown callers keep `SECURITY_RATE_LIMIT_RPM`.
- **A list that moves while you click** asks you to look again, and the keyboard stays on its case.
- **A case says who has answered the reporter.** Choose **Mark as Answered** below the drafted reply after you have sent it.
- **Several cases can be closed at once with one finding,** for example the newsletters of a morning. The form says which of them are malicious or have a reporter who waits for an answer. Cases of colleagues, and those that somebody has changed in the meantime, stay open. `POST /api/v1/cases/close` does the same for scripts.
- **Several cases can be assigned at once.** Select them in the queue and name a colleague. A case that somebody has taken in the meantime stays with them. `POST /api/v1/cases/assign` does the same for playbooks.
- **A case leads to its entries in the audit ledger, and its report lists them,** with number, time, person, action and the beginning of the hash. In the ledger, a change of a case says what it was, for example "Closed as true positive".
- **"Seen before" also finds emails of the same sender with the same subject, and links that differ only after the question mark,** because each copy can have its own link. The form that closes a case says how others with the same content were closed before, and why. Links, files, senders and subjects can be copied from a harmless email, so what only shares some of them can warn, but never reassure.
- **The drafted reply no longer asks what the reporter has already written.** It quotes their words and tells them to change a password they have entered.
- **The overview says who has how many cases,** how old the oldest is, and how many unassigned ones have been waiting for more than a day. The queue can be filtered by any colleague and by date, and sorted with the oldest first. Each active case shows its age, and each closed one who closed it, when and why.
- **A corrected case keeps its first decision and its times.** Before, somebody who opened a case again after three weeks made the whole month look slow, and the table named them as the one who had closed it. The CSV has the first look, the first closing and who did it, how often a case was opened again, and the rules that matched. `closedFrom` and `closedBefore` select what was closed in a month, also when it came in earlier.
- **A severity that a person has chosen comes before the computed risk.** "High" for a colleague who has entered a password now puts the case at the top.
- **Each entry of the menu is a workspace of its own,** instead of a place on one long page. The addresses in older Sentinel comments still work. "Back" closes a case, and a view with its filters can be sent to a colleague.
- **The overview starts with your own cases,** then those that nobody has taken. Several reports of the same email are one row.
- **A case names its assignee, severity and status at the top.** A score of an unknown case is a dash, because "0/100" read as safe.
- **What somebody writes with a report is shown in the queue** and at the top of the case. "I have entered my password!" was only under Activity before. The CSV has the reporter and the message, too.
- **The result of a check says when a link or file is already known,** and names the case in which a colleague has confirmed it.
- **A case drafts the reply to whoever reported the email.** It says what was found and what to do now, without anything internal. You can change it, then copy it or open it in your email app.
- **Indicators are in the order in which they matter:** malicious ones first, then links and domains, and hashes last. The overview of a case shows five of them.
- **A report can be exported without notes,** for readers outside the team.
- **An email shows to whom it was sent,** in the case and in the report. The sender can write anybody there.
- **The search of the cases finds notes, conclusions and the recipients of emails,** too.
- **A half-written new case survives a reload** and signing in again, like a note. The form is empty after the case was created.
- **Access control is a table** with a row for each permission and a column for each role.
- **"System" shows where cases come from,** and warns when a playbook that usually brings some has brought nothing for three days. A switched-off Logic App looked like a quiet week. There is a [metric](docs-site/getting-started/operations.md#monitoring) for it, too.
- **"System" shows whether everything works.** An expired client secret, a missing permission or an unreachable server was only in the log. Administrators see what each service answered last, can test the connections, and see the warnings from the start and the settings in force. There is a metric, `ninelives_connection_failing`, too.
- **The ledger shows what one person or key has done:** **Only This Actor** in an entry, `actor=` in the API and in the table. A search for a name also finds what others have done with it.
- **The ledger can be searched by date,** and the matching entries downloaded as a table, for example for an auditor. A date in the search field found only entries that had it in their details, which looked like all of them.
- **New logo, larger text and fewer words.** Some buttons have new names: *Check File* was *Analyse Artefact*, *Create Case* was *Run Triage*, *Verify Ledger* was *Verify Chain*, and **Sign Out** is behind your address at the top right.

### Every copy of an email

- **NineLives finds the other people who got a reported email,** and emails with the same malicious file or link, in the mailboxes of Microsoft 365. This needs Defender for Office 365 Plan 2 and no new permission. [How it searches](docs-site/integrations/defender.md#4-find-every-copy-of-an-email). It was tested with a stand-in for Microsoft and the official parser for the query, but not yet in a real tenant.
- **A `PlatformAdmin` can have the copies removed, and put back.** [This is off](docs-site/integrations/defender.md#5-remove-the-copies) until you set `DEFENDER_EMAIL_REMOVAL=true` and grant one more permission. NineLives only asks for a removal that can be undone.

### Taking back a mistake

- **Blocks can be removed in NineLives,** and closing a case as a false positive offers it. Before, a mistake stayed blocked on every device until the block expired, unless somebody remembered to look in the Defender portal.
- **Indicators in Sentinel can be withdrawn,** too: close the case as a false positive and write it back. NineLives deletes what it has published for it since this version. Older ones have to be deleted in Sentinel.

### Ledger

- **An entry has all roles that a person had,** and not only the first one. What somebody did with administrator rights could look like the work of an analyst.
- **A restore says which deleted cases are back,** because a person may have asked for the deletion, and whether the ledger of the backup fits the one that it replaces.
- **Removed newest entries are noticed at the next start,** when `audit.jsonl` has more than the ledger. The documentation said that the chain shows this, which it cannot.
- **A ledger that was written anew is noticed at the next start,** although its chain is valid, because the last entry in `audit.jsonl` has another hash.
- **Each start records what is in force:** the version and commit, groups with their roles, API keys with their limits, and when cases are deleted.
- **`SocViewer` can export the ledger.** It could read all of it before, without leaving an entry. Auditors do not need a role any more that can change cases.
- **The table (CSV) has readable names** instead of `M\u00FCller`, and its file name leads to its entry in the ledger.
- **No reason is recorded that nobody has given,** for example when a quarantine is released.
- **A change of a case and its entry are stored together.** Before, a crash between the two could lose the entry.
- **Entries say more:** the address that a chamber opened, what was looked up in threat intelligence, the values before a change, and the verdict at the time of closing. The case shows that verdict too when evidence was added later, and so does the table for reports. A case from Sentinel has its own `case.create` when it arrives. `sentinel.incident.ingest` follows when it is triaged, with `autoDetonationRequested` instead of `autoDetonationLaunched`.
- **A chamber that did not start is in the case and in the ledger,** also when all were busy.
- **Backups and restores are in the ledger,** as `platform.backup` and `platform.restore` with the newest entry of each database.
- **More kinds of tampering are noticed:** a trigger in the database that keeps entries out of the ledger, entries with a number below 1, and a ledger that is replaced while NineLives runs. An action whose entry the database does not keep now fails with an error.
- **Import the third query for Sentinel again.** After a day without entries, it did not compare the next one with the last one from before. Give its rule 14 days of data.
- **NineLives checks the ledger every five minutes by itself.** A problem is in the log and in the ledger as `audit.chain.broken`, so it also reaches Sentinel.
- **An auditor can verify the ledger without NineLives.** The [guide](docs-site/actions/audit-and-compliance.md#what-the-chain-proves-and-what-it-does-not) has the exact rules and a script for it, and now also says what the chain cannot prove without a copy elsewhere. The CEF export has the hash before (`cs5`) and the exact time (`cs6`) of each entry, which the check needs.

### Deleting cases

- **Sentinel can report what one administrator did alone:** deleted cases, restored backups, lifted blocks, emails that were put back, and a start with a new API key or group. It is query 7 in `deploy/sentinel/kql`.
- **An administrator can delete a single case,** for example with a confidential file that somebody uploaded by mistake. The ledger keeps that it existed, who deleted it, and why.
- **Closed cases can be deleted some time after their last change,** with `STORAGE_DELETE_CLOSED_CASES_AFTER_DAYS`. It is off, so nothing is deleted when you upgrade. See the [runbook](docs-site/getting-started/operations.md#deleting-old-cases). `STORAGE_RETENTION_DAYS` never had an effect and still has none; remove it from your `.env`.

### Reporting

- **Export Report in a case saves it as a document** for managers, lawyers, customers or a ticket: the conclusion, the email, why it has its verdict, what nobody has checked, who had contact, what was done, the evidence and the history. Open it in a browser and print it to get a PDF. Nothing in it can be clicked, and the ledger has who took it. A block that has ended is not called current.
- **The queue can be downloaded as a table** for a spreadsheet, with the filters that are set. It says when, by whom and as what each case was closed, and how long that took.

### API

- **An API key can be limited to single permissions,** such as only `artifacts:analyze` for a mail gateway. Whoever steals it can then read no case.
- **A tool can name its cases with `externalId`,** and a repeated request gets the case that is there instead of a second one, also days later. For files, the file has to be the same, too. The playbook for reported emails uses it, so an email whose answer was lost is one case. Deploy the playbook again after the update of NineLives, and not before it.
- **A script can read what has changed,** with `sort=changed` and `changedAfter` in `/cases/queue`, and misses nothing while people go on working. The [documented script](docs-site/reference/api.md#reading-the-queue-with-a-script) for new cases no longer skips one when a case is deleted.
- **The answer to an upload has the `explanation` of the case:** the reasons in plain words, and what nobody has checked.
- **The ledger says why an incident was refused:** a wrong secret, a wrong clock or a repeated request. A `401` tells an unknown key from a missing one.
- **`/healthz` and `/readyz` do not count as requests,** and the metrics token has its own allowance, so a script with a wrong key cannot make NineLives look down.
- **Every case comes with an `explanation`:** the reasons for its verdict in plain words, and what nobody has checked. Only the console had these before.
- **`sort=created` reads the queue without missing a case,** and `createdAfter` and `createdBefore` choose a time, also for the table of a report. The reference has a [script](docs-site/reference/api.md#reading-the-queue-with-a-script). An unknown `sort` is refused.
- **`triagedAtUtc` says when the automated checks of a case had finished,** also in the queue. The console shows that checks are running.
- The answer to an upload has the `caseVerdict` when the file was added to a case. A file that is too large is `413` with the code `SampleTooLarge`, as the reference said, and no longer `400`.
- **An incident that arrives again is recognised by its indicators,** also when its title or the order has changed. The answer says `existing`, and a chamber or comment that failed the first time is tried again. `detonationError` says why a chamber did not start, and `ignoredEntityCount` how many entities had no value. The [reference](docs-site/reference/api.md#the-body-of-an-incident) describes every field.
- **A case whose chamber did not start is `201` now,** with the reason as `detonationError`. It was an error with a `caseId`, which made clients send the case again.
- **When all chambers are in use, a launch is answered with `503` and `Retry-After`** and the code `ChamberLimitReached`, no longer `400`. A chamber for a case that does not exist is refused with `404`. Use `CASE-ADHOC` for one without a case.
- **An unknown severity is refused** when a case or an incident is created, as it was when one is changed.
- `POST /api/v1/artifacts/analyze` also takes a file as it is, with the type `message/rfc822` or `application/octet-stream`.
- `GET /api/v1/cases/{caseId}/same-email` lists other open reports of the same email, and `POST /api/v1/cases/{caseId}/same-email/close` closes them with one finding.
- Opening the links of an upload or a new case ends after `Sentinel__TriageTimeoutSeconds` (75), as it did for incidents.
- `GET /api/v1/cases/queue` returns summaries with an `indicatorCount`. Get indicators and evidence from `GET /api/v1/cases/{caseId}`.
- With a `caseId`, `POST /api/v1/inspect/url` and `POST /api/v1/enrich/cyberbro` add their result to that case. This needs `cases:update`, and the case has to exist.
- `POST /api/v1/artifacts/analyze` also opens the links of an uploaded shortcut, document or QR code, unless `runPhishingInspection` is `false`. The console has a checkbox for this now. `email.text` has the beginning of the text of an email. `verdict` and `riskScore` now include the links and threat intelligence, as the case does. Before, they were about the file alone.
- `POST /api/v1/chambers/launch`, `/inspect/url` and `/cases` take a defanged link and one without `https://`. `/cases` answers `400` when `targetUrl` is no link.
- `POST /api/v1/artifacts/analyze` answers `503` with `Retry-After` when there is no memory for another file.
- `POST /api/v1/auth/logout` returns `identityProviderLogoutUrl` when `SAML2_IDP_SLO_URL` is set. The console offers it after **Sign Out**.
- Every error of the API has the body `{ error, message, correlationId, caseId? }`. `caseId` names the case when it was stored before the launch of its chamber failed.
- The ledger has new actions: `auth.permission.denied` and `auth.api_key.rejected`. `phishing.inspect.blocked_ssrf` is now also written for the links of a case, and for attacks in uploaded emails and Sentinel incidents. A link to your own intranet in an email is none.

### Sign-in and sign-out

- **Access control lists the keys and tokens** that can get in, with their roles, their limits, and when each was used last.
- **System shows the commit** that NineLives was built from.
- **An administrator can end the sessions of a person.** Before, somebody who had left stayed signed in for up to 8 hours, and the only remedy signed out everybody. **Access control** lists who is signed in with which role. `SECURITY_ADMIN_SESSION_TTL_MINUTES` makes the sessions of administrators shorter.
- **The ledger names who was refused for want of a role,** with the groups that came along, so that an administrator can map one. It also says when Entra ID has left out the groups because there are more than 150. The [guide](docs-site/integrations/saml-entra-id.md#when-somebody-cannot-sign-in) lists the usual reasons and what to do.
- **A sign-out at the identity provider now ends the NineLives session.** Register `https://<your-domain>/saml/slo` as its logout URL. Before, browsers did not send the cookie with that request, so nothing happened.
- **After Sign Out, the console offers to sign out at the identity provider, too.** Otherwise the next person at a shared computer could continue with one click. Empty `SAML2_IDP_SLO_URL` if your provider only accepts signed requests.

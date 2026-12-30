# API

Every endpoint is documented below along with its exact required permission, allowed roles, HTTP status codes, and payload contracts.

::: info Authentication & CSRF Headers
- **Browser / Cookie Sessions**: Include `X-Requested-With: NineLives` on all state-changing (`POST`/`PUT`/`PATCH`/`DELETE`) requests (`TM-04`).
- **Scoped Automation Keys**: Include `X-Api-Key: <secret>`.
- **Sentinel Webhooks**: Include `X-NineLives-Timestamp` and `X-NineLives-Signature: sha256=<hex>`.
:::

::: info Errors & Limits
- Every error has the body `{ error, message, correlationId }`. `error` is stable, `message` is for people.
- **Authentication and RBAC are enforced before JSON body binding.** Unauthenticated, revoked, or low-privilege requests to protected endpoints receive `401 Unauthorized` or `403 Forbidden` rather than `400` validation errors.
- **A field or parameter that does not exist is refused** with `400`, and the message names it. Otherwise a misspelt `expectedActivityCount` would protect nothing, and a misspelt filter would select every case. The same goes for a number out of range: `limit=500` is refused where 200 is the most.
- **`null` is the same as leaving a field out.** To clear the assignee, send an empty text.
- A title has up to 500 characters, a comment 4,000 and the text of a case 1,048,576. Shorten what comes from another system before you send it. An incident with a longer title is shortened for you.
- Every endpoint can answer `400` (a parameter or body that cannot be read), `413` (more than 8 MB, or 1 MB without credentials; samples have their own limit), `415` (a body that is not JSON) and `429`. After `429`, wait for the seconds in `Retry-After`. `X-RateLimit-Limit` and `X-RateLimit-Remaining` are in every answer.
- `502` means that Kasm or Cyberbro could not be reached.
:::

| `error` | Status | What a client can do |
| :--- | :--- | :--- |
| `InvalidRequest`, `ValidationError`, `InvalidPayload`, `SampleTooLarge`, `UnsupportedMediaType`, `MethodNotAllowed`, `InvalidPath` | `400`, `405`, `413`, `415` | Correct the request. The message says what is wrong with it. |
| `ChamberLaunchRejected`, `PolicyViolation` | `400` | Nothing. The rules do not allow it, for example an address inside a network. |
| `Unauthorized`, `SessionEnded`, `Forbidden`, `CsrfValidationFailed`, `SamlValidationFailed` | `401`, `403` | Sign in again (or after an administrator ended your sessions), or ask for the role that the message names. |
| `NotFound`, `ChamberUnavailable` | `404` | The case or chamber does not exist, or no longer. |
| `CaseChanged`, `InvalidChamberState` | `409` | Read the case or chamber again and decide anew. |
| `SessionChanged` | `409` | Nothing was changed. The header `X-NineLives-Person` named somebody else than the session. The console sends it, because all tabs of a browser share one session. |
| `CaseInUse` | `409` | Undo what the message names, then delete the case. |
| `ChamberQuarantined` | `423` | Wait until an administrator releases it. |
| `RateLimitExceeded`, `Busy`, `ChamberLimitReached` | `429`, `503` | Repeat the request after the seconds in `Retry-After`. |
| `SandboxNotIsolated` | `503` | Legacy Neko host firewall rules (`INPUT` / `DOCKER-USER`) are missing or could not be verified (including when the Docker API proxy is unreachable). Check Docker proxy connectivity and apply the rules in [Architecture → Neko chambers](/architecture/overview#production-linux-host-firewall-hardening-docker-user), then retry; NineLives re-probes automatically. |
| `DefenderNotConfigured`, `EmailRemovalNotConfigured`, `SamlNotConfigured` | `503` | Ask the operator. The function is switched off or not set up. Without `Retry-After`, do not repeat a `503`. |
| `UpstreamUnavailable`, `ThreatIntelUnavailable` | `502` | Repeat it later. |
| `StorageUnavailable` | `503` | Nothing was saved. Tell the operator that the [disk is full](/getting-started/operations#the-disk-is-full) or broken. |
| `AuditChainCompromised` | `503` | Only from `/readyz`. See the [runbook](/getting-started/operations#the-audit-chain-is-broken). |
| `InternalError`, `RequestFailed` | `500` | Report it with the `correlationId`, which is also in the log. |

## Health, Readiness & Observability

| Method & Path | Auth / Permission | Responses | Description |
| :--- | :--- | :--- | :--- |
| `GET /healthz` | Public *(chamber count requires session)* | `200 OK` | For the reverse proxy and outside monitors: neither this nor `/readyz` counts as a request for the limit. Returns service version, `.NET` runtime, `isNativeAot`, `detonationProvider` (`KasmCE` or `NekoDocker`), integration booleans, and `activeChambers` (0 when unauthenticated). |
| `GET /readyz` | Public | `200 OK`, `503 Service Unavailable` | Verifies new audit entries on each check and the whole chain every 15 minutes; returns `503 AuditChainCompromised` on tamper. Also probes database writes twice a minute at most (and immediately reflects live write failures and post-recovery writes), returning `503 StorageUnavailable` when writing fails. |
| `GET /metrics` | `Security:MetricsToken`, or `audit:read` *(unless `RequireAuthForMetrics=false`)* | `200 OK`, `401`, `403` | Text for Prometheus. The [metrics to watch](/getting-started/operations#monitoring) say what each one means. The metrics token has an allowance of its own, so other requests from the same address cannot stop it. |

## SAML 2.0 SSO & Session Authentication

| Method & Path | Auth / Permission | Responses | Description |
| :--- | :--- | :--- | :--- |
| `GET /saml/metadata` *(alias `/api/auth/saml/metadata`)* | Public | `200 OK` (`application/samlmetadata+xml`) | Returns SAML 2.0 Service Provider Metadata XML for Microsoft Entra ID / IdP import. |
| `GET /saml/login` *(alias `/api/auth/saml/login`)* | Public | `302 Found`, `503` | Generates SP-initiated `AuthnRequest` (optional safe relative `?relayState=/`), logs `saml.authn_request.issued`, and redirects to `Saml2:IdpSsoUrl`. |
| `POST /saml/acs` *(alias `/api/auth/saml/acs`)* | SAML Assertion (`application/x-www-form-urlencoded`) | `302 Found`, `400`, `401` | Verifies XMLDSig against pinned IdP certs, prevents XXE/XSW/replay, enforces `RequireMappedRole`, issues AES-256-GCM `__Host-ninelives_session` cookie, and redirects. |
| `GET`/`POST /saml/slo` *(alias `/api/auth/saml/slo`)* | Any | `302 Found` | Ends the session of the browser, and with a `SAMLRequest` of the identity provider also the sessions that it names by their `SessionIndex`. Logs `saml.slo.completed` for each, and redirects to `/`, or to `Saml2:IdpSloUrl` with a `SAMLResponse`. |
| `GET /api/v1/auth/status` | Public / Session | `200 OK` | Returns SAML SP config, `authenticated` state, active `principal`, `devBootstrapEnabled`, resolved `permissions`, and (when authenticated with `chambers:launch` and legacy Neko firewall rules are missing/unverifiable) `nekoFirewallWarning`. |
| `POST /api/v1/auth/dev-login` | Dev Only (`EnableDevBootstrapAuth=true`) | `200 OK`, `400`, `403` | Local dev session bootstrap accepting `{ email, displayName?, roles? }`. Strictly `403 Forbidden` in production. |
| `POST /api/v1/auth/logout` | Any | `200 OK`, `503` | Ends the session and appends an `auth.logout` audit entry. Returns `{ status, identityProviderLogoutUrl? }`. Open that address in the browser to sign out at the identity provider, too. Returns `503 StorageUnavailable` if the database cannot record the revocation (the session cookie is still cleared). |

## RBAC & Identity Governance

| Method & Path | Required Permission | Allowed Roles | Responses | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET /api/v1/rbac/me` | Authenticated | All 5 roles | `200 OK`, `401` | Returns caller's `subject`, `email`, `displayName`, `authMethod`, `roles`, sorted `permissions`, and (when the caller has `chambers:launch` and legacy Neko firewall rules are missing/unverifiable) `nekoFirewallWarning` (also returned on `GET /api/v1/auth/status`). |
| `GET /api/v1/rbac/matrix` | `admin:rbac_read` | `PlatformAdmin` | `200 OK`, `401`, `403` | Returns `requireMappedRole`, `defaultRole`, `appRolePrefix`, all 5 `RbacRoleDefinition` objects, and active `groupToRoleMap`. |
| `GET /api/v1/rbac/keys` | `admin:rbac_read` | `PlatformAdmin` | `200 OK`, `401`, `403` | The API keys, tokens and the signed webhook that can get in, as `[{ name, roles, limitedTo, lastUsedUtc }]`. `lastUsedUtc` is since the last start. No secrets. |
| `GET /api/v1/sessions` | `admin:rbac_read` | `PlatformAdmin` | `200 OK`, `401`, `403` | Everybody whose session can still be used, as a list of `{ sessionId, person, displayName, roles, authMethod, sourceIp, signedInAtUtc, expiresAtUtc }`, newest first. |
| `POST /api/v1/sessions/end` | `admin:sessions` | `PlatformAdmin` | `200 OK`, `400`, `401`, `403` | Ends all sessions of `{ person }` at once, invalidates their previously issued chamber access tokens, and destroys every `Running` or `Provisioning` chamber they launched or opened concurrently so open browser tabs stop streaming immediately. Answers `{ person, ended, chambersEnded, chambersFailed, chambersNeedingManualCleanup, manualCleanupInstructions }`. Already-quarantined chambers stay quarantined. Interrupted provisioning chambers without an upstream ID are marked `Failed` (counted in `chambersNeedingManualCleanup` with manual check hints rather than retried). The person can sign in again as long as the identity provider allows it. Logs `session.end` (`Degraded` if any chamber could not be confirmed destroyed upstream yet or needs manual cleanup). |
| `GET /api/v1/system` | `admin:system` | `PlatformAdmin` | `200 OK`, `401`, `403` | `{ version, commit, startedAtUtc, connections, warnings, storage, settings, sources }`. Each connection is `{ name, isEnabled, lastSuccessUtc, lastFailureUtc, problem }`, with a `problem` when the last request failed. When legacy Neko is live (`Kasm:Enabled=false`, `Neko:DryRunMode=false`), `connections` includes `Neko chamber firewall` and `warnings` includes any missing `INPUT`/`DOCKER-USER` firewall rule warning from start-up. `sources` are the API keys and the signed webhook that can bring cases in, each as `{ name, kind, lastWeek, newestUtc, isQuiet }`. No secrets. |
| `POST /api/v1/system/check` | `admin:system` | `PlatformAdmin` | `200 OK`, `401`, `403` | Tries each enabled service once, and answers `[{ name, problem }]` after up to 20 seconds (capped at 12 seconds for the probe plus up to 5 seconds for probe container cleanup). Read-only, except when legacy Neko is live, where it also re-runs the short-lived `Neko chamber firewall` probe and updates the start-up warning even if the caller disconnects. |
| `POST /api/v1/system/test-message` | `admin:system` | `PlatformAdmin` | `200 OK`, `401`, `403` | Sends a test to the [channel of Teams](/integrations/teams), and answers `{ name, problem }`. Without a `problem`, the workflow has taken the message. Logs `notification.test`. |

## Investigation Cases, Phishing, CTI & Static Artefacts

| Method & Path | Required Permission | Allowed Roles | Responses | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET /api/v1/cases?limit=50` | `cases:read` | All 5 roles | `200 OK`, `401`, `403` | Lists recent investigation cases (`limit` from 1 to 200). |
| `GET /api/v1/cases/{caseId}` | `cases:read` | All 5 roles | `200 OK`, `401`, `403`, `404` | Returns complete `InvestigationCase` dossier including IoCs, phishing telemetry, artefact analyses, Cyberbro report, and linked chambers. `explanation` says it in plain words: `reasons` (`{ severity, text, detail, ruleId? }`, the strongest first) speak against the case, and `notChecked` lists what was left out or gave no answer. |
| `GET /api/v1/cases/queue` | `cases:read` | All 5 roles | `200 OK`, `400`, `401`, `403` | Filters and searches every case. Returns `{ cases, total, groupedTotal?, verdictCounts, matchesElsewhere }`, where each case is a summary with an `indicatorCount`, the `classification` of a closed case, the `lastNote`, the `openReportCount` of a reported email whose subject several open cases have and, for a search, the `matchedIndicator` (an indicator, or the sender or recipients of an email), the `matchedFile` or `isMatchedInNote`. `matchesElsewhere` counts what the search would find without the other filters. Get the whole case by its ID. Parameters: `status` (`active`, `Open`, `InProgress`, `Closed` or `all`), `assignedTo` (`me`, `none` or an address), `verdict` and `classification` (one value each, or `all`), `changedWithinHours`, `q` (title, IDs, people including reporters, Defender sighting users/devices, and Defender mailbox-copy recipients, file names, indicators, notes and conclusions, and the senders, recipients and subjects of emails, defanged or not; exact indicators come first), `createdAfter` and `createdBefore` (UTC, such as `2026-12-31` or `2026-12-31T08:00:00Z`), `closedFrom` and `closedBefore` (the same for the first closing), `sort` (`recent` for the latest change first, `urgent` for unassigned and highest risk first, and at the same risk those whose reporter has written something, `created` or `changed`, both the oldest first and [for scripts](#reading-the-queue-with-a-script)), `changedAfter` (only cases whose last change is later), `limit` (`1–200`) and `offset`. With `groupCampaigns=true`, identical untouched (or jointly handed-over) open reports of one email campaign collapse into one queue row carrying `campaignCount` and up to 200 `groupedCases` (`{ caseId, reportedBy, isReporterConfirmed, assignedTo, activityCount, createdAtUtc, reporterAnsweredAtUtc }`, always including the representative row), while `groupedTotal` counts grouped rows, `total` still counts all individual cases, and `hasDifferingReport` indicates when another open report with the same title has a different `campaignKey`; any differing email, any reporter message, any recorded reporter answer, or any individually worked/enriched case stays as its own row. With `onePerEmail=true` (used by Overview), reports with the same subject are deduplicated to the most urgent one plus waiting reporters (up to three confirmed colleagues and one other sender). `triagedAtUtc` says when the automated checks had finished. Without it, the verdict is `Unknown` because nobody knows yet. For a reported email, `reportedBy` names the sender of the report, `isReporterConfirmed` is `false` when anybody can have sent it with that name, `reporterMessage` has what they wrote with it, and `reporterAnsweredAtUtc` when somebody has answered them. |
| `GET /api/v1/cases/export.csv` | `cases:read` | All 5 roles | `200 OK`, `400`, `401`, `403` | The cases of the queue as a table for a spreadsheet, up to 50,000, with when, by whom and as what each was closed. Takes the filters of `/cases/queue`, without `limit` and `offset`, and is recorded as `case.export`. |
| `GET /api/v1/cases/changes` | `cases:read` | All 5 roles | `200 OK`, `401`, `403` | What others have done in your cases during the last 14 days, as `[{ caseId, title, actor, summary, atUtc }]`, newest first and up to 50: anything in a case that you have, that somebody has taken one from you, and that somebody has reopened or closed again one that you had closed. A case in which you have done something since then is not listed. |
| `GET /api/v1/cases/workload` | `cases:read` | All 5 roles | `200 OK`, `401`, `403` | Who has how many active cases, as `[{ person, active, notStarted, overADay, oldestCreatedAtUtc }]`, most first. The entry without a `person` has those that nobody has. |
| `GET /api/v1/cases/{caseId}/related` | `cases:read` | All 5 roles | `200 OK`, `401`, `403`, `404` | Other cases with the same file or indicator, or with an email of the same sender and subject, as `{ cases, total }`. The first 20 are listed as `{ caseId, title, status, classification, verdict, updatedAtUtc, sharedFiles, sharedIndicators, sharedCount, hasSameEmail, samePages, finding }`. `samePages` are links to the same page with other parameters. `hasSameEvidence` is true when everything that your case is about is in the other one as well. Only then does its decision say something about yours, unless it was a true positive. `finding` is what was written when the case was closed. Addresses of your organisation, shared platforms and logos connect nothing. |
| `POST /api/v1/cases/{caseId}/delete` | `cases:delete` | `PlatformAdmin` | `204 No Content`, `400`, `401`, `403`, `404`, `409` | Deletes the case with its evidence and its ended chambers for good. `{ reason }` goes into the ledger as `case.delete`. `409 CaseInUse` when a chamber is running, a block in Defender is active, or removed emails can still be put back. |
| `GET /api/v1/cases/{caseId}/reply` | `cases:read` | All 5 roles | `200 OK`, `401`, `403`, `404` | A short reply to the person who reported the email, as `{ to, subject, text, answered }`. It depends on how the case was closed, and says when the email was removed from their mailbox. It quotes what the reporter wrote, if anything. It has no notes, names of analysts or other mailboxes in it. `to` is missing when the sender of the report is unverified. `answered` is `{ by, atUtc }` when somebody has already answered. NineLives does not send it, but a playbook can. |
| `GET /api/v1/cases/{caseId}/same-email` | `cases:read` | All 5 roles | `200 OK`, `401`, `403`, `404` | Other open cases with the same reported email and verdict on which nobody has worked individually (including reports handed over together to the same assignee with the same note), as `{ cases, others }`. Each is `{ caseId, reporter, verdict, status, assignedTo, createdAtUtc, activityCount }`. `others` counts the remaining open cases with the same subject: something in the email is different, a colleague works on it, or the reporter has written something with it. |
| `GET /api/v1/cases/{caseId}/same-email/replies` | `cases:read` | All 5 roles | `200 OK`, `401`, `403`, `404` | Individual reply drafts for up to 200 other cases (open or closed) sharing the same reported-email `campaignKey`, as `{ reporters: [{ caseId, reporter, isReporterConfirmed, status, classification, reply }], total }` (where `total` is the full count of other matching cases even when >200). Each `reply` has `{ to, subject, text, answered }` with `to` omitted for unverified senders. |
| `POST /api/v1/cases/{caseId}/same-email/close` | `cases:update` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `400`, `401`, `403`, `404` | Closes up to 200 of them with `{ classification, comment, cases: [{ caseId, activityCount }] }`. Answers `{ closed, left, alreadyClosed }`. A case is left open when it has changed since or does not belong to them any more. The first case itself is not closed by this. |
| `GET /api/v1/cases/people` | `cases:update` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `401`, `403` | The people who have signed in or worked on a case, to choose an assignee. |
| `PATCH /api/v1/cases/{caseId}` | `cases:update` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `400`, `401`, `403`, `404`, `409` | Changes any of `{ status, assignedTo, severity, classification, comment, isReporterAnswered }` and records it in the timeline. An empty `assignedTo` clears the assignee. What you send as `classification` and `comment` when you close a case is in [`resolution`](#the-fields-of-a-case) afterwards. `Closed` requires a `classification` (`TruePositive`, `BenignPositive`, `FalsePositive` or `Undetermined`) and a `comment`. With `TruePositive`, `maliciousIndicators` names up to 50 indicators of the case, defanged or not, and exactly these are published. Without it, those are that a check had found malicious by then. What is added to the case later does not get in. A `comment` alone adds a note. Send `expectedActivityCount`, the length of `activity` when you read the case (0 when it has none), to get `409` instead of overwriting a change that you have not seen. What somebody does with a chamber of the case does not count as one. An API key also gets `409` when a person has closed the case: a script can add a note, but not change that decision. |
| `GET /api/v1/cases/{caseId}/indicators` | `cases:read` | All 5 roles | `200 OK`, `401`, `403`, `404` | The indicators of the case with what NineLives thinks of each: `{ indicators: [{ type, value, defangedValue, hasEvidence, isPublished, refusal? }], maxMalicious }`. `hasEvidence` means that a check has found it malicious itself. `refusal` says why it is never published. |
| `GET /api/v1/block-list?type=&days=30&format=json&scheme=` | `cases:read`, or `Security:BlockListToken` | All 5 roles | `200 OK`, `400`, `401`, `403` | What people have confirmed as malicious in the last `days` (1 to 365), without cases that an API key has closed, the newest first, up to 10,000: `{ indicators: [{ type, value, caseId, confirmedAtUtc }], days }`. `type` is `url`, `domain`, `ip` or `sha256`. With `format=text`, one type as plain lines [for a firewall](/integrations/own-tools#a-list-for-the-firewall), and with `scheme=false` links without `https://`. |
| `POST /api/v1/cases/assign` | `cases:update` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `400`, `401`, `403` | Gives up to 200 cases to somebody, optionally with a shared handover note (`comment`, up to 4,000 characters): `{ assignedTo, comment?, cases: [{ caseId, assignedTo }] }`, where each case names who had it when you read the list. Answers `{ assigned, left }`. A case that somebody has taken, closed or deleted since then is in `left` and stays as it is. An empty `assignedTo` at the top clears the assignee. |
| `POST /api/v1/cases/close` | `cases:update` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `400`, `401`, `403` | Closes up to 200 cases with the same finding: `{ classification, comment, cases: [{ caseId, activityCount }] }`, where each case names the `activityCount` that it had in `/cases/queue`. Answers `{ closed, left, alreadyClosed }`. A case that somebody has changed or deleted since then, or that is assigned to somebody else than you, is in `left` and stays as it is. The finding of a closed case is not replaced. When an answer got lost, send the same request again: what it had closed is in `alreadyClosed`. Each closed case has its own entry in the ledger. |
| `POST /api/v1/cases` | `cases:create` *(or `chambers:launch` when `launchDetonationChamber: true`)* | `SocAnalyst`+, `SoarAutomation` *(or `DetonationOperator`+, `SoarAutomation` with chamber)* | `201 Created`, `400`, `401`, `403` | Creates case, extracts/defangs IoCs, inspects up to 10 links, asks Cyberbro, and launches a chamber. Body: `{ title, rawInput?, targetUrl?, severity?, runPhishingInspection = true, runCyberbro = true, launchDetonationChamber = false, browserProfile = "Firefox", chamberTtlMinutes? }`. When only the launch fails, for whatever reason, the answer is still `201`, because the case is stored, and `detonationError` says why. Launch again for this `caseId` instead of creating the case again. **Send an [`externalId`](#one-case-for-each-alert)** when a request can be repeated: then you get `200` with the case that is there, and `existing: true`. |
| `POST /api/v1/inspect/url` | `inspect:url` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `400`, `401`, `403`, `404` | Standalone SSRF-guarded redirect chain, DNS, TLS cert, and punycode phishing inspection (`{ url, caseId? }`). Automatically unwraps supported mail security link wrappers (Safe Links, Proofpoint, Barracuda, Symantec, Trend Micro, Sophos, Trellix, Cisco) to the target URL before inspection. With a `caseId`, which also requires `cases:update`, the result is added to the case. |
| `POST /api/v1/enrich/cyberbro` | `enrich:cyberbro` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `401`, `403`, `404` | Extracts IoCs from `{ rawText, caseId?, engines? }` and queries Cyberbro. With a `caseId`, which also requires `cases:update`, the answers are added to the case and its verdict. Look at `completed`: it is `false` in a `200` when threat intelligence is off or did not answer, and `errorMessage` says why. |
| `GET /cyberbro` *(+ pass-through routes)* | `enrich:cyberbro` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `400`, `401`, `403`, `502` | RBAC-gated reverse proxy to Cyberbro interactive workbench (`/cyberbro`, `/analyze`, `/results/{id}`, `/graph/{id}`, `/export/{id}`, `/history`, `/stats`). |
| `POST /api/v1/artifacts/analyze` | `artifacts:analyze` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `400`, `401`, `403`, `404`, `413`, `415`, `503` | In-memory static malware analysis up to 25 MiB (`{ fileName, contentBase64, password?, caseId?, runCyberbroHashLookup = true, runPhishingInspection = true }`). Or send the file as it is, with the type `message/rfc822` or `application/octet-stream` (or `text/plain` together with a `fileName`) and the other fields except the password in the address: `?fileName=report.eml&runPhishingInspection=false`. With a `caseId`, which also requires `cases:update`, the file is added to that case. With `externalId`, a repeated upload gets the first result. With `runPhishingInspection`, the links in an email, a calendar invitation (`.ics`), a document, a shortcut or a QR code are opened. The password opens a protected file and is not stored. For an email, `email.text` has the beginning of its text. `qrCodes` lists what the QR codes in the file say. `verdict` and `riskScore` include the links and threat intelligence. `caseVerdict` and `caseRiskScore` are those of the case, which can have worse evidence, and `explanation` says why, and what nobody has checked. Show that to people, and not `reasons`, which only adds up points. The result is final. Sending a file again makes a second case, unless both have the same [`externalId`](#one-case-for-each-alert), which can be in the address as well. |
| `GET /api/v1/cases/{caseId}/export/report` | `cases:read` | All 5 roles | `200 OK` (`text/html`), `401`, `403`, `404` | Downloads the case as a document for people, in one HTML file without scripts and links, for example to attach it to a ticket. Logs `case.export.report`, and the report names this entry with its hash. Includes acted-on uncertain email copies in **Who got the email** and **What was done**. With `notes=false`, the history and everything that analysts have written are left out, for readers outside the team. |
| `GET /api/v1/cases/{caseId}/export/stix` | `cases:read` | All 5 roles | `200 OK`, `401`, `403`, `404` | Downloads the case as a STIX 2.1 bundle with indicators and ATT&CK techniques. Indicators are included only for `Malicious` and `Suspicious` verdicts, and follow the [same rules](/integrations/sentinel-soar#which-indicators-are-published) as threat intelligence. |
| `GET /api/v1/reports/period?from=2026-12-01&before=2027-01-01` | `cases:read` | All 5 roles | `200 OK`, `400`, `401`, `403` | What became of the cases that came in during a period of up to 366 days, as they are now: `received`, `outcomes`, `hoursToFirstLook` and `hoursToClose` (medians), `reporters`, `days`, `verdicts`, `rules`, `emails`, `sources`, and `before` with the totals of the period of the same length before it. `emails`, `rules` and `sources` have the first 10. Nothing in it is about the people who work on the cases. |

## Microsoft Defender XDR

Hunting and blocking return `503` (`DefenderNotConfigured`) when `Defender__Enabled=false`. The options for blocking can always be read. Removing emails returns `503` (`EmailRemovalNotConfigured`) unless `Defender__AllowEmailRemoval=true`. When any Defender endpoint (or `POST /api/v1/sentinel/incidents/ingest`) is called with a scoped API key that lacks `cases:read`, the returned case contains only the outcome summary (without raw input, indicators, email text, evidence, `exposure`, `emailCopies`, `defenderBlocks`, or analyst notes). NineLives logs a startup warning (and shows it in **System**) for any API key scoped to `defender:hunt` or `defender:block` without `cases:read` so administrators know to add `cases:read` if the caller reads those Defender result fields. The shipped Sentinel playbooks do not need `cases:read`.

| Method & Path | Required Permission | Allowed Roles | Responses | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST /api/v1/cases/{caseId}/defender/hunt` | `defender:hunt` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `401`, `403`, `404`, `503` | Searches tenant telemetry and returns the case with `exposure`. Microsoft errors are reported in `exposure.errorMessage`. |
| `POST /api/v1/cases/{caseId}/defender/emails` | `defender:hunt` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `401`, `403`, `404`, `503` | Finds the emails of the case, and others with the same malicious file or link, in all mailboxes. Changes nothing there. Returns the case with `emailCopies`: up to 500 `copies` with `matchedBy`, `isCertain`, `isInMailbox` and `location`, what was `notSearched`, and `errorMessage` when Microsoft refused. |
| `POST /api/v1/cases/{caseId}/defender/emails/remove` | `defender:block` | **`PlatformAdmin` only** | `200 OK`, `400`, `401`, `403`, `404`, `503` | Has Defender take emails out of their mailboxes: `{ copies: [{ networkMessageId, recipient }], reason }`. Only those in `emailCopies` that are in a mailbox and have not already been confirmed removed in this case or in any other case of the same campaign (unless put back, unconfirmed, or found still in the mailbox by a fresh search more than an hour later). Otherwise `400` naming who removed it, when, and (when in another case) which case ID, and nothing is removed. Returns the case, whose copies have `removedAtUtc`, or an `error`. |
| `POST /api/v1/cases/{caseId}/defender/emails/return` | `defender:block` | **`PlatformAdmin` only** | `200 OK`, `400`, `401`, `403`, `404`, `503` | Has removed emails put back into the inbox, with the same body. The copies have `returnedAtUtc`. |
| `GET /api/v1/cases/{caseId}/defender/block-options` | `defender:block` | **`PlatformAdmin` only** | `200 OK`, `401`, `403`, `404` | Lists every extracted indicator with the action Defender would take or its refusal reason (returns indicator options including refused indicators, without case text or analyst notes). |
| `POST /api/v1/cases/{caseId}/defender/block` | `defender:block` | **`PlatformAdmin` only** | `200 OK`, `400`, `401`, `403`, `404`, `503` | Blocks `{ indicators, reason }`. Returns `400` without blocking anything if any value is refused. Check `defenderBlocks[].succeeded` for each result. |
| `POST /api/v1/cases/{caseId}/defender/unblock` | `defender:block` | **`PlatformAdmin` only** | `200 OK`, `400`, `401`, `403`, `404`, `503` | Ends blocks of the case before their time: `{ indicators, reason }`. Returns the case, whose `defenderBlocks` have `removedAtUtc`, or an `error` when Defender did not remove one. One that another case has asked for, too, stays in Defender. |

### Reading the queue with a script

The orders `recent` and `urgent` are for people: a case moves when somebody works on it, so a script that reads page by page can miss one. Ask for what comes after the last case that you have, and not for a page number, because a case that is deleted would move all others.

```bash
# Every new case since a time. Keep the last value of $since for the next run.
since=2026-12-26T00:00:00Z
while :; do
  page=$(curl -fsS -H "X-Api-Key: $NINELIVES_API_KEY" "https://soar.example.com/api/v1/cases/queue?status=all&sort=created&createdAfter=$since&limit=200")
  jq -r '.cases[] | [.caseId, .createdAtUtc, .verdict, .triagedAtUtc // "running"] | @tsv' <<<"$page"
  since=$(jq -r --arg since "$since" '.cases[-1].createdAtUtc // $since' <<<"$page")
  [ "$(jq '.cases | length' <<<"$page")" -eq 200 ] || break
done
```

To mirror the cases to another system, read those that have changed: `sort=changed&changedAfter=$since`, and take `updatedAtUtc` instead of `createdAtUtc`. Each change has a time of its own, so none is missed. A case that somebody changes while you read comes again at the end. A deleted case is only in the ledger, as `case.delete`.

The page [Reports](/actions/reports) has the usual figures of a month. For your own, download two tables. What came in: `/api/v1/cases/export.csv?status=all&createdAfter=2026-12-01&createdBefore=2027-01-01`. What was closed, also when it came in earlier: `/api/v1/cases/export.csv?status=all&closedFrom=2026-12-01&closedBefore=2027-01-01`. Times are in UTC, or say otherwise: `2026-12-01T00:00:00+11:00`.

`Hours until closed` ends with the first closing. When somebody corrects a case later, `Classification` and `Closed by` have the new decision, and `First classification` and `First closed by` the first one. `First look` is when a person first assigned, changed or noted something. `Rules` lists the [rules](/actions/artifact-analysis) that matched, each with its number and name, so that you can count which ones cause false alarms.

### One case for each alert

A program cannot know whether a request without an answer has arrived. Give every new case the name that it has in your system as `externalId`, such as the number of an alert or the `Message-ID` of an email, with up to 200 characters. When you send it again, also days later, nothing is checked or created a second time:

```bash
curl -fsS -X POST https://soar.example.com/api/v1/cases \
  -H "X-Api-Key: $NINELIVES_API_KEY" -H "Content-Type: application/json" \
  -d '{"title":"Sign-in from two countries","rawInput":"203.0.113.7 and 198.51.100.4","externalId":"siem-4711"}'
```

| Answer | Meaning |
| :--- | :--- |
| `201` | There is a new case. |
| `200` with `existing: true` | It was there already, as it is now, perhaps closed. What you sent this time was ignored. |

The name belongs to your API key, so two tools can use the same numbers. **For files, the file has to be the same as well:** whoever sends an email chooses its `Message-ID`, and must not get the verdict of an earlier one with it. A key without `cases:read` gets the verdict, and not what others have added to the case. A case that somebody has deleted does not count. The search of the console and `q` find it. Files take it, too: `/api/v1/artifacts/analyze?externalId=siem-4711`. An incident of Sentinel has [its own rule](/integrations/sentinel-soar#retries).

### The fields of a case

`GET /api/v1/cases/{caseId}` has the whole case. These are the fields that other systems need most:

| Field | Meaning |
| :--- | :--- |
| `caseId`, `title`, `source` | `source` is `SampleUpload` for an email or file, `MicrosoftSentinel` or `Manual`. |
| `sentinelIncidentId`, `sentinelIncidentNumber` | The incident, if the case came from one. |
| `externalId` | The [name in your system](#one-case-for-each-alert), if you gave one. Also in the queue. |
| `status`, `assignedTo`, `severity` | `Open`, `InProgress` or `Closed`. `assignedTo` is missing when nobody has the case. |
| `verdict`, `riskScore`, `explanation` | What the automated checks say, and why. People do not change it. |
| `triagedAtUtc` | When the checks had finished. While it is missing, the verdict is `Unknown` because nobody knows yet. |
| `resolution` | What people decided: `{ classification, comment, closedBy, closedAtUtc, verdict, maliciousIndicators?, areIndicatorsFromChecks? }`. Missing while the case is open. |
| `firstResolution`, `reopenCount` | The first decision, if somebody has opened the case again. |
| `activity` | The history, oldest first: `[{ atUtc, actor, summary, comment? }]`. Its length is the `expectedActivityCount` for a change. |
| `extractedIocs` | Everything that looks like an indicator: `[{ type, value, defangedValue }]`. **Also harmless ones,** such as the links of the brand that an email imitates. Do not block this list. Use the [block list](/integrations/own-tools#a-list-for-the-firewall). |
| `reporter`, `reporterAnswer` | Who reported the email, what they wrote, and who has answered them. |
| `campaignKey` | Deterministic 32-hex-character SHA-256 key for reported emails (covering whole-email fingerprint, sender, `Reply-To`, authentication result, matched rules, static verdict, and case-level verdict). Identical reports share this key for queue grouping and campaign reply lookup. |
| `createdAtUtc`, `updatedAtUtc`, `createdBy` | `updatedAtUtc` changes with everything that happens to the case. |

In `/cases/queue`, `classification`, `closedBy`, `closedAtUtc` and `lastNote` are fields of the case itself.

## Detonation Chambers & Admin Workspace Quarantine

| Method & Path | Required Permission | Allowed Roles | Responses | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET /api/v1/chambers?activeOnly=false&limit=200` | `chambers:read` | All 5 roles | `200 OK`, `401`, `403` | Lists chambers, active ones first, then the newest. Without `limit`, returns every chamber ever launched. |
| `GET /api/v1/chambers/{chamberId}` | `chambers:read` | All 5 roles | `200 OK`, `401`, `403`, `404` | Returns full `DetonationChamber` record including quarantine metadata. |
| `POST /api/v1/chambers/launch` | `chambers:launch` | `DetonationOperator`, `SoarAutomation`, `PlatformAdmin` | `201 Created`, `400`, `401`, `403`, `404`, `502`, `503` | Provisions a Kasm CE (or legacy Neko) browser session, and answers when it can be used (`{ caseId, targetUrl?, sampleSha256?, browserProfile, ttlMinutes? }`). `caseId` is a case or `CASE-ADHOC`. `ttlMinutes` is kept between 1 and the limit of the operator. Each call starts a session, so do not repeat one that you did not get an answer for: look at `GET /api/v1/chambers?activeOnly=true` first. When all are in use, you get `503` with `Retry-After`. |
| `POST /api/v1/chambers/{chamberId}/token` | `chambers:access` | `DetonationOperator`, `PlatformAdmin` | `200 OK`, `401`, `403`, `404`, `409`, **`423 Locked`** | Mints short-lived AES-256-GCM ephemeral chamber token (max 5m or TTL), sets chamber cookie, preserves Kasm `#/connect/kasm/...` fragment. Returns **`423 Locked`** when quarantined, or `409` if the chamber stopped running concurrently while recording opening. |
| `GET /api/v1/chambers/{chamberId}/authorize` | Chamber Token OR `chambers:access` | `DetonationOperator`, `PlatformAdmin`, valid chamber token | `200 OK`, `401`, `403`, `404` | Caddy/WAF `forward_auth` verification endpoint (accepts `?token=`, `X-NineLives-Chamber-Token`, chamber cookie, or operator session). Records who opened the chamber, returns **`401 SessionEnded`** for tokens issued before an administrator ran **End Sessions** for that user, and returns **`403 Forbidden`** when quarantined, burned, or expired. |
| `POST /api/v1/chambers/{chamberId}/quarantine` | `chambers:quarantine` | **`PlatformAdmin` only** | `200 OK`, `401`, `403`, `404`, `409` | Immediately quarantines a `Running` workspace (`{ reason?, terminateUpstreamSession? }`), locks analyst access (`423`/`403`), and logs `chamber.quarantine`. |
| `POST /api/v1/chambers/{chamberId}/release` | `chambers:quarantine` | **`PlatformAdmin` only** | `200 OK`, `401`, `403`, `404`, `409` | Releases a `Quarantined` workspace back to `Running` (`{ reason? }`) if TTL has not expired, logging `chamber.quarantine.released`. |
| `POST /api/v1/chambers/{chamberId}/extend` | `chambers:launch` | `DetonationOperator`, `SoarAutomation`, `PlatformAdmin` | `200 OK`, `400`, `401`, `403`, `404`, `409` | Gives a running chamber more time (`{ minutes? = 15 }`), at most `MaxTtlMinutes` from now and 8 hours in all, and logs `chamber.extend`. `409` when it does not run any more or already has the longest time. |
| `POST /api/v1/chambers/{chamberId}/burn` | `chambers:burn` | `DetonationOperator`, `SoarAutomation`, `PlatformAdmin` | `200 OK`, `401`, `403`, `404`, `502` | Immediately destroys the Kasm CE session (`destroy_kasm`, `force: true`) or legacy container (`{ reason? }`) and logs `chamber.burn`. |

## Microsoft Sentinel SOAR & Audit Ledger

| Method & Path | Required Permission | Allowed Roles | Responses | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST /api/v1/sentinel/incidents/ingest` | Valid HMAC-SHA256 OR `sentinel:ingest` | Sentinel Playbook (HMAC), `SoarAutomation`, `PlatformAdmin` | `200 OK`, `400`, `401`, `403` | Creates a case for an [incident](#the-body-of-an-incident), runs all checks, and answers when they are finished, after 75 seconds at most and the time for a chamber. Safe to repeat for [10 minutes](/integrations/sentinel-soar#retries). After that, the same incident gets a new case, so look for its ID first: `/cases/queue?status=all&q=<incidentId>`. Rejects replayed HMAC signatures (`401`, `TM-05`). |
| `POST /api/v1/sentinel/cases/{caseId}/writeback` | `sentinel:writeback` | `SocAnalyst`+, `SoarAutomation` | `200 OK`, `401`, `403`, `404` | Posts a summary comment to the incident, publishes indicators that Sentinel does not have yet, and logs `sentinel.writeback`. Check `succeeded`: it is `false` in a `200` when Sentinel is off or refused something. |
| `GET /api/v1/audit?limit=100&q=&actor=&outcome=&from=&before=&afterSequenceId=` | `audit:read` | All 5 roles | `200 OK`, `401`, `403` | Returns the newest matching entries (`limit` `1–1000`), `totalMatching`, and the `chainHealth` summary. `q` searches the time, actor, role, address, action, resource, outcome and details in the whole ledger. `actor` is the exact name of one person, key or service, and finds only what they have done. `from` and `before` limit the time (UTC, such as `2026-12-31` or `2026-12-31T08:00:00Z`); `before` itself does not count. With `afterSequenceId` it returns the entries after that one, oldest first. That reads the whole ledger, so it is refused together with a filter. |
| `GET /api/v1/audit/verify` | `audit:read` | All 5 roles | `200 OK`, `401`, `403` | Reads the whole ledger again and checks every entry. **Look at `isValid`:** a changed ledger is a `200` with `isValid: false`, the `firstBrokenSequenceId` and a `failureReason`. For a monitor that only sees the status, `/readyz` answers `503`. |
| `GET /api/v1/audit/export.csv?q=&actor=&outcome=&from=&before=` | `audit:export` | `SocViewer`+, but not `SoarAutomation` | `200 OK` (`text/csv`), `400`, `401`, `403` | The matching entries as a table for a spreadsheet, newest first, up to 50,000. Logs `audit.export` with the filters. |
| `GET /api/v1/audit/export/cef?limit=500&afterSequenceId=` | `audit:export` | `SocViewer`+, but not `SoarAutomation` | `200 OK` (`text/plain`), `401`, `403` | Exports up to 5,000 audit entries in ArcSight / Sentinel CEF v0 format and logs `audit.export`. Without `afterSequenceId` it returns the newest. To page through the whole ledger, start at `0` and pass back the `X-NineLives-Last-Sequence-Id` response header. `complete=true` returns the whole ledger as a file instead, ending with the entry for the export itself. |
| `POST /api/v1/audit/ship-sentinel` | `admin:audit_ship` | **`PlatformAdmin` only** | `200 OK`, `401`, `403` | Sends every entry Sentinel does not have yet now, instead of within a minute. Returns `{ "shipped": "true", "entryCount": "200" }`, with both values as text. |

### The body of an incident

| Field | Default | Meaning |
| :--- | :--- | :--- |
| `incidentId` | required | How you recognise the incident. For Sentinel, its resource name, where the comment goes. |
| `title` | required | The title of the case, and searched for indicators. |
| `incidentNumber`, `description` | none | The description is searched for indicators as well. |
| `severity` | from the verdict | `High`, `Medium`, `Low` or `Informational`. |
| `subscriptionId`, `resourceGroupName`, `workspaceName` | those of the operator | The workspace of the incident. |
| `entities` | none | A list of `{ kind, value, additionalData? }`. `kind` is only a label, such as `Url`, `Ip` or `FileHash`. The indicator is in `value`, also in a form like `hxxps://a[.]example`. The entities of Sentinel look different and have to be converted, as the playbooks do. |
| `autoLaunchDetonation`, `browserProfile` | `false`, `Firefox` | Starts a chamber with the first link. |
| `writeBackToSentinel` | **`true`** | Writes the comment and the indicators to Sentinel. |

The answer has these fields:

| Field | Meaning |
| :--- | :--- |
| `case` | The case with `caseId`, `verdict` and `riskScore`. |
| `existing` | `true` when the incident had arrived within the last 10 minutes with all of these indicators. Then this is its case, and nothing is checked again. A chamber or a comment that failed the first time is tried again. |
| `ignoredEntityCount` | How many entities had no `value`. |
| `detonationError` | Why the chamber that you asked for did not start. |
| `sentinelWriteBack` | What reached Sentinel. Look at `succeeded`. |

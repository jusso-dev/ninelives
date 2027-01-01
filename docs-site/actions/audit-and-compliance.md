# Audit ledger

<RoleBadges
  :roles="['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['audit:read', 'audit:export', 'admin:audit_ship']"
  label="Read and verify (everybody) · Export (all human roles):"
/>

The ledger records successful SAML sign-ins, full case reads, case changes, chamber launches, access issuance, block requests and server preparation of exports. Each entry includes the previous hash so you can detect later changes.

An export entry cannot prove delivery, saving or printing. A paginated CEF request adds no `audit.export` entry if the page is empty or contains only the requesting actor’s own `audit.export` entries. See [sampling limits](#sampling-limits) for repeated refusals. Keep independent access logs if you need every request.

<ScreenshotFigure
  src="/screenshots/06-audit-and-rbac.png"
  alt="The audit ledger with one entry opened"
  title="The audit ledger"
  caption="Open a row to see its hashes and the details recorded for that action."
  :roles="['All Authenticated']"
/>

## Find an entry

- **Search** looks through every entry, not only the ones shown: for a person, a role, an address, an action, the number of a case or a chamber, or a link. A link can be entered as `hxxps://a[.]example`.
- **What has this person done?** Open one of their entries and choose **Only This Actor**. A search for their name also finds what others have done with it, such as a case that was assigned to them. This works for API keys, too.
- Filter by **outcome** and by date. Days are in UTC, and the last one counts.
- Choose a row to see its hashes, details and source address when recorded. A click on the short hash copies the whole one.
- A case leads to its entries with **Show in Audit Ledger** under **Activity**.

**Download CSV** saves the entries that match the filters as a table. The name of the file ends with the number of the entry that the download has left in the ledger, which records the filters and who requested it. A table is for reading. To prove that nothing was changed, use **Export CEF** or `audit.jsonl`, which `scripts/verify-ledger.py` can check. Every role for people can do both.

### Who opened a case

Use this when reviewing a handover or investigating access to a report. Every signed-in role can read all cases and search the ledger. Assignment does not restrict access. Keys can be scoped more narrowly. To investigate without adding your own case read, start in **Audit Ledger** and search for the exact case ID.

1. From an open case choose **Activity** and **Show in Audit Ledger**. The console fills in the case ID. This is a text search, so check the **Resource** column for the exact ID.
2. Find **Read case** (`case.read`). Check the resource type, account, UTC time and outcome. **Success** covers the resources in the table below. **NotFound** means a full case lookup found no case at that ID. Choose **Not found** in the outcome filter to check stale links. A named API key appears as `name@automation.ninelives.local`.
3. Open the row and choose **Only This Actor** to narrow the search. Use **From** and **To** for inclusive UTC dates. Clear the actor filter with the **×** beside the name. Search for `case.read` instead of an ID to review reads across cases.
4. Choose **Verify Ledger** to check the entries. If the event is missing, clear the filters, check the UTC date and refresh. Check when the server was upgraded and whether the caller requested the full case. Escalate a failed verification or storage error to the platform administrator.

![Expanded case.read entry with the case ID, reader, result and UTC time, filtered to one account](/screenshots/41-case-read.png)

| Resource | What the server selected or prepared |
| --- | --- |
| Case | One full case. Opening, reloading or following a direct link can each add an entry. So can a PATCH that changes nothing, a repeated external ID or a duplicate Sentinel incident if the account receives the full case. Changes have their own entries. |
| Cases | One entry with the comma-separated IDs selected by `GET /api/v1/cases` before streaming. The default is 50 cases and the maximum is 200. Empty selections add no entry. Open the row to see all IDs. |
| Indicators | The indicators requested for a case, for example when choosing a true positive. |
| Reply draft | A draft requested for one reporter. Copying a reply may fetch it again. |
| Campaign replies | The parent ID followed by up to 200 other case IDs with drafts. The console can fetch these automatically. A parent ID alone means the response had no other drafts. |

**Coverage.** A read leaves case activity, assignment and last-change time alone. Queue summaries, ledger searches, internal lookups and `/related`, `/same-email` and `/defender/block-options` have no individual read event. These views may contain case details. Exports have separate actions. HTML case reports exclude `case.read` before counting and limiting history. Use the ledger to investigate access.

**Limits.** An entry cannot establish delivery, who was at the keyboard or how long information was visible. A bulk response can stop early or omit a case deleted after selection. Missing full cases are logged only for IDs matching the generated format, such as `CASE-20270102-0123ABCD`. Sign-in and permission refusals follow the existing [sampling rules](#sampling-limits). If writing the read fails, the server withholds the response. For `503 StorageUnavailable`, follow [disk recovery](/getting-started/operations#the-disk-is-full) before retrying.

**Privacy and upgrade.** Recording is automatic from upgrade, with no switch, new permissions or historical backfill. Reload open tabs for the new label. The only case-read data are account, case ID, UTC time and result. The ledger adds its action, resource type, sequence, entry ID and chain hashes. The role, sign-in method and source IP are blank and details are empty. No subject, mail text, links, notes, attachment names or contents are copied into the event. Read entries remain after case deletion and appear in audit exports. Update `scripts/verify-ledger.py` with the server. CEF omits empty `spriv`, `src` and `cs3` fields. The verifier restores empty strings for these fields. Missing cases use informational severity 3. Check your collector’s event length limit with a 200-case selection. Polling a nonempty page every minute adds 1,440 entries a day. Use `/api/v1/cases/queue` for summaries.

### Check a recorded score

1. With `audit:read`, search **Audit Ledger** for the file name. Open its **Analysed a file** (`sample.analyze`) row and read **Verdict** together with **Risk score**.
2. An unknown verdict with `0 (unavailable)` means there was no usable score. Keep investigating. A known verdict can have a measured zero. An unknown verdict can still carry positive evidence.
3. With `audit:export`, choose **Download CSV**. The final column **Risk score available** says `yes` or `no`, or stays blank when the entry has no score field. Use that column before interpreting the number in **Details**. Update positional imports on upgrade. Old and new entries retain their stored numbers and hashes.

![Details of a synthetic file analysis with an unknown verdict and an unavailable zero](/screenshots/31-audit-risk.png)

## Verify an export

**Checking that a CEF export is complete:** `GET /api/v1/audit/export/cef?complete=true` sets `X-NineLives-Last-Sequence-Id` in the response headers before streaming begins and ends with its own `audit.export` entry bearing that sequence number (`cn1=<id>`). If an administrator ends your session (`End Sessions`) while the file is still downloading, NineLives makes a best-effort attempt to write `# INCOMPLETE: NineLives stopped this export at sequence <N> of <M> because the session ended.` before aborting the stream. Always verify completeness by confirming the download finished cleanly and the final CEF line's `cn1` matches `X-NineLives-Last-Sequence-Id` — the absence of `# INCOMPLETE` alone does not prove completeness if the connection dropped before the marker could be flushed.

**How SIEM collectors and `scripts/verify-ledger.py` handle `# INCOMPLETE:` lines:**
- `scripts/verify-ledger.py` rejects any CEF file containing a `# INCOMPLETE:` line (or any unexpected non-`CEF:` line) with `NOT VALID: Export is incomplete` instead of accepting a truncated export.
- Most SIEM CEF collectors expect every line to begin with `CEF:0|` and either drop, dead-letter, or raise a parse error on a `# INCOMPLETE:` comment line. **Do not stream ad-hoc CEF exports directly into a live SIEM collector** — use the paginated JSON endpoint below for automated SIEM ingestion, and treat CEF exports as point-in-time archival/auditor downloads that you verify with `scripts/verify-ledger.py` before importing.

**Verify Ledger** checks every entry at once. The line above the table says when that was done last.

## What the chain proves, and what it does not

Every entry has a number, the hash of the entry before it, and a hash of its own over all of its fields. Whoever changes, removes or inserts an entry in the middle with a database tool breaks the chain:

- **Verify Ledger** and `GET /api/v1/audit/verify` report it at once, with the number of the first broken entry and the reason. The console shows it in the bar at the top.
- NineLives checks new entries every five minutes and all of them every 15 minutes, also when nobody looks. What it finds goes into the log and into the ledger as `audit.chain.broken`, and `/readyz` answers `503`.
- A ledger that is replaced while NineLives runs is reported until the next start, also when the new one has a valid chain.
- **To remove the newest entries breaks no chain,** because the others still fit together. NineLives notices it at the next start when `audit.jsonl` next to the database has more entries than the ledger, and then writes `audit.chain.broken` into it. Somebody who shortens that file as well is only noticed by the copy in Sentinel.
- **To write the whole ledger anew breaks no chain either.** At the start, NineLives compares the hash of the last entry in `audit.jsonl` with the ledger. It covers all entries before it, so one difference anywhere is enough. This helps when somebody could only change the database, and not when they could change that file as well.
- Triggers in the database that could keep entries out of the ledger are reported as well.
- In Sentinel, the rule for a broken chain compares each entry that arrives with the one before it. So it also notices a ledger that was rewritten or replaced together with `audit.jsonl`.

::: warning Somebody who can write to the database can compute a new chain
The hashes need no secret, so the chain alone does not prove that the ledger is the original one. An administrator of the host can stop NineLives, replace the ledger, and compute every hash again. **Only a copy that they cannot change shows it:** [send the ledger to Sentinel](#continuous-shipping-to-microsoft-sentinel), or write down the number and the hash of the newest entry regularly (printed by `--backup` and `--restore`). While `--restore` cross-checks `cases` verdicts, classifications, and timestamps against `audit_ledger` and discards backup `sessions` rows, an adversary who rewrites both the cases and the entire hash chain can only be caught by comparing the restored newest entry against Sentinel or an out-of-band backup checksum; see [Restore](/getting-started/operations#restore).
:::

### Checking the ledger without NineLives

An auditor should not have to trust the program that is being audited. [`scripts/verify-ledger.py`](https://github.com/jusso-dev/ninelives/blob/main/scripts/verify-ledger.py) needs nothing but Python. It reads `audit.jsonl`, the CEF export, and answers of `GET /api/v1/audit?afterSequenceId=0`:

```bash
python3 verify-ledger.py audit.jsonl
# Is it still the ledger from which I know entry 4711, for example from Sentinel?
python3 verify-ledger.py audit.jsonl 4711 <hash of entry 4711>
```

To write a check of your own, join these fields with `|`, encode the text as UTF-8, and compute its SHA-256 hash in lower case:

`SequenceId`, `EntryId`, `TimestampUtc`, `Actor`, `ActorRole`, `AuthMethod`, `SourceIp`, `Action`, `ResourceType`, `ResourceId`, `Outcome`, `DetailsJson`, `PreviousHash`

- The time has seven decimals and ends with `+00:00`. JSON leaves out zeros at the end, so put them back.
- In all other fields, `\` becomes `\\` and `|` becomes `\|`.
- `DetailsJson` is the text as it is after reading the entry, not formatted again.
- The first entry has 64 zeros as `PreviousHash`.

For example, this entry

```json
{"sequenceId": 1, "entryId": "aud_0f8fad5bd9cb469fa16570867728950e", "timestampUtc": "2026-12-26T02:15:04.12345+00:00", "actor": "ana@contoso.com", "actorRole": "SocAnalyst", "authMethod": "SAML2", "sourceIp": "203.0.113.7", "action": "case.update", "resourceType": "InvestigationCase", "resourceId": "CASE-20261226-1A2B3C4D", "outcome": "Success", "detailsJson": "{\"comment\":\"Mail | web\"}", "previousHash": "0000000000000000000000000000000000000000000000000000000000000000", "entryHash": "adac3693b71e841e2a6fc5393e3ee4f5359f8ab29e2d6458ded1d6d3c2d72d5e"}
```

gives this text, whose hash is `entryHash`:

```text
1|aud_0f8fad5bd9cb469fa16570867728950e|2026-12-26T02:15:04.1234500+00:00|ana@contoso.com|SocAnalyst|SAML2|203.0.113.7|case.update|InvestigationCase|CASE-20261226-1A2B3C4D|Success|{"comment":"Mail \| web"}|0000000000000000000000000000000000000000000000000000000000000000
```

The numbers give the order of the entries. The times come from the clock of the host, so an entry can have an earlier time than the one before it when somebody has set the clock back.

## Every action in the ledger

When recorded, the role field lists all roles that the person had at that moment, for example `SocAnalyst, PlatformAdmin`.

| Category | Audit Action Name | Outcomes | Trigger |
| :--- | :--- | :--- | :--- |
| **Platform** | `platform.startup` | `Success` | NineLives has started. The details have what is in force from then on: the version and commit, which group has which role, the API keys with their roles and limits, and after how many days closed cases are deleted. Settings are changed outside NineLives, so compare the entries of two starts to see what has changed. Everybody who can read the ledger sees this, also a `SocViewer`. There are no secrets in it. |
| **Platform** | `platform.backup` | `Success` | Somebody made a backup, which contains all cases, with the number and hash of its newest entry. |
| **Platform** | `platform.restore` | `Success` | A backup replaced the database. The newest entries of both are named, so that everybody sees how many are missing. The replaced one was kept as a file. `deletedCasesThatAreBack` names cases deleted after the backup, `redactedCasesThatAreBack` names cases whose personal details were removed after the backup and may be back now, and `differsFromTheReplacedLedgerAt` the first entry where the two ledgers do not agree. An earlier restore explains that. |
| **Auth / SAML** | `saml.authn_request.issued` | `Success` | `GET /saml/login` issued an SP-initiated `AuthnRequest`. |
| **Auth / SAML** | `saml.acs.authenticated` | `Success` | `POST /saml/acs` verified XMLDSig and issued session cookie. The details have the SHA-256 hash of the assertion's ID, because some providers use the ID to end the session. |
| **Auth / SAML** | `saml.acs.rejected` | `Denied` | Invalid XMLDSig, replay, XSW attempt, or fail-closed unmapped user. |
| **Auth / SAML** | `saml.slo.completed` | `Success` | SAML Single Logout ended a session. |
| **Auth / Session** | `auth.dev_login` | `Success` | Somebody signed in without a password, which only works in development. |
| **Auth / Session** | `auth.logout` | `Success` | User signed out via `POST /api/v1/auth/logout`. |
| **Auth / Session** | `session.end` | `Success` / `Degraded` | An administrator ended all sessions of a person (with their session IDs), invalidated their chamber tokens, and destroyed their active chambers (`chambersEnded`, `chambersFailed`, `chambers`). `Degraded` when an upstream chamber destroy has not been confirmed yet. |
| **Auth / Session** | `auth.permission.denied` | `Denied` | A signed-in user or API key asked for something that the role does not allow. |
| **Auth / Session** | `auth.api_key.rejected` | `Denied` | A request came with an API key that is not known. |
| **Cases & Triage** | `case.read` | `Success` / `NotFound` | A case, batch, indicator list or reply draft was requested, or a generated case ID was missing. See [Who opened a case](#who-opened-a-case). |
| **Cases & Triage** | `case.create` | `Success` | A case was created by hand or from an incident of Sentinel, with the address that was entered. |
| **Cases & Triage** | `case.update` | `Success` | A case was assigned, annotated, closed or reopened, or its severity changed, with the values from before. Closing also records the verdict at that time. |
| **Cases & Triage** | `case.export.stix` | `Success` | The server prepared a STIX bundle for the case. |
| **Cases & Triage** | `case.export.report` | `Success` | The server prepared a case report. The report has the number and the hash of this entry. |
| **Phishing** | `phishing.inspect` | `Success` | A single URL was inspected with `POST /api/v1/inspect/url`. The links of a case are part of `case.create`. |
| **Phishing / SSRF** | `phishing.inspect.blocked_ssrf` | `Denied` | URL or redirect hop blocked by `ISsrfGuard` (RFC1918/IMDS/loopback), up to 10 for each case. For links that arrive in an email or a Sentinel incident, only attacks count: a link to your own intranet is no entry. |
| **Cases & Triage** | `case.export` | `Success` | The server prepared a queue CSV and recorded the case count and filters. |
| **Cases & Triage** | `case.delete` | `Success` | An administrator deleted a case, with the reason, where it came from, and whether it was closed. Not what it was about. Or old closed cases were deleted, with their IDs, because `Storage__DeleteClosedCasesAfterDays` is set. |
| **Cases & Triage** | `case.personal_data.redacted` | `Success` | An administrator removed personal details from an open or closed case (`POST /api/v1/cases/{caseId}/redact-personal-data`), with the reason, status, verdict, and how many actively removed mailbox references were retained for Defender return. |
| **Cases & Triage** | `case.links.rechecked` | `Success` | An analyst or automation re-checked HTTP/HTTPS links on an existing case (`POST /api/v1/cases/{caseId}/recheck-links`), recording how many links were checked, the previous and new verdict, the new risk score, and the case status. |
| **Threat Intel** | `cyberbro.enrich` | `Success` / `Degraded` | Indicators were looked up with `POST /api/v1/enrich/cyberbro`. The first 50 are named, because services outside know them now. The lookup of a new case is part of `case.create`. |
| **Threat Intel** | `cyberbro.live_ui.open` | `Success` / `Degraded` | Analyst opened the start page of the RBAC-gated `/cyberbro` live workbench. |
| **Threat Intel** | `cyberbro.live_ui.analyze` | `Success` / `Failed` / `Degraded` | Analyst submitted indicators through the Cyberbro pass-through route `POST /analyze`, recording the upstream outcome, body size, and up to 50 sanitized/defanged indicators across the submitted payload (including form-encoded fields). |
| **Threat Intel** | `cyberbro.live_ui.export` | `Success` / `Failed` / `Degraded` | An analyst requested threat-intelligence results through the Cyberbro pass-through routes `GET /export/{analysisId}` or `GET /api/results/{analysisId}`, recording the upstream outcome. |
| **Static Malware** | `sample.analyze` | `Success` | In-memory static artefact scan completed. |
| **Static Malware** | `sample.reporter_muted` | `Refused` | An email upload was refused (`400 ReporterMuted`) because its reporter or sender address is currently listed in `Security:MutedReporters`. |
| **Chambers** | `chamber.launch` | `Success` / `Failed` | An isolated browser was started, with the address that it opened, or could not be started, with the reason. |
| **Chambers** | `chamber.launch.blocked_ssrf` | `Denied` | A chamber was asked to open an address inside a network. |
| **Chambers** | `chamber.launch.blocked` | `Denied` | A legacy Neko chamber launch was refused (`503 SandboxNotIsolated`) because the host `INPUT`/`DOCKER-USER` firewall probe did not pass and `Neko:AllowUnverifiedFirewall` is `false`. |
| **Chambers** | `chamber.access_token.issued` | `Success` | Somebody has opened a chamber (`Open Chamber`), with its case and its link. |
| **Chambers** | `chamber.access_token.denied` | `Denied` | Token request rejected because chamber is `Quarantined` (`423 Locked`). |
| **Chambers** | `chamber.authorize.denied` | `Denied` | Reverse-proxy `forward_auth` rejected unauthenticated, wrong-role, or `Quarantined` access. |
| **Quarantine** | `chamber.quarantine` | `Success` / `Degraded` | `PlatformAdmin` quarantined a workspace (`chambers:quarantine`). Written when access is locked. A second entry says when Kasm or Docker has ended the session as well, or did not confirm the hold. |
| **Quarantine** | `chamber.quarantine.released` | `Success` | `PlatformAdmin` released a quarantined workspace back to `Running`. |
| **Chambers** | `chamber.extend` | `Success` | Somebody gave a chamber more time, with the time before and after. |
| **Chambers** | `chamber.end_confirmed` | `Success` | A signed-in administrator recorded independent verification for a missing-ID launch. Resource ID identifies the chamber. Details include `caseId` and the incident `reference`. No destruction request was made by this action. The administrator, UTC time and incident ID appear on the failed chamber and in the linked case history. Expand **Original launch report** for the earlier warning. |
| **Chambers** | `chamber.burn` | `Success` / `Failed` | A person or worker requested removal. Check the outcome before treating the session as ended. `launchedBy` names who started it, and `requestedBy` who asked for the end, also when the reaper had to finish it. When it was quarantined, `quarantinedBy` and `quarantineReason` say who wanted to keep it and why. |
| **Audit** | `audit.export` | `Success` | The server prepared a CSV or CEF export. Some CEF pages add no entry. |
| **Audit** | `audit.chain.broken` | `Failed` | NineLives noticed that the ledger was changed by something else, with the reason. Recorded once for each reason until the next start. |
| **Defender** | `defender.hunt` | `Success` / `Failed` | A case's indicators were searched for in the tenant. |
| **Defender** | `defender.email.search` | `Success` / `Failed` | The mailboxes of the organisation were searched for the emails of a case, with the number of copies and mailboxes. |
| **Defender** | `defender.email.remove` | `Success` / `Degraded` / `Failed` | Emails were taken out of mailboxes, with every recipient and the reason. `Degraded` means that Defender did not confirm it. |
| **Defender** | `defender.email.return` | `Success` / `Degraded` / `Failed` | Removed emails were put back, with every recipient and the reason. |
| **Defender** | `defender.indicator.block` | `Success` / `Partial` / `Failed` | Indicators were blocked on managed devices. |
| **Defender** | `defender.indicator.unblock` | `Success` / `Partial` / `Failed` | Blocks were removed before their time, with the reason. |
| **Teams** | `notification.send` | `Success` / `Failed` | A message about a case went to the channel of Teams, with the number of cases that it was about. The resource is `queue` when it was about many different ones. An outage has one entry `Failed`. |
| **Teams** | `notification.test` | `Success` / `Failed` | An administrator sent a test message. |
| **Sentinel SOAR** | `sentinel.incident.ingest` | `Success` | An incident arrived and was triaged. |
| **Sentinel SOAR** | `sentinel.ingest.rejected` | `Denied` | An incident was refused. `reason` says why: a signature that does not belong to the body, a clock that is more than five minutes off, one that has arrived before (`TM-05`), or neither a signature nor a key. |
| **Sentinel SOAR** | `sentinel.writeback` | `Success` / `Partial` / `Failed` | Case comment & STIX 2.1 Threat Intelligence written back to Sentinel. |

### Sampling limits

Requests that can trigger sampling include `saml.authn_request.issued`, `saml.acs.rejected`, `auth.api_key.rejected`, `sentinel.ingest.rejected` and `chamber.authorize.denied`. This also applies to `auth.permission.denied`.

NineLives samples repeated refusals per action over one-hour windows. For unauthenticated requests the counter uses the source network. For authenticated permission denials it uses the actor and required permission. Each counter records attempts 1–20, then 100, 1,000 and subsequent powers of ten. Once 10,000 groups are active, new groups share an overflow counter per action. Even the first refusal from a new source can go unrecorded. Keep reverse proxy access logs for a complete request count.

A change of a case and its entry are stored together, so a crash cannot leave one without the other. For everything that happens elsewhere, such as a block in Defender or a session in Kasm, the entry follows when the answer has arrived.

**Nobody has to agree when an administrator deletes a case, restores a backup or lifts a block.** The ledger says who did it and why, but somebody has to read it. [Query 7 for Sentinel](/integrations/sentinel-soar#_6-kql-analytics-hunting-pack-deploy-sentinel-kql-ninelives-hunting-kql) reports it, and also a start with a new API key. Send its alerts to people who are not administrators of NineLives.

**Ledger searches and queue summaries** do not create individual read events. The standard roles include read access to cases and the ledger. An API key can have a narrower scope. A source address in a proxy log cannot identify the reader on its own.

**The ledger is never shortened,** also not when old cases are deleted. It then still has their notes and closing comments, the names of files, links and people. Say so in your records of personal data.

## Read the ledger into another SIEM

Give the collector [a key of its own](/getting-started/operations#a-second-api-key) with the role `SocViewer` scoped to `audit:read`. It can read the ledger and change nothing (it receives `403` on `/api/v1/system`, cases, chambers, and admin routes). Let it poll `GET /api/v1/audit` in ascending `sequenceId` order (`limit=1000` maximum per page) — do **not** use the ad-hoc CEF export endpoint for continuous SIEM ingestion, because CEF exports add an `audit.export` entry on every call and can emit a non-CEF `# INCOMPLETE:` trailer if a human session is ended mid-download.

To receive **every missed event exactly once** — even after the SIEM has been off for a day or more (where a catch-up run can exceed the default `120` requests/minute rate limit):

- **Handle `429` and `503` with `Retry-After`** instead of aborting the catch-up loop.
- **Write the cursor atomically** (`tmp` file + `mv`) and only after the batch is safely flushed to your collector or SIEM ingest endpoint.
- **Deduplicate on `entryId` (not `sequenceId`)** in your SIEM ingest pipeline: each appended entry gets a unique `entryId`, so `entryId` deduplication prevents duplicates if a collector crashes between flushing a batch and renaming the cursor file **without** discarding distinct post-restore events that reuse sequence numbers after a backup restore.
- **After a backup restore or rollback:** restoring an older backup rewinds `sequenceId` to the backup's newest entry (followed by a new `platform.restore` entry with a new hash). Reset `/var/lib/collector/ninelives-last` to the leading sequence number in `restoredNewestEntry` (shown in `platform.restore` as `<sequenceId> <entryHash>`, or `0` when `none`) so the collector does not skip entries written at the rewound sequence numbers.

```bash
cursor=/var/lib/collector/ninelives-last
last=$(cat "$cursor" 2>/dev/null || true)
last=${last:-0}
hdr=$(mktemp)
body=$(mktemp)
trap 'rm -f "$hdr" "$body"' EXIT
while :; do
  code=$(curl -sS -D "$hdr" -o "$body" -w '%{http_code}' \
    -H "X-Api-Key: $NINELIVES_API_KEY" \
    "https://soar.example.com/api/v1/audit?limit=1000&afterSequenceId=$last") || exit 1
  if [ "$code" = "429" ] || [ "$code" = "503" ]; then
    wait_s=$(awk 'tolower($0) ~ /^retry-after:/ { sub(/^[^:]*:[[:space:]]*/, ""); gsub(/\r/, ""); print; exit }' "$hdr")
    case "$wait_s" in ''|*[!0-9]*) wait_s=5 ;; esac
    sleep "$wait_s"
    continue
  fi
  [ "$code" = "200" ] || exit 1
  count=$(jq '.entries | length' "$body")
  if [ "$count" -gt 0 ]; then
    jq -c '.entries[]' "$body" >> /var/log/ninelives/audit.jsonl || exit 1
    next=$(jq -r '.entries[-1].sequenceId' "$body")
    printf '%s\n' "$next" > "${cursor}.tmp" && mv "${cursor}.tmp" "$cursor" || exit 1
    last="$next"
  fi
  [ "$count" -eq 1000 ] || break
done
```

Reading the ledger in this way adds no entry to it. CSV and complete CEF exports add an entry. A paginated CEF request adds no `audit.export` entry if the page is empty or contains only the requesting actor’s own `audit.export` entries. This lets a collector reach the end. Advance using `X-NineLives-Last-Sequence-Id` and record polls independently if every request must be accounted for.

## Continuous Shipping to Microsoft Sentinel

With Sentinel and the audit data collection rule configured, NineLives sends every entry to `NineLivesAudit_CL` within about a minute, in order. The position is stored with the ledger and moves only when Azure accepts a batch, so an outage or restart delays entries but never skips one. After an interrupted upload an entry can arrive twice; the shipped KQL rules account for that. When you first enable it, the existing ledger is sent too.

`ninelives_audit_unshipped_entries` in `/metrics` shows how many are waiting, and `ninelives_audit_unshipped_seconds` for how long. A `PlatformAdmin` can send it at once with `POST /api/v1/audit/ship-sentinel` (`admin:audit_ship`).

Who is signed in and who gets which role is in **Access control**, see [PlatformAdmin](/roles/platform-admin#who-has-access).

# Audit Ledger, Chain Verification, CEF Export & RBAC Governance

<RoleBadges
  :roles="['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['audit:read', 'audit:export', 'admin:audit_ship', 'admin:rbac_read']"
  label="Read/Verify (All) · CEF Export (Analyst+) · RBAC & DCR Ship (PlatformAdmin):"
/>

Every authentication, triage, enrichment, static analysis, chamber launch, quarantine, release, burn, and Sentinel write-back action in NineLives is recorded in an **immutable SHA-256 hash-chained SQLite audit ledger** (`#auditCard`).

<ScreenshotFigure
  src="/screenshots/06-audit-and-rbac.png"
  alt="Expandable SHA-256 hash-chained Audit Ledger showing expanded forensic fields"
  title="Audit Ledger — Click-to-Expand Cryptographic Linkage & Forensic Metadata"
  caption="Clicking any audit row expands Auth Method, Source IP, Entry ID, Previous Hash, full 64-character SHA-256 Entry Hash, and structured Event Metadata JSON. Clicking a truncated hash pill copies the full SHA-256 hash directly to clipboard."
  :roles="['All Authenticated']"
/>

## What the chain proves, and what it does not

Every entry has a number, the hash of the entry before it, and a hash of its own over all of its fields. Whoever changes, removes or inserts an entry with a database tool breaks the chain:

- **Verify Ledger** and `GET /api/v1/audit/verify` report it at once, with the number of the first broken entry and the reason. The console shows **Audit ledger: TAMPER DETECTED**.
- NineLives checks new entries every five minutes and all of them every 15 minutes, also when nobody looks. What it finds goes into the log and into the ledger as `audit.chain.broken`, and `/readyz` answers `503`.
- A ledger that is replaced while NineLives runs is reported until the next start, also when the new one has a valid chain.
- Triggers in the database that could keep entries out of the ledger are reported as well.
- In Sentinel, the rule **Audit Hash Chain Integrity Break** compares each entry that arrives with the one before it. So it notices a ledger that was rewritten or replaced, which NineLives cannot notice after a restart.

::: warning Somebody who can write to the database can compute a new chain
The hashes need no secret, so the chain alone does not prove that the ledger is the original one. An administrator of the host can stop NineLives, replace the ledger, and compute every hash again. **Only a copy that they cannot change shows it:** [send the ledger to Sentinel](#continuous-shipping-to-microsoft-sentinel), or write down the number and the hash of the newest entry regularly. For the same reason, the chain does not cover the cases, only what the ledger says about them.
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

## Audit Ledger Toolbar & Interactive Actions (`#auditCard`)

| Control | Element ID | Permission | Action |
| :--- | :--- | :--- | :--- |
| **Search the Whole Ledger** | `#auditFilter` | `audit:read` | Searches every entry, not only the ones shown, by actor, role, address, action, resource, outcome and details, for example a case ID. The line under the table says how many match, and **Load More** shows up to 1,000. |
| **Outcome Filter** | `#auditOutcomeFilter` | `audit:read` | Filter by `All outcomes`, `Success`, `Denied`, `Partial`, `Degraded`, or `Failed`. |
| **Verify Ledger** | `#verifyAuditBtn` | `audit:read` | Re-fetches `/api/v1/audit` and runs cryptographic SHA-256 verification across every ledger entry; shows confirmation or tamper-alert toast. *(Also available via `⌘K → Verify Audit Hash Chain`.)* |
| **Export CEF** | `#exportCefBtn` | `audit:export` | Saves the whole ledger as a file, oldest entry first, through `GET /api/v1/audit/export/cef?complete=true` (hidden for `SocViewer` & `SoarAutomation`) in ArcSight / Microsoft Sentinel Common Event Format v0 (`CEF:0|NineLives|CyberSOAR|1.0|...`). |
| **Click Any Row** | `tbody#auditBody tr` | `audit:read` | Expands/collapses the forensic detail panel displaying `Auth Method`, `Source IP`, `Entry ID`, `Previous Hash`, `Entry Hash (SHA-256)`, and `Event Metadata`. |
| **Click Truncated Hash** | `button.hash-btn` | `audit:read` | Copies the full 64-character SHA-256 `EntryHash` to clipboard without collapsing the row. |

## Complete Catalogue of Audited Actions

| Category | Audit Action Name | Outcomes | Trigger |
| :--- | :--- | :--- | :--- |
| **Platform** | `platform.startup` | `Success` | NineLives API startup genesis/boot record. |
| **Platform** | `platform.backup` | `Success` | Somebody made a backup, which contains all cases, with the number and hash of its newest entry. |
| **Platform** | `platform.restore` | `Success` | A backup replaced the database. The newest entries of both are named, so that everybody sees how many are missing. The replaced one was kept as a file. |
| **Auth / SAML** | `saml.authn_request.issued` | `Success` | `GET /saml/login` issued an SP-initiated `AuthnRequest`. |
| **Auth / SAML** | `saml.acs.authenticated` | `Success` | `POST /saml/acs` verified XMLDSig and issued session cookie. The details have the SHA-256 hash of the assertion's ID, because some providers use the ID to end the session. |
| **Auth / SAML** | `saml.acs.rejected` | `Denied` | Invalid XMLDSig, replay, XSW attempt, or fail-closed unmapped user. |
| **Auth / SAML** | `saml.slo.completed` | `Success` | SAML Single Logout ended a session. |
| **Auth / Session** | `auth.dev_login` | `Success` | Local dev bootstrap sign-in (`EnableDevBootstrapAuth=true`). |
| **Auth / Session** | `auth.logout` | `Success` | User signed out via `POST /api/v1/auth/logout`. |
| **Auth / Session** | `session.end` | `Success` | An administrator ended all sessions of a person, with their IDs. |
| **Auth / Session** | `auth.permission.denied` | `Denied` | A signed-in user or API key asked for something that the role does not allow. |
| **Auth / Session** | `auth.api_key.rejected` | `Denied` | A request came with an API key that is not known. |
| **Cases & Triage** | `case.create` | `Success` | A case was created by hand or from an incident of Sentinel, with the address that was entered. |
| **Cases & Triage** | `case.update` | `Success` | A case was assigned, annotated, closed or reopened, or its severity changed, with the values from before. Closing also records the verdict at that time. |
| **Cases & Triage** | `case.export.stix` | `Success` | A case was saved as a STIX bundle. |
| **Cases & Triage** | `case.export.report` | `Success` | A case was saved as a report. The report has the number and the hash of this entry. |
| **Phishing** | `phishing.inspect` | `Success` | A single URL was inspected with `POST /api/v1/inspect/url`. The links of a case are part of `case.create`. |
| **Phishing / SSRF** | `phishing.inspect.blocked_ssrf` | `Denied` | URL or redirect hop blocked by `ISsrfGuard` (RFC1918/IMDS/loopback), up to 10 for each case. For links that arrive in an email or a Sentinel incident, only attacks count: a link to your own intranet is no entry. |
| **Cases & Triage** | `case.export` | `Success` | Somebody downloaded the cases of the queue as a table, how many, and with which filters. |
| **Cases & Triage** | `case.delete` | `Success` | An administrator deleted a case, with the reason. Or old closed cases were deleted, with their IDs, because `Storage__DeleteClosedCasesAfterDays` is set. |
| **Threat Intel** | `cyberbro.enrich` | `Success` / `Degraded` | Indicators were looked up with `POST /api/v1/enrich/cyberbro`. The first 50 are named, because services outside know them now. The lookup of a new case is part of `case.create`. |
| **Threat Intel** | `cyberbro.live_ui.open` | `Success` / `Degraded` | Analyst opened the start page of the RBAC-gated `/cyberbro` live workbench. |
| **Static Malware** | `sample.analyze` | `Success` | In-memory static artefact scan completed. |
| **Chambers** | `chamber.launch` | `Success` / `Failed` | An isolated browser was started, with the address that it opened, or could not be started, with the reason. |
| **Chambers** | `chamber.launch.blocked_ssrf` | `Denied` | A chamber was asked to open an address inside a network. |
| **Chambers** | `chamber.access_token.issued` | `Success` | Somebody has opened a chamber (`Open Chamber`), with its case and its link. |
| **Chambers** | `chamber.access_token.denied` | `Denied` | Token request rejected because chamber is `Quarantined` (`423 Locked`). |
| **Chambers** | `chamber.authorize.denied` | `Denied` | Reverse-proxy `forward_auth` rejected unauthenticated, wrong-role, or `Quarantined` access. |
| **Quarantine** | `chamber.quarantine` | `Success` / `Degraded` | `PlatformAdmin` quarantined a workspace (`chambers:quarantine`). Written when access is locked. A second entry says when Kasm or Docker has ended the session as well, or did not confirm the hold. |
| **Quarantine** | `chamber.quarantine.released` | `Success` | `PlatformAdmin` released a quarantined workspace back to `Running`. |
| **Chambers** | `chamber.extend` | `Success` | Somebody gave a chamber more time, with the time before and after. |
| **Chambers** | `chamber.burn` | `Success` / `Failed` | Chamber destroyed via `Burn Life` or automatic TTL reaper. `launchedBy` names who started it, and `requestedBy` who asked for the end, also when the reaper had to finish it. When it was quarantined, `quarantinedBy` and `quarantineReason` say who wanted to keep it and why. |
| **Audit** | `audit.export` | `Success` | The ledger was exported as CEF. |
| **Audit** | `audit.chain.broken` | `Failed` | NineLives noticed that the ledger was changed by something else, with the reason. Recorded once for each reason until the next start. |
| **Defender** | `defender.hunt` | `Success` / `Failed` | A case's indicators were searched for in the tenant. |
| **Defender** | `defender.email.search` | `Success` / `Failed` | The mailboxes of the organisation were searched for the emails of a case, with the number of copies and mailboxes. |
| **Defender** | `defender.email.remove` | `Success` / `Degraded` / `Failed` | Emails were taken out of mailboxes, with every recipient and the reason. `Degraded` means that Defender did not confirm it. |
| **Defender** | `defender.email.return` | `Success` / `Degraded` / `Failed` | Removed emails were put back, with every recipient and the reason. |
| **Defender** | `defender.indicator.block` | `Success` / `Partial` / `Failed` | Indicators were blocked on managed devices. |
| **Defender** | `defender.indicator.unblock` | `Success` / `Partial` / `Failed` | Blocks were removed before their time, with the reason. |
| **Sentinel SOAR** | `sentinel.incident.ingest` | `Success` | An incident arrived and was triaged. |
| **Sentinel SOAR** | `sentinel.ingest.rejected` | `Denied` | Invalid HMAC signature, replayed webhook (`TM-05`), or missing `sentinel:ingest`. |
| **Sentinel SOAR** | `sentinel.writeback` | `Success` / `Partial` / `Failed` | Case comment & STIX 2.1 Threat Intelligence written back to Sentinel. |

Some actions can be caused by anyone who reaches the server: `saml.authn_request.issued`, `saml.acs.rejected`, `auth.api_key.rejected`, `sentinel.ingest.rejected` and `chamber.authorize.denied`. The same goes for `auth.permission.denied`, which a script can repeat. The ledger is never emptied, so a flood of them is recorded in part. The first 20 of a kind from one network or user in an hour are recorded, then number 100, 1,000 and so on, and the entry names its number. The access log of the reverse proxy has every request.

A change of a case and its entry are stored together, so a crash cannot leave one without the other. For everything that happens elsewhere, such as a block in Defender or a session in Kasm, the entry follows when the answer has arrived.

**Reading leaves no entry,** except for the exports above and for opening a chamber. Everybody with a role can read all cases and the whole ledger. The access log of the reverse proxy has the address of every request, but not who made it.

**The ledger is never shortened,** also not when old cases are deleted. It then still has their notes and closing comments, the names of files, links and people. Say so in your records of personal data.

## Continuous Shipping to Microsoft Sentinel

With Sentinel and the audit data collection rule configured, NineLives sends every entry to `NineLivesAudit_CL` within about a minute, in order. The position is stored with the ledger and moves only when Azure accepts a batch, so an outage or restart delays entries but never skips one. After an interrupted upload an entry can arrive twice; the shipped KQL rules account for that. When you first enable it, the existing ledger is sent too.

`ninelives_audit_unshipped_entries` in `/metrics` shows how many are waiting, and `ninelives_audit_unshipped_seconds` for how long. A `PlatformAdmin` can send it at once with `POST /api/v1/audit/ship-sentinel` (`admin:audit_ship`).

## Access Control & Entra ID RBAC Matrix (`PlatformAdmin` Only)

Located under **Governance → Access Control** (`#rbacCard`, backed by `GET /api/v1/rbac/matrix`), this panel gives `PlatformAdmin` real-time visibility into the active identity policy:

<ScreenshotFigure
  src="/screenshots/19-rbac-governance-matrix.png"
  alt="PlatformAdmin Enterprise RBAC and Entra ID Mapping Matrix panel"
  title="Access Control — Searchable Enterprise RBAC & Entra ID Mapping Matrix"
  caption="Displays RequireMappedRole fail-closed state, DefaultRole, AppRolePrefix, mapped Entra ID Security Group count, live search filter (#rbacFilter), and all five role definitions with Entra App Role values and permission chips."
  :roles="['PlatformAdmin']"
/>

Type any keyword in **Filter role or permission...** (`#rbacFilter`)—such as `quarantine`, `sentinel`, `DetonationOperator`, or `audit:export`—to filter the matrix instantaneously.

# Personal data

Reported emails are about people: who wrote to whom, and what somebody did with a link. This page is for whoever has to approve NineLives, or answer a request about personal data. It says what is kept, where it goes and how it is deleted. It is not legal advice.

## What NineLives keeps

| What | Contains | How long |
| :--- | :--- | :--- |
| **Cases** | The sender, the recipients, the subject and the beginning of an email, who has reported it and what they have written with it. Text that somebody has pasted, as a whole. Links, addresses, names and hashes of files. Notes and conclusions of your team. With Defender: devices and accounts that met an indicator, and who got the same email. | For ever, until you [set a limit](/getting-started/operations#deleting-old-cases) |
| **The audit ledger** | Who signed in, from which address, and what they did. Titles of cases that were entered by hand or came from Sentinel, notes and closing comments, names of files, links, and the recipients of emails that were removed. | For ever. Its entries prove each other, so none can be taken out. |
| **Sessions** | Who is signed in, and from which address | Until the session ends |
| **Threat intelligence** | Cyberbro keeps the links, domains, addresses and hashes that were looked up, without the case or a person | Until you delete the volume `cyberbro_data` |
| **Logs** | The reverse proxy has the address of everybody who opens the console, and Squid the sites that were visited | Until they [rotate](/getting-started/operations) |

**Emails and files are not kept.** NineLives reads them in memory and stores what it has found. For the original, look in the mailbox.

## Where it goes

Nothing goes to the authors of NineLives. The rest depends on what you turn on:

| To | What |
| :--- | :--- |
| **The site behind a link** | A visit from your server, with the whole link. A link in an email can name its recipient, so the sender can learn that it was opened. [How links are judged](/actions/phishing-triage) says which are visited. |
| **Threat intelligence services** | Links without what follows a `?`, domains, public addresses and hashes. Never email addresses. VirusTotal and the others then know them. Leave an [engine](/reference/configuration) out when it must not. |
| **Microsoft Sentinel** | The findings of a case as a comment, indicators, and a copy of the ledger, in your own workspace |
| **Microsoft Defender** | Searches and blocks, in your own tenant |
| **Microsoft Teams** | The title of a case, the name of the reporter and what they wrote, to everybody in the channel |
| **Kasm** | The link that a chamber opens |

## Who can see it

Every signed-in role can read all cases and the whole ledger, including `SocViewer`. Assignment does not restrict visibility. Fetching cases, indicators or reply drafts records the account, case ID or IDs, UTC time and result in [the ledger](/actions/audit-and-compliance#who-opened-a-case). This record survives case deletion. Include readers in a personal data search. Queue summaries and ledger searches do not create a case-read entry. Reports, tables, STIX and CEF have separate export events.

## Somebody asks for their data, or to be forgotten

1. Search for the address, name, or identifier in **Cases** (with status **All**) and in the **Audit ledger**. **Cases** searches across titles, notes, conclusions, reporters, assignees/creators (when the employee is also an analyst), email headers (`From`, `Reply-To`, `To`/`Cc`, subject), stored email body previews, pasted manual text, Defender exposure sightings (users and devices), and Defender mailbox-copy recipients; the **Audit ledger** searches across actors, targets, notes, closing comments, and reasons. Search both the person's full email address (`sam.lee@example.com`) and name (`Sam Lee`) so mentions in email body text or analyst activity are not missed.
2. Download what you need: a case as a [report](/actions/investigation-cases), the entries of the ledger as a table.
3. Choose how to remove the personal data (`PlatformAdmin`, requires `cases:delete`) — **skip any case that must remain intact for an active investigation or legal hold** (every case is redacted or deleted individually, so keeping one case unredacted leaves its full evidence untouched while erasing the rest):
   - **Open case (or a case with active chambers, Defender blocks, or removed mailbox copies):** Open the case, scroll to **Details**, and click **Remove Personal Details** (`POST /api/v1/cases/{caseId}/redact-personal-data`). Enter a non-identifying reason (such as a privacy ticket number — do **not** put the person's name into the reason, because the reason is kept in the ledger).
     - **What is removed:** The case title (replaced with a neutral placeholder), uploaded file names (`redacted-N.<ext>`), the reporter's name and message, email headers/subject/body preview/`Message-ID`, `IocType.Email` indicators, QR code text, pasted text, Defender exposure sightings, non-removed and expired (>30-day) mailbox copies, `"Reported by ..."` timeline lines, and `campaignKey`. NineLives overwrites freed SQLite pages (`PRAGMA secure_delete=ON`), truncates the WAL (retrying if a reader is busy), and schedules free-space cleanup at next start. When the case still has its `campaignKey` and other cases in the same campaign hold copies, NineLives warns you in the console toast, records the untouched sibling count in the case activity and `case.personal_data.redacted` ledger entry (`otherCampaignCasesNotChanged`), and returns it in `X-NineLives-Other-Campaign-Cases` so you can review and redact sibling cases too. Because the first redaction clears `campaignKey`, the absence of a sibling warning on a repeat redaction does not prove sibling cases are clear — search **Cases (All statuses)** for the person to be sure.
     - **What stays on purpose:** Threat indicators (`ExtractedIocs` URLs, domains, IPs, CVEs, and file hashes — note that phishing URLs may still contain per-recipient query or tracking parameters), matched rules, verdicts, running chambers, active Defender blocks, analyst notes, decisions, and analyst attribution (`createdBy`/`assignedTo`/`activity` actors, retained for security-team accountability), actively removed mailbox references within the 30-day Defender return window (with sender and subject scrubbed, so Defender can still put the email back if needed; once returned or expired after 30 days, redact again or delete the case), and the immutable audit ledger (which keeps Manual/Sentinel `case.create` titles, `sample.analyze` original file names, notes/closing comments, removed-email recipients, and the redaction reason).
   - **Closed case with no active protections:** Click **Delete Case** (`POST /api/v1/cases/{caseId}/delete`) with a reason to permanently delete the entire case, its evidence, its notes, and its ended chambers. The ledger keeps that there was one, and what was written in its notes.
4. Remember other copies outside this case: separate cases in the same campaign, your backups, the files `ninelives.db.before-restore-…` in the volume, and what has gone to Sentinel and Teams. When you restore a backup from before a deletion or redaction, the earlier data is back, and [the restore command names every deleted or redacted case that came back](/getting-started/operations#restore) (`deletedCasesThatAreBack` and `redactedCasesThatAreBack` in `platform.restore`) so you know which ones to repeat.

So **do not write into a note or redaction reason what must be deleted one day.** The ledger is there to prove what a security team has done, and that is usually a good reason to keep it. Decide that with your data protection officer before you start, and not when the first request arrives.

## Before you start

- Set `STORAGE_DELETE_CLOSED_CASES_AFTER_DAYS`, for example to 365.
- Decide how long the table `NineLivesAudit_CL` in Sentinel and your backups are kept. The template keeps the table for 365 days, 90 of them ready to search (`TotalRetentionInDays`, `RetentionInDays`). After that, nothing outside NineLives can show that somebody has rewritten the older part of the ledger.
- Tell people in the message of your report button that security staff read what they report, and that the links in it are opened.

## For your record of processing

A draft that your data protection officer can start from. What is in brackets is yours to decide.

| | |
| :--- | :--- |
| **Purpose** | To examine reported emails and security alerts, to protect the organisation and its staff from attacks, and to prove what the security team has done |
| **Legal basis** | [for example legitimate interest in the security of the network, and what your works council has agreed to] |
| **Whose data** | Staff who report or receive an email, its senders, people whose devices or accounts met an indicator, and the security team itself |
| **Which data** | The table [above](#what-ninelives-keeps) |
| **Recipients** | [Microsoft, for Sentinel, Defender and Teams], [the threat intelligence services that are on], [whoever runs the server] |
| **Other countries** | [Where your Azure region is, and where the threat intelligence services are] |
| **Deletion** | Closed cases after [365] days, `NineLivesAudit_CL` after [365] days, backups after [30] days, logs of the proxy by size. The ledger is not deleted. |
| **Protection** | Sign-in through your identity provider, five roles, a ledger that shows changes, encryption on the way. The database is not encrypted by NineLives: [encrypt the disk]. |

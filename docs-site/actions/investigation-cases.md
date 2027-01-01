# Cases

<RoleBadges
  :roles="['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['cases:read', 'cases:update', 'enrich:cyberbro', 'sentinel:writeback']"
  label="Read (everybody) · Work (analysts):"
/>

Everything that NineLives has checked is a case: a reported email, an incident from Sentinel, a link that somebody has entered. The queue says which one needs somebody next, and the case itself what speaks against it, what nobody has checked, and what a colleague has already done.

## The queue

<ScreenshotFigure
  src="/screenshots/17-investigation-cases-queue.png"
  alt="Queue of open cases with grouped identical campaign reports, severity, verdict, risk, status and assignee"
  title="The queue of a shift"
  caption="Unassigned cases with the highest risk come first. Identical reports of one campaign share one row, while a report with a reporter's message or different content stands out on its own."
  :roles="['All Authenticated']"
/>

Active cases are ordered by unassigned, a severity that a person has chosen or a high one from Sentinel, highest risk, a message from the reporter that nobody has answered, severity, then oldest, so an untouched case does not sink. The message counts before the severity, because somebody who writes “I have entered my password” is waiting for an answer. Closed cases show the latest change first. **Oldest first** finds what has been lying around.

The queue refreshes every 30 seconds while the tab is visible. A warning appears above it when that fails.

### Find a case

| Filter | What it does |
| :--- | :--- |
| **Search** | Looks for a number, title, person (including reporters, Defender sighting users and devices, and Defender mailbox-copy recipients), indicator, sender, `Reply-To`, subject, stored email body preview, pasted manual text, file name or note. An indicator can be pasted as `hxxps://a[.]example`, and an exact match comes first. Several words are looked for as one phrase first, and otherwise in different places of a case, such as `hana mailbox` for a person and a word of the title. When other filters hide a match, for example because the case is closed, a button shows it. |
| **Verdict** | The tabs above the queue, with the number of cases that match the other filters. |
| **Status** | Active cases, one status, or all. **Closed as** finds, for example, the true positives. **Changed in the last 12 hours** is for the handover: cases with a new note come first, with the note. **Needs follow-up** lists closed reported-email cases **Reply needed to reporter** (`needsFollowUp=reply`) or cases with an **Incomplete email removal** (`needsFollowUp=removal`, where Defender removed some copies or reported a removal failure while other certain copies remain in mailboxes) — combine with **Assignee** to pick up a departing colleague's loose ends mid-shift. |
| **Assignee** | Anyone, you, nobody, or a colleague, with the number of their active cases. |
| **From**, **To** | When cases came in. Closed views use the first closing date, including **Reply needed to reporter**. Choose **Reply needed by date received** for the same outstanding replies by arrival date, as in [Reports](/actions/reports#hand-over-a-shift). Days are in UTC, and the last one counts. |
| **Group identical reports** | On by default for active and open views (`groupCampaigns=true`, saved in the URL as `group=false` when unchecked; disabled on closed, `InProgress`, changed, and all-status views). Collapses identical untouched (or jointly handed-over) open reports of one email campaign into a single row showing **`N identical reports`**, the reporter names, and a **Show N reports** expand toggle. Uncheck to view every individual row; closed views and CSV exports always list individual cases. |

The address keeps the filters, so you can send a view to a colleague.

If any calendar invitations (`.ics`) from before `v1.2.4` are still stored as `Benign` without having had their links opened, a warning banner appears above the queue. Click **Show Them** (`needsRecheck=ics` with status **All**) to list those cases, open each one, and click **Re-check Links**.

### Campaign grouping in the queue

When many people report the same email, every report stays its own case with its own evidence, audit entries, and reporter reply, while **Group identical reports** keeps the queue readable:

- **What groups together:** Open reports whose email has the exact same `campaignKey` (SHA-256 hash of the whole email fingerprint, sender, `Reply-To`, authentication result, matched rules, static verdict, and case-level verdict), the same severity, the same assignee, and the same full latest handover note, with no reporter answer, individual edits, added artifacts, URL/Cyberbro checks, chambers, or Defender activity. Confirmed colleagues are always chosen ahead of unverified senders as the group representative, and any unverified sender in a grouped row is labeled `(unverified sender)` (and excluded from verified bulk-reply addresses). Personalized greetings using the reporting colleague's email address or confirmed outer-report display name (such as `Hello Jane,` for `Jane Smith <jsmith@example.com>` or `Hello Employee 001,` for `Employee 001 <emp001@example.com>`, including when `Defender:ProtectedDomains` is unset as long as the authenticated sender matches the receiving mail server's transport domain in `Authentication-Results` or `Received`, including `Received: ... for <mailbox@domain>` behind gateways and forwarding rules) and harmless per-recipient tracking query parameters (such as `?u=user001`, `?u=jsmith%40example.com`, or Base64-encoded tracking parameters containing only the recipient's own complete email address) normalize so one campaign groups cleanly, while common short words (such as `it` or `hr`) and security-relevant nouns (such as `payroll` or `security`) are never stripped. Generic boilerplate reporting subjects (such as `FW: Suspicious email` or `Possible phishing`) with no body text are not treated as personal notes, so they still group cleanly; colleagues who forward an email as an attachment (`FW: <subject>` or `FW: Suspicious email`) **with** a personal note (such as `"I clicked this link!"`) are recognized as reported emails and kept separate at the top of `sort=urgent`. Inline phone forwards (no attached `.eml` / `message/rfc822` part) keep the forwarding body as part of the email itself and are not grouped with attachment-based reports; behind multi-tenant cloud gateways that omit `Received: ... for <mailbox>`, configure `Defender:ProtectedDomains` so confirmed colleague reports always normalize reliably.
- **What stands out as its own row:** Any report with a different link, inline `<svg>`, HTML form/iframe/meta tag, attachment, sender, rule match, or verdict under the same subject (badged **`Differs from other reports`**); any link whose query string or fragment carries an embedded URL, open-redirect/navigation parameter (such as `next=`, `url=`, `redirect=`, `goto=`, `action=`, `page=`, `client_id=`), Base64-encoded redirect target, external domain, file parameter, or path (such as `?to=https://evil.invalid` or `#https://evil.invalid`, including percent-encoded variants), so a dangerous email cannot hide inside a harmless group; any report where a user wrote a message such as `"I entered my password"` (**`Reporter wrote a message — kept separate`**); and any case a colleague opened or worked on individually (**`In progress — kept separate`**).
- **Inspecting individual reports:** Click **Show N reports** in a grouped row to expand the individual cases inline without leaving the queue, or click any case number to open its drawer.
- **Limits and what to do when it goes wrong:** A grouped row loads up to 200 identical reports (always including the representative row) for inline expansion and one-click bulk selection. When a single group has more than 200 identical reports, the row's `+N more` count reflects the full group size and both the selection bar and the bulk-close confirmation explicitly tell you how many remaining reports will stay in the queue for a second pass. Selecting multiple grouped rows totalling more than 200 cases is automatically sent in sequential 200-case batches. If an expected report was not grouped, check its badge or open it: a reporter message, an already-recorded reporter answer, a differing link/sender/authentication/verdict (including links with different redirect parameters or fragments), an individually added check/artifact/chamber, an already-opened (`FirstLookUtc`) or `InProgress` case, or a different assignee/handover note intentionally keeps it separate. If a colleague changes one report while you assign or close the group, NineLives leaves that report untouched and names it in the confirmation so nothing is overwritten.
- **Upgrading from v1.1.2 or earlier:** NineLives automatically backfills `campaignKey` in bounded batches at start-up for existing open and closed reported-email cases so both queue grouping and campaign reply lists work immediately without manual steps.

### Work on several cases at once

The boxes in front of the cases select some of them (ticking a grouped campaign row selects every identical report in that group, up to 200 per batch; press `Enter` on any checked box to jump straight to the action bar), and the one in the heading selects all that are shown.

- **Assign** gives the selected cases to one person and accepts an optional **Handover note** (up to 4,000 characters), recorded in every selected case's timeline and audit ledger. Jointly handed-over identical reports stay grouped as a single row for the next shift. In the queue, the latest note is shown on grouped campaign rows, **Changed in the last 12 hours**, and closed cases — ungrouped rows in the default active view do not display their latest note even when no shared handover note is added. Because a shared bulk handover note becomes the newest **Last note** shown in those views (while keeping every earlier note in **Activity**), review **Changed in the last 12 hours** or each case's **Activity** tab for individual promises (such as *"promised reporter reply by 18:00"*). A case taken by a colleague stays with them and is named in the confirmation.
- **Close Cases…** closes the selected cases with one classification and one finding, for example a campaign or the newsletters of a morning. It leaves out the cases of colleagues and those that somebody has changed since you loaded the list, and it says which of the others are malicious or have a reporter who waits for an answer. Each closed case has its own entry in the audit ledger. When reported emails are closed together from the queue, choose **Reply to Reporters**. This clears other filters and opens **Reply needed to reporter** for the whole team. Cases already answered disappear from this list. Search for the subject to narrow it down. **Dismiss** only hides the reminder.

A selection stays as it is while new reports arrive, also when they push a case off the page, and a finding that you have begun is still there with its cases after a reload or a new sign-in in the same tab. The overview says who has how many, and since when the oldest one has been waiting. Requires `cases:update` (`SocAnalyst`+ or `SoarAutomation`; read-only for `SocViewer`).

### Take the numbers along

**Download CSV** saves the cases that match the filters, up to 50,000: when each was created, first looked at and closed, by whom, as what, how many hours it took, and which rules matched. Titles, notes, and reporter messages are defanged and spreadsheet formulas are neutralized before export. The ledger records who has downloaded it. For the figures of a month, see [Reports](/actions/reports).

### Read a score and check an export

1. With `cases:read`, open **Cases**, select a case and compare **Overview** with earlier decisions. A dash or **risk unavailable** means there is no usable score. An **Unknown** verdict can still have positive risk evidence. A measured zero can appear beside **Benign**. Check the reasons and missing checks before closing.
2. In **Download CSV**, filter **Risk score available** to `no` to find placeholder or missing scores. Those **Risk score** cells are blank. When upgrading, import by column name, allow blanks and keep them separate from zero. The API keeps the original numbers and adds [availability fields](/reference/api#result-coverage).
3. For an HTML report with notes, check **Entries in the audit ledger**. With `audit:read`, the report excludes `case.read`, then selects up to the newest 50,000 matching entries, orders that selection oldest first and shows up to 500. It gives the matching, selected, displayed and omitted counts. A report without ledger permission says so. External reports (`notes=false`) explicitly leave out history by choice. The export reference remains in both versions.
4. To investigate omissions, ask a colleague with `audit:export` to open **Audit ledger**, search the case ID and export CSV in adjacent UTC ranges below the 50,000-entry limit. Check the identifiers and sequence numbers. Free-text search can also find mentions in other cases. Keep the report’s own export reference for comparison.

![Earlier decision with an Unknown verdict and unavailable score](/screenshots/29-unknown-risk.png)

## Is it dangerous?

Choose a case to open it. The address of an open case, `/cases/…`, can be sent to everybody who can read cases. `Escape` closes it. Opening a full case records a [read in the audit ledger](/actions/audit-and-compliance#who-opened-a-case). Under **Activity**, choose **Show in Audit Ledger** to check who requested the case and when. A read adds no case note.

<ScreenshotFigure
  src="/screenshots/04-case-inspector-drawer.png"
  alt="Overview of a case with the verdict, the reasons for it and what was not checked"
  title="An open case"
  caption="The verdict stays above the tabs. Below it: take the case, why it is malicious in plain words, and what was not checked."
  :roles="['All Authenticated']"
/>

- **Why this verdict** lists what counts against the case, strongest first.
- **Not checked** lists what was left out or gave no answer — for example links that could not be opened, more attachments than are read, or an analysis that ran out of time (naming the specific file that timed out, up to 5 unread archive entries or attachments, and telling you to upload the file again when the server is less busy or upload unread items separately). A short list here is as important as a good verdict.
- **Re-check Links** (below **Not checked**, for `SocAnalyst`+ with `inspect:url` and `cases:update` whenever the case has HTTP/HTTPS links) visits up to 10 unvisited or previously incomplete/timed-out links (or re-checks already-visited links for cloaking when all links completed cleanly), replaces previously timed-out `Unknown` results once a link returns `200 OK`, and updates the verdict and reasons while preserving the case's status and any previously recorded `FirstResolution`. If a case previously closed as harmless turns out to be `Suspicious` or `Malicious`, NineLives notes that in **Activity**, warns you in the console, and surfaces the case under **Overview → Changed by others** for the analyst who originally closed it so it can be reviewed and reopened.
- **Latest note** is what a colleague has left for whoever goes on.
- **Seen before** lists other cases with the same file, link or address, or with an email of the same sender and subject, and what became of them. It leaves out what connects nothing, such as your own domains, shared platforms and logos.

::: warning An earlier decision can mislead
Anybody can copy a link, a file, a sender or a subject from a harmless email into a bad one. So “closed as false positive” only counts for this case when it has the same content (including the surrounding narrative text on manual or Sentinel cases, not just a shared incidental URL). Otherwise the list says that the other case had other content. An earlier true positive always counts as a warning.
:::

### Look closer

**Indicators** has every link, domain, address and hash of the case, in a form that nobody can click. The overview shows the first five.

| Button | What it does | Needs |
| :--- | :--- | :--- |
| **Copy** | Copies it in this form | |
| **Inspect** | Follows a link from the server, and adds what it found to the case | `inspect:url`, `cases:update` |
| **Enrich** | Asks threat intelligence. The answers stay with the case and count towards its verdict. | `enrich:cyberbro`, `cases:update` |
| **Open in Chamber** | Opens a link in a [disposable browser](/actions/detonation-chambers). Below the link you see who has opened it already. | `chambers:launch` |

**Evidence** has every file, email, link and chamber with its own verdict: the reasons first, then the details such as the type and the hash of a file, the sender checks of an email, or where a link ends. Under an email, **Text of the email** shows what a recipient sees (preserving light-mode content even when dark-mode CSS hides it); whenever CSS/HTML hiding rules or Outlook `<!--[if mso]>` conditional blocks removed text from that preview (such as preheaders, screen-reader labels, or hidden cloaking filler), a collapsed **Hidden text removed from preview (N chars — untrusted sender text)** disclosure lets analysts see that text was hidden and inspect up to 2,000 characters of what was removed (with `https://`, `mailto:`, and bare links defanged). In **Export Report**, internal reports (`notes=true`) include this hidden text clearly labelled as untrusted sender-supplied data, while external reports (`notes=false`) omit the raw hidden text and note only its character count so hidden personal details, AI prompt-injection strings, or ticket commands are never passed to external tools or recipients.

<ScreenshotFigure
  src="/screenshots/18-case-inspector-evidence-tab.png"
  alt="Evidence of a reported phishing email with its reasons, sender checks and attachment"
  title="Evidence"
  caption="A reported email: why it is malicious, who it claims to be from, and the attached script as evidence of its own."
  :roles="['All Authenticated']"
/>

**Response** says which devices and users had contact with it, and lets a `PlatformAdmin` block indicators and remove emails. See [Microsoft Defender](/integrations/defender).

## Work on it

1. **Take Case** makes it yours and starts it. If a colleague has it, the button names them.
2. **Assignee** and **Severity** are changed together with **Save**. A name that nobody has signed in with is asked about first.
3. **Activity** has the whole history, newest first. Add a note for whoever comes after you. Text that you have not saved stays in the tab when your session expires — and signing back in in the same tab returns you directly to that case drawer with your unsaved **Close Case** classification and finding ready to submit — and is removed when you sign out. While your session is active, trying to close or navigate away from the tab with unsaved notes or closing findings triggers a browser leave-page warning (`beforeunload`); once a session has expired, that warning no longer fires until you sign in again. **Show in Audit Ledger** leads to the entries about this case. Open case drawers and the command palette trap keyboard focus (`Tab`/`Shift+Tab`) and return focus to your queue row when closed with `Escape`.
4. **Close Case** asks for a classification, the same four that Sentinel has, and for what you have found:
   - The form says how others with the same content were closed.
   - When several people have reported the same email, it offers to close those reports as well (up to 200 per batch, stating clearly how many additional identical reports remain for a next batch if there are more than 200). It lists only those with exactly the same email and verdict on which nobody has worked, and separately counts any remaining open reports with the same subject that differ, were worked on, or have a reporter message so a lookalike attack is never buried inside a large campaign count. Look at differing reports yourself.
   - For a **true positive**, it asks **which of the indicators are malicious**. Those that a check has found bad are ticked already. Often no check could tell, because the page was gone by then, so tick what you know, and leave out the genuine links that an email imitates. Exports, Sentinel and the [block list](/integrations/own-tools#a-list-for-the-firewall) get exactly these, and nothing that is added to the case later. When you close several cases at once, those count that a check has found bad. Your own domains, shared platforms and internal addresses are not offered.
   - A case that is closed as a false or benign positive no longer publishes or exports its indicators. The form also offers to remove blocks and to put emails back.
5. **Reopen Case** gives a closed case back to you. Every earlier decision and its timestamp, analyst, classification, automated verdict/risk, and comment stay on record in chronological order (`priorResolutions`, surfaced in both the Case Drawer and **Export Report**; pre-`v1.2.11` multi-reopened cases reconstruct missing intermediate closures automatically from their recorded `Activity` entries). If the reporter had already been marked as answered (or if you directly re-close the case with a different classification), NineLives clears the answered status while keeping the earlier answer in history so you know the reporter needs an updated reply.

**Working on the same case at the same time:**
- If a colleague changes the case before you save **Assignee**, **Severity**, **Close Case**, or **Reopen Case**, NineLives returns `409 CaseChanged`, saves nothing, tells you who changed what, and reloads the current case. Any unsaved **Close Case** finding stays visible in **Your finding was not sent** (with **Add as Note** or **Discard**), and any unsaved **Assignee** or **Severity** edit stays named in a dismissible conflict banner so nothing vanishes without a word.
- **Add Note** always appends your note so observations are never lost on a slow connection; if a colleague closed, reopened, or changed the case while you were writing, NineLives immediately warns you in a toast naming what changed while refreshing the drawer.

What others do in your cases is on the overview, under **Changed by others**, until you open the case or select **Mark Seen** (which dismisses the change from your overview without requiring an edit or decision). Bulk handovers and bulk link re-checks of identical campaign reports collapse into one entry (naming how many identical reports were updated), active or direct colleague changes are prioritized ahead of closed-case automated re-check alerts (`Malicious` before `Suspicious`), and up to 10 slots are reserved for harmful closed-case re-check alerts so a large backlog of direct changes cannot hide a newly malicious closed case.

### Handling noisy suppliers and recovering from a compromised supplier

NineLives intentionally has **no global third-party supplier allow-list**: a supplier's real account can be compromised later (for example to send a bank-account change request inside an existing invoice thread).

- **Never add third-party supplier domains to `Defender:ProtectedDomains`.** That setting is strictly for **your own organisation's domains** — adding a supplier exempts them from Defender blocking, Sentinel threat-indicator publishing, impersonation checks, and treats them as an internal colleague.
- **How to handle a legitimate but noisy supplier safely:** Close confirmed-legitimate supplier reports as `BenignPositive` with a clear finding note (naming the supplier and the rule that fired, such as `NL-MAIL-014` or a specific redirect domain) so analysts see the precedent in **Seen before** without disabling detection if the account is later hijacked.
- **If a supplier is compromised (or was added to `Defender:ProtectedDomains` by mistake):**
  1. Immediately remove the supplier domain from `Defender:ProtectedDomains` (if it was added) and recreate `ninelives-api` (`docker compose up -d --no-build`), confirming it is gone under **System → Settings in force → Your domains**.
  2. Find **every case** involving that supplier across all statuses: in **Cases**, set **Status → All**, search `q=<supplier-domain>`, and click **Download CSV** (`GET /api/v1/cases/export.csv?status=all&q=<supplier-domain>`) to review every case that was closed as `FalsePositive` or `BenignPositive` during the exposure window (along with who closed it, when, and which rules matched).
  3. Open any affected case, click **Reopen Case**, run **Defender → Who got the email** and **Who had contact** (if enabled), close it again as `TruePositive`, and send the automatically generated **Update on your report** reply to every reporter who had previously been told the email was safe.

## Tell others

### Answer a reporter

Anyone with `cases:read` can draft a reply. Recording or undoing an answer needs `cases:update` (for example, SocAnalyst). NineLives sends no mail.

1. Choose **Draft Reply**. Check the recipient independently if the address is blank. An unverified sender never gets an automatic address. The draft may quote the reporter's own words. Remove sensitive details before sending.
2. For a genuine invoice reported by mistake, confirm the invoice through a known contact before closing. Thank the employee for checking. An open case only drafts an acknowledgement. A closed case uses the analyst's classification. If you corrected an earlier answered decision, look for **Update on your report**.
3. Edit the text, then choose **Copy Reply** or **Open in Email App**. Send in your mail client. Edits survive collapsing the draft or refreshing the same tab, including edits to another reporter's reply. A different generated reply replaces the old draft. A successful copy or marking the reply answered clears the saved edit. Opening the mail app alone keeps it in case you cancel. Save unfinished work before closing the tab.
4. After sending, select **Mark as Answered**. If you made a mistake, open that case and choose **Undo Answered**. This records the correction and cannot recall mail. Closing after an acknowledgement makes the final answer due again. Find it under **Cases → Reply needed to reporter**.
5. After upgrading from 1.2.16 or earlier, refresh open tabs. Existing marks stay as recorded. Compare **Activity** with sent mail for older cases marked before closing and undo any incorrect marks. No new settings are required.

### Hand over a half-written reply

1. For open work, select the cases in **Cases**, choose **Assign**, name the incoming analyst and include a **Handover note**. Closed cases cannot be assigned. For an unfinished final reply, share the case ID in your team's approved handover channel. The next analyst can choose **Reply needed to reporter** and search for that ID. Leave a correctly closed case closed. Record who has been contacted, what is still due and who will send it. A draft belongs to one analyst in one browser tab. Assignment does not transfer the draft.
2. If a chamber is running, record its ID and expiry in the note. A colleague with chamber access can refresh **Detonation chambers** to see its owner and remaining time. Agree who will end it. A blank browser has no case link.
3. The incoming analyst checks **Activity** and the team's sent mail. Reopen the drawer and review **Answered by** before drafting. Use **Undo Answered** only for a wrong mark. Anyone with `cases:read` can check a draft, while marks need `cases:update`.
4. **Copy Reply** and a normal click on **Open in Email App** check the latest reply first. If the recipient, text, subject or answer changed, the console leaves the edit visible and stops the action. Keep any wording you need, close the drawer and open it again. Leave the decision alone unless it was wrong.
5. **Copy Verified Addresses** and the bulk mark also recheck the parent decision and eligible recipients. If the list changed, compare the new list with what you actually sent. Mark individual cases when only some received the message. If a check fails, restore connectivity and retry. If copying fails, check browser clipboard permissions. The console starts the copy during the click and supplies text only after verification. Older browsers without this clipboard support try to copy after verification and may refuse. For a single reply, recheck the case and sent mail before selecting the text manually. For a group, use a supported browser or reply individually.

These checks run by default with no settings. They cannot see mail sent outside NineLives or reserve a recipient. Two people can still act before either records an answer. Agree on one sender and record the result promptly.

![An analyst's draft remains visible after another analyst records an answer](/screenshots/23-shift-reply.png)

**Someone clicked but never reported the email.** If they call without an original, use **Triage → Link or text**, give the case a title, enter the facts without passwords and turn off **Open the links**. Choose **Create Case**, then **Open Case**. Take ownership and set severity. A phone note has no verified reporter, automatic callback or reply reminder. Call back using a trusted directory, ask what they opened, entered or approved and follow your incident process immediately. Record the contact and next step in Activity. Ask for the original through your approved reporting channel. Link the two case numbers in notes. Unknown does not clear the incident.

### Check a campaign before replying

**Other reporters of this campaign** lists up to 200 other matching reports, unanswered first. Each has its own case number, status or decision, and editable draft. When decisions differ, compare the evidence and [resolve disagreements](/actions/reports#when-analysts-disagree) before sending. The warning covers the displayed reports and the current case. A larger campaign can have other decisions outside this batch.

**Copy Verified Addresses** and **Mark N Verified Answered** apply only to the displayed, unanswered, verified reports closed with the same classification as the current closed case. The current reporter is separate. Addresses are deduplicated, while marks count cases. Use Bcc and generic wording for a shared message. Never include individual case numbers or quoted notes in it. Handle other decisions, open reports and unverified senders separately. Mark only after sending. After a mark or a conflict the list checks the current decision again. If a colleague reopened this case, bulk actions disappear until it is closed again. If the list fails to refresh or the drawer still shows an earlier decision, close and reopen the drawer. Review the decisions and check sent mail before trying again. Open an individual case to undo a mark. As cases are marked, the next waiting reports appear.

### Other exports and actions

- **Write Back to Sentinel** adds a summary to the incident, and publishes the [indicators that have evidence of their own](/integrations/sentinel-soar#which-indicators-are-published). It needs `sentinel:writeback`.
- **Export Report** saves the case as a document for people without access, such as managers, lawyers or a customer. Open it in a browser and print it to get a PDF. It has the conclusion, the email (including any hidden HTML text clearly labelled as untrusted sender-supplied data), the reasons, what nobody has checked, who had contact, what was done (including any acted-on uncertain email copies), the evidence, the history with all notes, and the entries that the audit ledger has about the case. Read it before you pass it on, because it names people.
- **Export Without Notes** (`notes=false`) is the same without the history, earlier decisions before reopening, raw hidden HTML text (replaced with a character-count notice), or anything that analysts have written, for readers outside the team. An always-visible notice directly below the export buttons reminds the analyst *before downloading* what stays in an external report (case ID, configured external contact or exporter address, verdict, evidence, Defender user/device sightings, and mailbox-copy recipients) and what is omitted. Set `SECURITY_EXTERNAL_REPORT_CONTACT` (`Security:ExternalReportContact`, e.g. `soc@example.com`) so external reports display a team contact address and omit individual analysts' and operators' personal work emails (while internal reports and the audit ledger always record the exact analyst who performed each action). Share external reports only with authorized recipients (such as management, legal, an insurer, or police), never with an individual reporter.
- **Export STIX 2.1** saves the indicators and ATT&CK techniques for another tool. **Copy Case JSON** and the tab **Raw JSON** have everything that the API returns.

### Incident lead: 1-hour response pack for a multi-user campaign

When one phishing attack reaches dozens of staff (for example 40 people) and you need a complete briefing within an hour:

1. **Identify who clicked first:** Open **Cases** with **Status → Active**, **Sort → Most urgent**, and **Group identical reports** enabled. Confirmed reporters who wrote that they (or a colleague) clicked or entered credentials appear as separate rows ahead of the grouped untouched reports — open those first, trigger password resets/session revocations, and run **Defender → Who had contact** on the lead case to catch anyone who clicked without reporting.
2. **List everyone who got the email:** On the lead case, check **Response → Who got the email** (Microsoft Defender mailbox search across your tenant) and **Other reporters of this campaign** (`GET /api/v1/cases/{id}/same-email/replies`) to see every reporter, plus download the full campaign table via **Cases → Download CSV** filtered by the email subject (`GET /api/v1/cases/export.csv?status=all&q=<subject>`).
3. **Record what was removed:** After a `PlatformAdmin` runs **Remove from mailboxes** in **Response**, the lead case records exact counts, timestamps, and recipients under **What was done** (and **Who got the email**).
4. **Build the management timeline:** Close the lead case as `TruePositive` with a clear executive finding (and bulk-close untouched identical reports from the close form), then download **Export Report** (`notes=true`, print to PDF) for the complete internal timeline, analyst notes, audit-ledger hash entries, and **Who got the email** / **What was done** summary, alongside the campaign CSV showing every reporter and clicker note.
5. **Build the insurer / external timeline:** Download **Export Without Notes** (`notes=false`, print to PDF) for a clean factual document that includes the verdict, evidence, Defender exposure, mailbox removals, and campaign report count while automatically omitting internal analyst notes, raw hidden HTML text, and pre-reopen drafts. Review recipient names before sending if your insurer requires anonymized victim counts.

## Remove personal details or delete a case

A `PlatformAdmin` (`cases:delete`) has two privacy controls below **Details** on the **Overview** tab of a case:

- **Remove Personal Details** (`POST /api/v1/cases/{caseId}/redact-personal-data`) works on **both open and closed cases** — even while a detonation chamber is running, a Defender block is active, or removed mailbox copies can still be put back. Before confirming, the console explicitly warns what stays in the immutable audit ledger (original uploaded file names, original manual or Sentinel case titles, earlier analyst notes and closing comments, removed-email recipients, and the reason entered below) so nobody promises a data subject their details are completely gone without accounting for ledger and backup copies. It requires a reason (recorded in the audit ledger as `case.personal_data.redacted`; do not put a person's name in the reason). It removes the case title (replaced with a neutral placeholder), uploaded file names (`redacted-N.<ext>`), the reporter's name and message, email headers/subject/body preview/`Message-ID`, `IocType.Email` indicators, QR code text, pasted text, Defender exposure sightings, non-removed and expired (>30-day) mailbox copies, `"Reported by ..."` timeline entries, and `campaignKey`, overwrites freed SQLite pages (`PRAGMA secure_delete=ON`), truncates the WAL, and schedules free-space cleanup at next start — while keeping threat indicators (including URLs, which may contain tracking parameters), file hashes, verdicts, running chambers, active Defender blocks, 30-day actively removed mailbox references (with sender and subject scrubbed), analyst notes and decisions, and the immutable audit ledger.
- **Delete Case** (`POST /api/v1/cases/{caseId}/delete`) permanently deletes a single case — for example a confidential file uploaded by mistake or a full erasure request on a closed case. A reason is required and is written to the audit ledger as `case.delete`. Deletion is refused with `409 CaseInUse` while a chamber is active or awaits a [provider check](/actions/detonation-chambers#unconfirmed-workspaces), a Defender block is active, or removed mailbox copies can still be put back. See [Deleting old cases](/getting-started/operations#a-single-case) and [Personal data](/architecture/personal-data) for what stays in the ledger and backups.

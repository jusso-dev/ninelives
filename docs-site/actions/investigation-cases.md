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
  alt="Queue of open cases with severity, verdict, risk, status and assignee"
  title="The queue of a shift"
  caption="Unassigned cases with the highest risk come first. Four people have reported the same email, and each row says so."
  :roles="['All Authenticated']"
/>

Active cases are ordered by unassigned, a severity that a person has chosen or a high one from Sentinel, highest risk, a message from the reporter that nobody has answered, severity, then oldest, so an untouched case does not sink. The message counts before the severity, because somebody who writes “I have entered my password” is waiting for an answer. Closed cases show the latest change first. **Oldest first** finds what has been lying around.

The queue refreshes every 30 seconds while the tab is visible. A warning appears above it when that fails.

### Find a case

| Filter | What it does |
| :--- | :--- |
| **Search** | Looks for a number, title, person, indicator, sender, subject, file name or note. An indicator can be pasted as `hxxps://a[.]example`, and an exact match comes first. Several words are looked for as one phrase first, and otherwise in different places of a case, such as `hana mailbox` for a person and a word of the title. When other filters hide a match, for example because the case is closed, a button shows it. |
| **Verdict** | The tabs above the queue, with the number of cases that match the other filters. |
| **Status** | Active cases, one status, or all. **Closed as** finds, for example, the true positives. **Changed in the last 12 hours** is for the handover: cases with a new note come first, with the note. |
| **Assignee** | Anyone, you, nobody, or a colleague, with the number of their active cases. |
| **From**, **To** | When the cases came in or, for closed ones, when they were closed for the first time. Days are in UTC, and the last one counts. |

The address keeps the filters, so you can send a view to a colleague.

### Work on several cases at once

The boxes in front of the cases select some of them, and the one in the heading all that are shown. **Assign** gives them to one person. A case that a colleague has taken in the meantime stays with them. **Close Cases…** closes them with one classification and one finding, for example the newsletters of a morning. It leaves out the cases of colleagues and those that somebody has changed since you loaded the list, and it says which of the others are malicious or have a reporter who waits for an answer. Each closed case has its own entry in the audit ledger. A selection stays as it is while new reports arrive, also when they push a case off the page, and a finding that you have begun is still there with its cases after a reload or a new sign-in in the same tab. The overview says who has how many, and since when the oldest one has been waiting.

### Take the numbers along

**Download CSV** saves the cases that match the filters, up to 50,000: when each was created, first looked at and closed, by whom, as what, how many hours it took, and which rules matched. The ledger records who has downloaded it. For the figures of a month, see [Reports](/actions/reports).

## Is it dangerous?

Choose a case to open it. The address of an open case, `/cases/…`, can be sent to everybody who can read cases. `Escape` closes it.

<ScreenshotFigure
  src="/screenshots/04-case-inspector-drawer.png"
  alt="Overview of a case with the verdict, the reasons for it and what was not checked"
  title="An open case"
  caption="The verdict stays above the tabs. Below it: take the case, why it is malicious in plain words, and what was not checked."
  :roles="['All Authenticated']"
/>

- **Why this verdict** lists what counts against the case, strongest first.
- **Not checked** lists what was left out or gave no answer, for example links that could not be opened, or more attachments than are read. A short list here is as important as a good verdict.
- **Latest note** is what a colleague has left for whoever goes on.
- **Seen before** lists other cases with the same file, link or address, or with an email of the same sender and subject, and what became of them. It leaves out what connects nothing, such as your own domains, shared platforms and logos.

::: warning An earlier decision can mislead
Anybody can copy a link, a file, a sender or a subject from a harmless email into a bad one. So “closed as false positive” only counts for this case when it has the same content. Otherwise the list says that the other case had other content. An earlier true positive always counts as a warning.
:::

### Look closer

**Indicators** has every link, domain, address and hash of the case, in a form that nobody can click. The overview shows the first five.

| Button | What it does | Needs |
| :--- | :--- | :--- |
| **Copy** | Copies it in this form | |
| **Inspect** | Follows a link from the server, and adds what it found to the case | `inspect:url`, `cases:update` |
| **Enrich** | Asks threat intelligence. The answers stay with the case and count towards its verdict. | `enrich:cyberbro`, `cases:update` |
| **Open in Chamber** | Opens a link in a [disposable browser](/actions/detonation-chambers). Below the link you see who has opened it already. | `chambers:launch` |

**Evidence** has every file, email, link and chamber with its own verdict: the reasons first, then the details such as the type and the hash of a file, the sender checks of an email, or where a link ends.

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
3. **Activity** has the whole history, newest first. Add a note for whoever comes after you. Text that you have not saved stays in the tab when your session expires (so you can sign in again and continue) and is removed when you sign out. While your session is active, trying to close or navigate away from the tab with unsaved notes or closing findings triggers a browser leave-page warning (`beforeunload`); once a session has expired, that warning no longer fires until you sign in again. **Show in Audit Ledger** leads to the entries about this case.
4. **Close Case** asks for a classification, the same four that Sentinel has, and for what you have found:
   - The form says how others with the same content were closed.
   - When several people have reported the same email, it offers to close those reports as well. It lists only those with exactly the same email and verdict on which nobody has worked, and says how many more have the same subject. Look at these yourself.
   - For a **true positive**, it asks **which of the indicators are malicious**. Those that a check has found bad are ticked already. Often no check could tell, because the page was gone by then, so tick what you know, and leave out the genuine links that an email imitates. Exports, Sentinel and the [block list](/integrations/own-tools#a-list-for-the-firewall) get exactly these, and nothing that is added to the case later. When you close several cases at once, those count that a check has found bad. Your own domains, shared platforms and internal addresses are not offered.
   - A case that is closed as a false or benign positive no longer publishes or exports its indicators. The form also offers to remove blocks and to put emails back.
5. **Reopen Case** gives a closed case back to you. The first decision and its time stay on record.

If a colleague has changed the case while you had it open, NineLives saves nothing, says who has changed what, and shows the case as it is now.

What others do in your cases is on the overview, under **Changed by others**, until you have opened the case.

## Tell others

- **Reply to the reporter** drafts a short answer to whoever reported the email. It says what was found and what to do now, and nothing internal. If they wrote something, it quotes that and tells them to change a password they have entered. Change it as you like, then copy it or open it in your email app. NineLives does not send it. **Mark as Answered** writes into the case who has answered and when, so that nobody does it twice. When a colleague has answered while you had the case open, the draft says so. The address is left out when the sender of the report is unverified, because an attacker would like to know what you have found.
- **Write Back to Sentinel** adds a summary to the incident, and publishes the [indicators that have evidence of their own](/integrations/sentinel-soar#which-indicators-are-published). It needs `sentinel:writeback`.
- **Export Report** saves the case as a document for people without access, such as managers, lawyers or a customer. Open it in a browser and print it to get a PDF. It has the conclusion, the email, the reasons, what nobody has checked, who had contact, what was done (including any acted-on uncertain email copies), the evidence, the history with all notes, and the entries that the audit ledger has about the case. Read it before you pass it on, because it names people.
- **Export Without Notes** is the same without the history and without anything that analysts have written, for readers outside the team.
- **Export STIX 2.1** saves the indicators and ATT&CK techniques for another tool. **Copy Case JSON** and the tab **Raw JSON** have everything that the API returns.

## Delete a case for good

A `PlatformAdmin` (`cases:delete`) can permanently delete a single case — for example a confidential file uploaded by mistake or an erasure request — from **Delete Case** below **Details** on the **Overview** tab of the case. A reason is required and is written to the audit ledger as `case.delete`. Deletion is refused with `409 CaseInUse` while a detonation chamber is still running, a Defender block is active, or removed mailbox copies can still be put back. See [Deleting old cases](/getting-started/operations#a-single-case) for what stays in the ledger and backups.

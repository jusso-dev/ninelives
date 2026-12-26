# Investigation Cases Queue & Tabbed Case Inspector Drawer

<RoleBadges
  :roles="['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['cases:read', 'cases:update', 'enrich:cyberbro', 'sentinel:writeback']"
  label="View (All Roles) · Work, Pivot & Write-Back (Analyst+):"
/>

The **Investigation Cases** deck (`#casesCard`) and its 6-tab slide-over **Case Inspector Drawer** (`#caseDetailDrawer`) provide a unified incident workbench modeled after Microsoft Sentinel / Defender XDR, CrowdStrike Falcon, and ServiceNow Next Experience.

<ScreenshotFigure
  src="/screenshots/17-investigation-cases-queue.png"
  alt="Queue of open cases with severity, verdict, risk, status and assignee"
  title="Investigation Cases Queue — Search, Verdict Facet Pills & Inline Risk Meters"
  caption="The queue of a shift: unassigned cases with the highest risk come first. Four people have reported the same email, and each row says so."
  :roles="['All Authenticated']"
/>

## Filtering & Navigating the Incident Queue (`#casesCard`)

| Control | Element ID | Functionality |
| :--- | :--- | :--- |
| **Search** | `#caseFilter` | Searches every case by ID, title, source, Sentinel incident, person, indicator or the name of a file. Indicators can be pasted defanged, and an exact match comes first. When the other filters hide matches, for example a closed case, **Show … More Outside These Filters** finds them. |
| **Status** | `#caseStatusFilter` | `Active` (open and in progress, the default), a single status, or all. **Closed as** counts, for example, the true positives for a report. **Changed in the last 12 hours** is for the handover: cases with a new note come first, with the note. |
| **Assignee** | `#caseAssigneeFilter` | Anyone, assigned to you, unassigned, or one of your colleagues, with the number of their active cases. |
| **Order** | `#caseSort` | The usual order depends on the status. **Oldest first** finds what has been lying around. |
| **From**, **To** | `#caseFrom`, `#caseTo` | When the cases came in or, for the status **Closed**, when they were closed for the first time. In UTC, and the last day counts. |
| **Verdict** | `#caseVerdictFilter`, `#caseFacetBar` | Filter by verdict. The pills show how many cases match the other filters. |
| **Load More** | `#loadMoreCasesBtn` | Shows 50 more, up to 200. |
| **Refresh** | `#refreshCasesBtn` | The queue also refreshes every 30 seconds while the tab is visible. A warning appears above it when that fails. |
| **Select** | `#selectionBar` | *(requires `cases:update`)* The boxes in front of the cases select some of them, and the one in the heading all that are shown. **Assign** gives them to one person. A case that a colleague has taken in the meantime stays with them. |
| **Download CSV** | `#exportCasesLink` | The cases that match the filters, up to 50,000, as a table for a spreadsheet: when each was created, first looked at and closed, by whom, as what, how many hours it took, and which rules matched. For the figures of a month, see [Reports](/actions/reports). The ledger records who has downloaded one. |
| **Row Click / Inspect Button** | `[data-testid="inspect-case-btn"]` | Clicking anywhere on a case row—or clicking **Inspect**—opens the slide-over **Case Inspector Drawer** and fetches the latest full dossier via `GET /api/v1/cases/{caseId}`. |

Active cases are ordered by unassigned, a severity that a person has chosen, highest risk, a message from the reporter, severity, then oldest, so an untouched case does not sink. The message counts before the severity, because somebody who writes “I have entered my password” is waiting for an answer. Closed cases show the latest change first.

### Table Columns Explained
- **Case**: Case headline from manual intake, artefact filename, or Sentinel Incident title, with the unique case number and the origin (`Manual`, `SampleUpload` or `MicrosoftSentinel`) below it. A search looks for what you typed as one phrase first, and otherwise for cases that have every word somewhere, such as `hana mailbox` for a person and a word of the title. It also looks at the senders and subjects of emails, and at who reported them, and shows the indicator, sender or file that it found. On a phone, the number is shown only in the open case.
- **Severity**: `High`, `Medium`, `Low` or `Informational`, from Sentinel or the analyst.
- **Verdict**: Colour-coded semantic pill (`Malicious` red, `Suspicious` amber, `Benign` green, `Unknown` neutral).
- **Risk Score**: Inline progress meter (`0/100` to `100/100`: red ≥ 60, amber ≥ 25, neutral below, like the verdict).
- **Status** and **Assignee**: Where the case stands, what a closed one turned out to be, and who is working on it.
- **IoCs**: Total count of extracted and carved indicators attached to the case.
- **Created (UTC)**: Formatted UTC timestamp with full ISO-8601 tooltip on hover.

## The 6-Tab Slide-Over Case Inspector Drawer (`#caseDetailDrawer`)

The address bar shows a link to the open case (`/cases/{caseId}`), which you can share with anyone who can read cases. Sentinel comments use the same link, and it still opens the case if you have to sign in first.

Press **`Escape`**, click **Close** (`#caseDrawerCloseBtn`), or click the backdrop at any time to dismiss the drawer.

The verdict, the risk score, the severity, the status, the assignee and the time of creation stay visible above the tabs. A closed case says there as what it was closed.

### Tab 1: `Overview`
Answers three questions in order: is this malicious, why, and what was not checked?
- **Latest Note** shows what a colleague left for whoever goes on with the case.
- **Why This Verdict** lists what counts against the case in plain words, strongest first: detection rules, suspicious links and threat intelligence. For a reported email it also names the sender and the results of the sender checks.
- **Not Checked** lists what was left out or gave no answer, for example links that could not be opened, engines without an API key, or more attachments than are analysed. A short list here is as important as a good verdict.
- **Reply to the Reporter** drafts a short answer to whoever reported the email. It says what was found and what to do now, and nothing internal. If the reporter wrote something, it quotes that and tells them to change a password they have entered. Change it as you like, then copy it or open it in your email app. NineLives does not send it. The address is left out when the sender of the report is unverified, because an attacker would like to know what you have found.
- **Seen Before** lists other cases with the same file, link or address, or with an email of the same sender and subject, and what became of them. Links that differ only after the question mark are shown as the same page, except on shared platforms. When you close a case, the form says how others with the same content were closed. Anybody can copy a link, a file, a sender or a subject from a harmless email into a bad one. So a case that only shares some of these is named there when it was a true positive, and otherwise the list says that it had other content. It leaves out what connects nothing, such as your own domains, shared platforms and logos.
- **Work This Case** *(requires `cases:update`)*:
  - **Take Case** assigns the case to you and starts it. If a colleague owns it, the button names them.
  - **Assignee** and **Severity** can be changed together with **Save**. The field suggests the people who have signed in, and asks again before it takes a name that nobody has.
  - **Close Case** asks for a classification, the same four Sentinel uses, and what you found. A case closed as a false or benign positive no longer publishes or exports its indicators. Remove any that Sentinel already received there.
  - **Also close other open reports of this email** appears in that form when several people have reported the same email. Each report is a case of its own. Those with exactly the same email and verdict on which nobody has worked are listed, and get the same classification and finding. The form also says how many more open reports have the same subject, for example because the reporter has written something with it. Look at these yourself.
  - **Reopen Case** returns a closed case to you.
  - If a colleague changed the case while you had it open, NineLives saves nothing, says who changed what, and shows the current case.
- **Details** has who created the case, the last change and, for a case from Sentinel, its incident. Severity, status, assignee and the time of creation are above the tabs.
- **Indicators** shows the first five, malicious ones and links before hashes. The tab has all of them.
- The buttons below **Details**:
  - **Copy Case JSON** *(all roles)*: Copies the complete pretty-printed JSON dossier to clipboard.
  - **Export Report** *(all roles)*: Saves the case as a document for people without access, such as managers, lawyers or a customer. Open it in a browser and print it to get a PDF. It has the conclusion, the email, the reasons for the verdict, what nobody has checked, who had contact, what was done, the evidence, the whole history with all notes, and the entries that the audit ledger has about the case. Read it before you pass it on, because it names people.
  - **Export Without Notes** *(all roles)*: The same report without the history and without anything that analysts have written, for readers outside the team.
  - **Export STIX 2.1** *(all roles)*: Saves the case with its indicators and ATT&CK techniques as a STIX bundle.
  - **Open Live Threat Intel Report** *(requires `enrich:cyberbro` + existing Cyberbro report)*: Closes the case and opens its report in **Threat intelligence**.
  - **Write Back to Sentinel** *(requires `sentinel:writeback` + `sentinelIncidentId`)*: Invokes `POST /api/v1/sentinel/cases/{caseId}/writeback` to post a sanitised Markdown summary comment to the Microsoft Sentinel Incident and upload confirmed STIX 2.1 Threat Intelligence indicators, then refreshes the audit ledger (`sentinel.writeback`).

<ScreenshotFigure
  src="/screenshots/04-case-inspector-drawer.png"
  alt="Overview tab with the verdict, the reasons for it and what was not checked"
  title="Case Inspector Drawer — Overview Tab"
  caption="The verdict stays above the tabs. Below it: take the case, why it is malicious in plain words, and what was not checked."
  :roles="['All Authenticated']"
/>

### Tab 2: `Activity (N)`
Every assignment, status change, closing comment and note, newest first. Add a note to record a finding for the next shift. Text you have not submitted is kept in the browser tab if you switch tabs or your session ends, and removed when you sign out.

### Tab 3: `Indicators (N)`
Dedicated focused view of every extracted and carved indicator (`Url`, `Domain`, `IpAddress`, `Sha256`, `Sha1`, `Md5`, `Email`, `Cve`), displayed in safe **defanged** form (`203[.]0[.]113[.]77`, `hxxp://evil-c2[.]example/stage2`):
- **Copy**: Copies the defanged indicator safely to your clipboard.
- **Enrich** *(not for email addresses and CVEs, requires `enrich:cyberbro` and `cases:update`)*: Asks the threat intelligence engines about this indicator. The answers stay with the case and count towards its verdict.
- **Inspect** *(links only, requires `inspect:url` and `cases:update`)*: Follows the link from the server and adds what it found to the case.
- **Open Isolated** *(links only, requires `chambers:launch`)*: Closes the case and fills in the form for a [detonation chamber](/actions/detonation-chambers) with this case and link. Other roles see whom to ask.

**Enrich** and **Inspect** keep the case open, and each indicator shows its strongest opinions, for example `VirusTotal: 9/94 vendors flagged it`.

### Tab 4: `Evidence (N)`
Every file, email, link and chamber of the case, each with its own verdict and the reasons before the technical details:
1. **Files and Emails**: the matched rules with their severity and what matched, then the sender of an email, file type, size and SHA-256. Attachments say which email they came from.
2. **Links**: every finding, where the link ends, HTTP status and TLS issuer. Addresses are defanged, so that a copied one cannot be opened by accident.
3. **Linked Detonation Chambers**: Every Kasm CE or legacy Neko chamber provisioned for the case, showing live Status badge (`Running`, `Quarantined`, `Burned`), Chamber ID, and Browser Profile.

<ScreenshotFigure
  src="/screenshots/18-case-inspector-evidence-tab.png"
  alt="Evidence tab of a reported phishing email with its reasons, sender checks and attachment"
  title="Case Inspector Drawer — Evidence Tab"
  caption="A reported email: why it is malicious, who it claims to be from, and the attached script as evidence of its own."
  :roles="['All Authenticated']"
/>

### Tab 5: `Response`
Shows which devices and users met the case's indicators, existing Defender blocks, and, for `PlatformAdmin`, the form to block indicators tenant-wide. See [Microsoft Defender XDR Response](/integrations/defender).

### Tab 6: `Raw JSON`
Renders the complete, unmodified `InvestigationCase` JSON record returned by `GET /api/v1/cases/{caseId}` in a scrollable monospace viewer for debugging, ticketing, or SIEM ingestion.

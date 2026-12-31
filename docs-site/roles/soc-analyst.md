# SocAnalyst

<RoleBadges
  :roles="['SocAnalyst']"
  :permissions="['artifacts:analyze', 'audit:export', 'audit:read', 'cases:create', 'cases:read', 'cases:update', 'chambers:read', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:writeback']"
  label="Role:"
/>

For everybody who works through cases: reported emails, alerts from Microsoft Sentinel, and links or files that somebody asks about.

<ScreenshotFigure
  src="/screenshots/10-role-soc-analyst.png"
  alt="The console of a SocAnalyst"
  title="The console of a SocAnalyst"
  caption="Triage and threat intelligence are there. Starting a chamber and the administration are not."
  :roles="['SocAnalyst']"
/>

## A shift

1. **Start with the overview.** It has what others have changed in your cases (**Changed by others**), your own cases, and the unassigned ones with the highest risk first. For the notes of the shift before, choose **Changed in the last 12 hours** in the [queue](/actions/investigation-cases).
   - **Returning from leave (more than two weeks away):** In **Changed by others**, switch the lookback selector from **Last 14 days** to **Last 30 days**, **Last 60 days**, or **Last 90 days** (`GET /api/v1/cases/changes?days=30`). This feed is capped at 50 entries and collapses a batch of identical campaign updates into one entry for its latest case; cases reassigned away from you can appear here, and you should still check the **Cases** queue for everything currently assigned to you.
2. **Take a case** with **Take Case**. A colleague sees at once that it is yours. In a phishing wave, **Group identical reports** collapses identical reports into one queue row; a lead can select rows and assign them to the next shift with a shared **Handover note** while keeping identical reports grouped. The queue shows the latest note on grouped rows, **Changed in the last 12 hours**, and closed cases (ungrouped rows in the default active view do not show it), so check **Changed in the last 12 hours** or each case's **Activity** tab for individual promises (such as *"promised reporter reply by 18:00"*).
3. **Read why it has its verdict.** The case says what speaks against it, in plain words, and what nobody has checked (**Not Checked**). Always read **Not Checked** before closing a mail as harmless: for example, a link on a non-standard port (outside `80, 443, 8080, 8443` by default) is deliberately not opened (public hosts and redirects to odd ports score `Suspicious` or `Malicious`, never `Benign`; direct internal-network links stay `Unknown` — see [What NineLives does not open](/actions/phishing-triage#what-ninelives-does-not-open)). **Seen before** shows what became of other cases with the same file, link or email.
4. **Check more, if you need to.** **Inspect** follows a link from the server, **Enrich** asks [threat intelligence](/actions/live-threat-intel), and [Defender](/integrations/defender) tells who else had contact with it.
5. **Close it** with a classification and what you have found. The form offers to close other reports of the same email along with it.
6. **Answer the person who reported it.** Every reported email keeps its own draft (and in a campaign, **Other reporters of this campaign** lists up to 200 waiting drafts at a time, ordered with unanswered reporters first; on campaigns with more than 200 other reports, marking the first 200 answered automatically loads the remaining waiting reporters). To pick up any closed reported emails that still need a reply (for example during a shift handover), choose **Status → Needs follow-up → Reply needed to reporter** in [Cases](/actions/investigation-cases). For an alert from Sentinel, **Write Back to Sentinel** adds a summary to the incident.

## Handling a holiday or overnight backlog

When returning to a large queue (for example 100+ emails reported over a holiday break):

1. Open **Cases** with **Status → Active**, **Sort → Most urgent**, and **Group identical reports** turned on. Confirmed unanswered reporters who affirmatively write in their own note — top-posted, bottom-posted below `>` quotes, inline between `>` lines, from a phone below `On ... wrote:\n> ...`, or in English, German, French, Spanish, Italian, Dutch, or Polish (while ignoring quoted older replies, email signatures, automatic out-of-office replies, questions/hypotheticals, harmless mail-client actions such as *"I clicked Report"*, *"I opened a ticket"*, *"I opened Outlook"*, or *"I ran a virus scan"*, and negations) — that they or a colleague clicked a link, opened an attachment, entered credentials, or paid receive a **75-point priority floor** within the existing urgent ordering (capped at **3 active cases per reporter** so a single hijacked mailbox flooding fake reports cannot push another employee's real emergency off page 1; assignment and severity buckets still apply first, and higher-risk cases above 75 in the same bucket still rank ahead) — elevating them ahead of lower-risk `Suspicious` newsletters even when holiday phishing links have already expired (`Unknown`, risk `0/100`), while preventing one reporter from pushing past high-risk (`> 75`) or `High`-severity threats.
2. Open those clicker cases first. Read **Not Checked** honestly (a dead domain shows *"1 link did not answer, so the page itself was not seen"* — never treat an unreached link as proof that it was harmless at the time the user clicked), trigger password reset/session revocation and **Defender → Who had contact**, and send their individualized reply first.
3. Work through the grouped campaign rows next, then answer remaining reporters via **Other reporters of this campaign** (and **Needs follow-up → Reply needed to reporter**).

## Small team or IT without a SOC

If you run IT for a small firm and only open NineLives a couple of times a month when a colleague forwards a suspicious email:

1. **What the verdict means:**
   - **Malicious:** Clear evidence of phishing or malware (for example a forged sender, password-stealing form, or malicious script). Treat it as dangerous.
   - **Suspicious:** Warning signs (for example a lookalike domain, bank-account change request, or unusual link) that need a human look before trusting the email.
   - **Unknown:** Something important could not be checked (for example an expired link, an unfinished redirect chain, a vector-only or password-protected PDF, or offline threat intelligence). **Unknown is not an all-clear** — always read **Not Checked** before telling anyone the email is safe.
   - **Benign:** Everything that was checked looked ordinary. Still verify unusual requests (such as changed supplier bank details) by phone on a known number.
2. **What to do right now (even without Defender or Kasm configured):**
   - Ask the reporter (and read their note) whether they clicked a link, opened a file, or typed a password.
   - If **yes** on a **Malicious** or **Suspicious** email: reset their password immediately, revoke active sign-in sessions in Microsoft 365 / Entra ID (and check MFA methods and inbox forwarding rules), and scan their device.
   - If **no**: delete the email from their mailbox (and warn colleagues if the same email went to finance or all staff).
3. **Whom to tell:**
   - Close the case with your finding and send the plain-English text from **Reply to the reporter** to the person who reported it.
   - If money, credentials, or sensitive data may have been exposed, notify management (and your cyber insurer or external incident responder) using **Export Report** (internal) or **Export Without Notes** (external).

## Service desk & reporter follow-up

For staff whose job is answering reporters or checking on a reporter who says *"nobody answered me"*:

- **Permissions:** `SocViewer` can search every case by reporter email (`q=alice@example.com`, **Status → All**), read the safe reply draft (**Reply to the reporter** and **Other reporters of this campaign**), filter **Needs follow-up → Reply needed to reporter**, and download **Export Without Notes** (`notes=false`). Marking a reporter as answered (**Mark as Answered**, `PATCH /api/v1/cases/{id}`) requires `cases:update` (`SocAnalyst`+); read-only `SocViewer` staff must ask an analyst to mark it answered (or log it in the service desk ticket).
- **What you may tell a reporter:** Only the text in **Reply to the reporter**: the case number, whether the email is dangerous/safe/undetermined, whether it was removed from their mailbox, and what action they should take.
- **What you must NOT tell a reporter:** Internal analyst notes, other colleagues' names or mailboxes from **Who got the email**, raw Defender device sightings, or unverified third-party claims. Do **not** send **Export Without Notes** (`notes=false`) to a reporter: it omits internal analyst notes, but it still includes Defender sighting users/devices and other recipients' mailbox addresses, so share it only with managers or incident responders authorized to receive full case evidence.
- **When a reporter says "nobody answered me":**
  1. Search **Cases → Status → All** for the reporter's email address (`q=reporter@example.com`).
  2. Open the case and check **Reply to the reporter** and **Activity**: see whether `"Answered the reporter"` was recorded, or whether the case was later reopened / changed classification (which clears the answered state and generates an **Update on your report** draft).
  3. Check whether the reporter shows **`(unverified sender)`** (for example forwarded from a personal address or before `Defender:ProtectedDomains` was set): NineLives deliberately omits the `To` address on unverified reports so attackers cannot harvest verdicts (while still showing closed unanswered reports in **Reply needed to reporter** so you can spot them) — verify the colleague out of band before replying.

## Explaining a missed phishing email to a manager

If an email that was initially closed as `FalsePositive` or `BenignPositive` later leads to a stolen password or incident:

1. **Reopen the case** (**Reopen Case**), run **Defender → Who got the email / Who had contact** (if Defender is enabled), and record containment steps in a note before closing it again as `TruePositive`.
2. **Review the full decision history** right in the case drawer: **Resolution** displays both the current containment conclusion and an **Earlier decision before reopening** callout naming who first closed the case, when, the initial classification, the automated verdict and risk score at that time, and their original note.
3. **Export the HTML investigation report** (**Export Report**, `GET /api/v1/cases/{caseId}/export/report`): the standalone printable report answers every management question in one file — **First closed** and **Closed** dates/analysts, **Earlier decision before reopening**, **Why the automated verdict** and **Not checked** (reflecting the case evidence at export time, which can include evidence added after the earlier decision; see **Earlier decision before reopening** and **History** in the internal report for what was recorded at the first closure), **Who got the email** (both other reported-email campaign cases in NineLives and Microsoft Defender mailbox copies), **What was done**, **History**, and the tamper-evident **Audit ledger** entries.

New evidence comes in through [Triage](/actions/phishing-triage): **Check Email or File**, or **Check Link or Text**. Each becomes a case. Files are read in memory and not kept.

## What you cannot do

- **Open a link in a disposable browser.** When only the page itself can tell, for example behind a sign-in form, ask a [DetonationOperator](/roles/detonation-operator). They find the link in your case and start from there.
- **Block something for everybody, or remove emails.** This needs a [PlatformAdmin](/roles/platform-admin).

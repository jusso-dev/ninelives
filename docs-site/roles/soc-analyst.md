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
2. **Take a case** with **Take Case**. A colleague sees at once that it is yours. In a phishing wave, **Group identical reports** collapses identical reports into one queue row; a lead can select rows and assign them to the next shift with a shared **Handover note** while keeping identical reports grouped.
3. **Read why it has its verdict.** The case says what speaks against it, in plain words, and what nobody has checked (**Not Checked**). Always read **Not Checked** before closing a mail as harmless: for example, a link on a non-standard port (outside `80, 443, 8080, 8443` by default) is deliberately not opened (public hosts and redirects to odd ports score `Suspicious` or `Malicious`, never `Benign`; direct internal-network links stay `Unknown` — see [What NineLives does not open](/actions/phishing-triage#what-ninelives-does-not-open)). **Seen before** shows what became of other cases with the same file, link or email.
4. **Check more, if you need to.** **Inspect** follows a link from the server, **Enrich** asks [threat intelligence](/actions/live-threat-intel), and [Defender](/integrations/defender) tells who else had contact with it.
5. **Close it** with a classification and what you have found. The form offers to close other reports of the same email along with it.
6. **Answer the person who reported it.** Every reported email keeps its own draft (and in a campaign, **Other reporters of this campaign** lists up to 200 waiting drafts at a time, ordered with unanswered reporters first; on campaigns with more than 200 other reports, marking the first 200 answered automatically loads the remaining waiting reporters). To pick up any closed reported emails that still need a reply (for example during a shift handover), choose **Status → Needs follow-up → Reply needed to reporter** in [Cases](/actions/investigation-cases). For an alert from Sentinel, **Write Back to Sentinel** adds a summary to the incident.

## Explaining a missed phishing email to a manager

If an email that was initially closed as `FalsePositive` or `BenignPositive` later leads to a stolen password or incident:

1. **Reopen the case** (**Reopen Case**), run **Defender → Who got the email / Who had contact** (if Defender is enabled), and record containment steps in a note before closing it again as `TruePositive`.
2. **Review the full decision history** right in the case drawer: **Resolution** displays both the current containment conclusion and an **Earlier decision before reopening** callout naming who first closed the case, when, the initial classification, the automated verdict and risk score at that time, and their original note.
3. **Export the HTML investigation report** (**Export Report**, `GET /api/v1/cases/{caseId}/export/report`): the standalone printable report answers every management question in one file — **First closed** and **Closed** dates/analysts, **Earlier decision before reopening**, **Why the automated verdict** and **Not checked** (reflecting the case evidence at export time, which can include evidence added after the earlier decision; see **Earlier decision before reopening** and **History** in the internal report for what was recorded at the first closure), **Who got the email** (both other reported-email campaign cases in NineLives and Microsoft Defender mailbox copies), **What was done**, **History**, and the tamper-evident **Audit ledger** entries.

New evidence comes in through [Triage](/actions/phishing-triage): **Check Email or File**, or **Check Link or Text**. Each becomes a case. Files are read in memory and not kept.

## What you cannot do

- **Open a link in a disposable browser.** When only the page itself can tell, for example behind a sign-in form, ask a [DetonationOperator](/roles/detonation-operator). They find the link in your case and start from there.
- **Block something for everybody, or remove emails.** This needs a [PlatformAdmin](/roles/platform-admin).

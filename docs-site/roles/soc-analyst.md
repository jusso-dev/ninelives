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

1. **Start with the overview.** It has what others have changed in your cases, your own cases, and the unassigned ones with the highest risk first. For the notes of the shift before, choose **Changed in the last 12 hours** in the [queue](/actions/investigation-cases).
2. **Take a case** with **Take Case**. A colleague sees at once that it is yours. In a phishing wave, **Group identical reports** collapses identical reports into one queue row; a lead can select rows and assign them to the next shift with a shared **Handover note** while keeping identical reports grouped.
3. **Read why it has its verdict.** The case says what speaks against it, in plain words, and what nobody has checked. **Seen before** shows what became of other cases with the same file, link or email.
4. **Check more, if you need to.** **Inspect** follows a link from the server, **Enrich** asks [threat intelligence](/actions/live-threat-intel), and [Defender](/integrations/defender) tells who else had contact with it.
5. **Close it** with a classification and what you have found. The form offers to close other reports of the same email along with it.
6. **Answer the person who reported it.** Every reported email keeps its own draft (and in a campaign, **Other reporters of this campaign** lists up to 200 waiting drafts at a time, ordered with unanswered reporters first; on campaigns with more than 200 other reports, marking the first 200 answered automatically loads the remaining waiting reporters). To pick up any closed reported emails that still wait for a reply (for example during a shift handover), choose **Status → Needs follow-up → Waiting for reporter reply** in [Cases](/actions/investigation-cases). For an alert from Sentinel, **Write Back to Sentinel** adds a summary to the incident.

New evidence comes in through [Triage](/actions/phishing-triage): **Check Email or File**, or **Check Link or Text**. Each becomes a case. Files are read in memory and not kept.

## What you cannot do

- **Open a link in a disposable browser.** When only the page itself can tell, for example behind a sign-in form, ask a [DetonationOperator](/roles/detonation-operator). They find the link in your case and start from there.
- **Block something for everybody, or remove emails.** This needs a [PlatformAdmin](/roles/platform-admin).

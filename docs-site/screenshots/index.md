---
aside: false
---

# Screenshots

All pictures show the console with made-up cases. Click one to enlarge it.

## Sign-in and session

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/01-sso-gate.png"
    alt="The sign-in page"
    title="Sign-in"
    caption="Before the sign-in, nothing else is shown."
    :roles="['Unauthenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/12-account-popover.png"
    alt="The session of the user"
    title="Your session"
    caption="Roles, permissions, when the session ends, and the way out."
    :roles="['All Authenticated']"
  />
</div>

## Overview

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/02-control-plane-overview.png"
    alt="The overview of the console"
    title="Overview"
    caption="Your cases first, then those that nobody has taken yet."
    :roles="['PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/05-command-palette.png"
    alt="The command palette"
    title="Command palette"
    caption="⌘K finds workspaces, cases, chambers and commands."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/13-guided-demo-walkthrough.png"
    alt="The guided tour"
    title="Guided tour"
    caption="Three steps with harmless sample indicators."
    :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/20-mobile-responsive-view.png"
    alt="The overview on a phone"
    title="On a phone"
    caption="The menu becomes a row at the top."
    :roles="['All Authenticated']"
  />
</div>

## Triage and cases

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/15-phishing-and-artifact-triage.png"
    alt="The triage workspace with the result of an email"
    title="Triage"
    caption="The verdict, its reasons, and what was not checked."
    :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/17-investigation-cases-queue.png"
    alt="Queue of open cases with grouped identical campaign reports, standout badges, and bulk handover controls"
    title="Cases"
    caption="Unassigned cases with the highest risk first. Identical campaign reports collapse into one expandable row while differing emails and reporter messages stand out."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/04-case-inspector-drawer.png"
    alt="An open case with the reasons for its verdict"
    title="A case"
    caption="What speaks against it, the strongest reason first."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/18-case-inspector-evidence-tab.png"
    alt="The evidence of a case"
    title="Evidence"
    caption="Each file, email and page, with what was found in it."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/22-close-reports-together.png"
    alt="Closing several reports of the same email"
    title="Closing a campaign"
    caption="One finding can close the reports of the same email that nobody has worked on."
    :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/14-live-threat-intel-preview.png"
    alt="The threat intelligence workspace"
    title="Threat intelligence"
    caption="Look up one indicator. The full report of Cyberbro opens below the verdict."
    :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
  />
</div>

## Response

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/21-exposure-and-response.png"
    alt="Who has met the indicators of a case"
    title="Response"
    caption="Who opened the link or has the file, and which mailboxes have the email."
    :roles="['PlatformAdmin']"
  />
</div>

## Detonation chambers

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/03-kasm-chambers-and-cases.png"
    alt="The list of chambers"
    title="Chambers"
    caption="Start, open, quarantine and burn disposable browsers."
    :roles="['PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/16-custom-chamber-launch.png"
    alt="The form that opens a link in a chamber"
    title="Open a link in a chamber"
    caption="For a case, with a browser and a time limit."
    :roles="['DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/07-live-kasm-firefox-workspace.png"
    alt="A Firefox session in Kasm Workspaces"
    title="Firefox in Kasm Workspaces"
    caption="The control panel of Kasm is on the left."
    :roles="['DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/08-live-kasm-brave-threat-intel.png"
    alt="A Brave session in Kasm Workspaces"
    title="Brave in Kasm Workspaces"
    caption="Another browser image, streamed the same way."
    :roles="['DetonationOperator', 'PlatformAdmin']"
  />
</div>

## Governance

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/06-audit-and-rbac.png"
    alt="The audit ledger with an open entry"
    title="Audit ledger"
    caption="Each entry has the hash of the one before it."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/19-rbac-governance-matrix.png"
    alt="The permissions of all roles"
    title="Access control"
    caption="One row for each permission, one column for each role."
    :roles="['PlatformAdmin']"
  />
</div>

## What each role sees

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/09-role-soc-viewer.png"
    alt="The console of a SocViewer"
    title="SocViewer"
    caption="Reads cases, chambers and the ledger, and changes nothing."
    :roles="['SocViewer']"
  />
  <ScreenshotFigure
    src="/screenshots/10-role-soc-analyst.png"
    alt="The console of a SocAnalyst"
    title="SocAnalyst"
    caption="Works on cases, and cannot start a chamber."
    :roles="['SocAnalyst']"
  />
  <ScreenshotFigure
    src="/screenshots/11-role-detonation-operator.png"
    alt="The console of a DetonationOperator"
    title="DetonationOperator"
    caption="Works on cases and starts chambers."
    :roles="['DetonationOperator']"
  />
</div>

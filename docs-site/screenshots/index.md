---
aside: false
---

# Exhaustive Visual Tour & Screenshot Gallery

Every screen, role perspective, modal, popover, slide-over drawer tab, live Kasm Workspaces CE browser session, and responsive viewport of NineLives—captured directly from the live control plane at **2× Retina resolution (`2880×1800`)**. **Click any image to zoom full-screen.**

## 1. Authentication & Session Identity

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/01-sso-gate.png"
    alt="Zero-Leak Enterprise SSO Portal Gate"
    title="01 · Zero-Leak Enterprise SSO Gate"
    caption="Unauthenticated portal showing only the SAML 2.0 SSO CTA (and dev-only bootstrap form when Security:EnableDevBootstrapAuth=true). Zero SOC telemetry is leaked."
    :roles="['Unauthenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/12-account-popover.png"
    alt="Session Account Popover"
    title="12 · Session Account Popover"
    caption="Clicking the topbar identity pill reveals Display Name, Email, Auth Method, Session ID, Assigned Roles, Expiry (UTC), and every granted permission chip."
    :roles="['All Authenticated']"
  />
</div>

## 2. Role Perspectives (RBAC Side-by-Side)

Compare how the control plane dynamically adapts its navigation, forms, and action buttons for each human RBAC role:

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/09-role-soc-viewer.png"
    alt="SocViewer strict read-only workspace"
    title="09 · SocViewer (3 Permissions · Read-Only)"
    caption="Only Overview, Chambers (Read-only / Quarantined Admin Hold), Cases, and Audit Ledger (no CEF export). Triage, Threat Intel, Launchers, Quarantine, and RBAC Matrix are hidden."
    :roles="['SocViewer']"
  />
  <ScreenshotFigure
    src="/screenshots/10-role-soc-analyst.png"
    alt="SocAnalyst triage and CTI workspace"
    title="10 · SocAnalyst (9 Permissions · Triage & CTI)"
    caption="Unlocks Live Threat Intel, Phishing & IoC Triage, Artefact Triage, Guided Demo, Export CEF, and Sentinel Write-Back—while keeping Detonation Launch, Quarantine, and RBAC hidden."
    :roles="['SocAnalyst']"
  />
  <ScreenshotFigure
    src="/screenshots/11-role-detonation-operator.png"
    alt="DetonationOperator Kasm launcher and chamber controls"
    title="11 · DetonationOperator (12 Permissions · Sandboxes)"
    caption="Unlocks Kasm CE Profile Launcher Shelf, Custom Launch, Open Chamber, and Burn Life—while keeping the PlatformAdmin Quarantine bar, Quarantine/Release buttons, and RBAC Matrix hidden."
    :roles="['DetonationOperator']"
  />
  <ScreenshotFigure
    src="/screenshots/03-kasm-chambers-and-cases.png"
    alt="PlatformAdmin Workspace Quarantine bar and chambers"
    title="03 · PlatformAdmin (16 Permissions · Quarantine & Governance)"
    caption="Adds the amber Workspace Quarantine & Containment bar ('Quarantine All Running'), single-workspace Quarantine & Release controls, and the Access Control RBAC Matrix."
    :roles="['PlatformAdmin']"
  />
</div>

## 3. Navigation, Guided Demo & Command Palette

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/02-control-plane-overview.png"
    alt="Operations Control Plane Overview"
    title="02 · Operations Control Plane Overview"
    caption="Full-bleed docked sidebar shell, live Audit Chain & Active Lives telemetry, 4-card KPI Strip, Quick Workflows hub, and Interactive Observable Analyser."
    :roles="['PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/05-command-palette.png"
    alt="Global Command Palette Cmd+K"
    title="05 · Global Command Palette (⌘K / Ctrl+K)"
    caption="Keyboard-navigable fuzzy search across RBAC-filtered Navigation sections, Quick Actions (including Kasm profile launches), live Cases, and Detonation Chambers."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/13-guided-demo-walkthrough.png"
    alt="Interactive Guided Demo Walkthrough Banner"
    title="13 · Interactive Guided Demo (3 Steps)"
    caption="Step-by-step walkthrough loading safe sample indicators, running automated triage & enrichment, launching Live Threat Intel Preview, and auditing the trail."
    :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/20-mobile-responsive-view.png"
    alt="Mobile Responsive Control Plane 390x844"
    title="20 · Responsive Mobile Layout (390×844)"
    caption="Zero horizontal overflow across 320px to 1440px+ viewports with stacked KPI cards and mobile-accessible controls."
    :roles="['All Authenticated']"
  />
</div>

## 4. Threat Intelligence, Phishing Triage & Static Malware Analysis

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/14-live-threat-intel-preview.png"
    alt="Interactive Observable Analyser and Live Threat Intel Preview"
    title="14 · Live Threat Intel (Cyberbro Workbench)"
    caption="Quick observable lookup bar, one-click sample chips, aggregated verdict summary strip, History & Fullscreen triggers, and embedded RBAC-gated /cyberbro iframe."
    :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/15-phishing-and-artifact-triage.png"
    alt="Phishing Triage and Static Artefact Analysis results"
    title="15 · Phishing & IoC Triage + Static Artefact Analysis"
    caption="Triage of a pasted link beside a reported email. A reported phishing email: Malicious (95/100), the three strongest reasons in plain words, and the way to the case. The raw result is one click away."
    :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
  />
</div>

## 5. Detonation Chambers & Live Kasm Workspaces CE Sessions

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/16-custom-chamber-launch.png"
    alt="Custom Detonation Chamber Launch Drawer"
    title="16 · Custom Detonation Chamber Launch Drawer"
    caption="Inline form specifying Case Reference, SSRF-validated Target URL, Browser Profile (Firefox, Chromium, TorBrowser), and custom TTL (1–60 minutes)."
    :roles="['DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/07-live-kasm-firefox-workspace.png"
    alt="Live Kasm Workspaces CE Anti-Fingerprint Firefox session"
    title="07 · Live Kasm CE — Anti-Fingerprint Firefox (KasmVNC)"
    caption="Live isolated Firefox container streamed via KasmVNC with the KasmVNC Control Panel open (Sound, Fullscreen, Clipboard, Streaming Quality, Delete Session)."
    :roles="['DetonationOperator', 'PlatformAdmin']"
  />
  <ScreenshotFigure
    src="/screenshots/08-live-kasm-brave-threat-intel.png"
    alt="Live Kasm Workspaces CE Isolated Brave Chromium workspace"
    title="08 · Live Kasm CE — Isolated Brave/Chromium (CISA KEV)"
    caption="Live isolated Brave/Chromium browser workspace streaming CISA Known Exploited Vulnerabilities with zero corporate endpoint exposure."
    :roles="['DetonationOperator', 'PlatformAdmin']"
  />
</div>

## 6. Investigation Cases & 4-Tab Case Inspector Drawer

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/17-investigation-cases-queue.png"
    alt="Investigation Cases faceted queue"
    title="17 · Investigation Cases Faceted Queue"
    caption="Search, filters for status, assignee and verdict, and the cases with the highest risk first. Four people have reported the same email, and each row says so."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/04-case-inspector-drawer.png"
    alt="Case Inspector Drawer Overview tab"
    title="04 · Case Inspector Drawer — Overview"
    caption="The verdict stays above the tabs. Below it: take the case, why it is malicious in plain words, and what was not checked."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/18-case-inspector-evidence-tab.png"
    alt="Case Inspector Drawer Evidence & Sandboxes tab"
    title="18 · Case Inspector Drawer — Evidence & Sandboxes"
    caption="A reported email: why it is malicious, who it claims to be from, and the attached script as evidence of its own."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/22-close-reports-together.png"
    alt="Close form with the choice to close two other reports of the same email"
    title="22 · One Finding for All Reports of the Same Email"
    caption="In a campaign, many people report the same email. One finding closes all reports on which nobody has worked. One is left out, because its reporter has written something with it."
    :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
  />
</div>

## 7. Audit Ledger, Compliance & RBAC Governance

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/screenshots/06-audit-and-rbac.png"
    alt="Expandable SHA-256 Hash-Chained Audit Ledger"
    title="06 · Expandable Hash-Chained Audit Ledger"
    caption="Click any audit row to reveal Auth Method, Source IP, Entry ID, Previous Hash, full SHA-256 Entry Hash, and Event Metadata JSON; click Verify Chain or Export CEF."
    :roles="['All Authenticated']"
  />
  <ScreenshotFigure
    src="/screenshots/19-rbac-governance-matrix.png"
    alt="PlatformAdmin Enterprise RBAC and Entra ID Mapping Matrix"
    title="19 · Enterprise RBAC & Entra ID Mapping Matrix"
    caption="PlatformAdmin-only live governance matrix showing RequireMappedRole: true (fail-closed), DefaultRole, AppRolePrefix, Mapped Groups, live search filter, and all 5 role definitions."
    :roles="['PlatformAdmin']"
  />
</div>

## 8. Architecture & Threat Model Diagrams

<div class="nl-gallery-grid">
  <ScreenshotFigure
    src="/diagrams/azure-hosting-architecture.png"
    alt="NineLives Enterprise Microsoft Azure Hosting Architecture Diagram"
    title="Enterprise Microsoft Azure Hosting Architecture (TB-1 to TB-6)"
    caption="Reference Azure architecture spanning Entra ID, Front Door/App Gateway WAF, Container Apps/AKS (.NET 11 Native AOT), Private Link Key Vault, Isolated Kasm Detonation Subnet, and Microsoft Sentinel."
  />
  <ScreenshotFigure
    src="/diagrams/threat-model-dfd.png"
    alt="NineLives STRIDE Threat Model Data Flow Diagram"
    title="STRIDE Threat Model & Data Flow Diagram (DF-01 to DF-12)"
    caption="Complete Data Flow Diagram illustrating all 6 Trust Boundaries (TB-1 to TB-6), 12 data flows, and verified threat-model hardening controls (TM-01 to TM-07)."
  />
</div>

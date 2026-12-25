# Interactive Guided Demo Walkthrough

<RoleBadges
  :roles="['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['cases:create', 'enrich:cyberbro']"
/>

NineLives ships with a built-in **3-step Interactive Guided Demo** (`#demoBanner`) designed for analyst onboarding, stakeholder demonstrations, and smoke-testing a newly deployed environment using completely safe, synthetic threat indicators.

<ScreenshotFigure
  src="/screenshots/13-guided-demo-walkthrough.png"
  alt="NineLives Interactive Guided Demo 3-step banner"
  title="Interactive Guided Demo Banner — 3-Step Analyst Walkthrough"
  caption="Clicking 'Run Guided Demo' in the workspace header (or via the ⌘K Command Palette) reveals the guided walkthrough progress tracker with one-click step execution and a direct jump to the Live Threat Intel Preview."
  :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
/>

## How to Launch the Guided Demo

- Click **Run Guided Demo** (`#startDemoBtn`) in the top-right workspace header, **or**
- Open **`⌘K`** → select **`Run Guided Demo Walkthrough`**.

*(This button is automatically hidden for `SocViewer` because Step 1 creates a case or submits an enrichment lookup.)*

## Step-by-Step Walkthrough

### Step 1 of 3 — Load & Triage Sample IoCs
Click **`Run Step 1: Load & Triage Sample`** (`#demoNextBtn`):
- If your role holds `cases:create`, NineLives populates the **Phishing & IoC Triage** form with safe demonstration values:
  - **Case Title**: `Demo: Suspected Credential Phishing Alert`
  - **Raw Threat Text**: `Observed indicator hxxps://login-microsoft-verify[.]xyz/oauth?session=demo from 1.1.1.1 referencing CVE-2026-1337`
  - **Inspect URL**: unchecked (avoiding external HTTP requests to a synthetic domain)
  - **Threat Intel Enrichment**: checked
  - **Launch Detonation Chamber**: unchecked
- Automatically submits `POST /api/v1/cases`, renders the **Verdict Summary Card** and copyable JSON telemetry, appends the new case to **Investigation Cases**, and advances the tracker to Step 2.
- *(If a role only holds `enrich:cyberbro` without `cases:create`, Step 1 submits `1.1.1.1` to the Quick Observable Analyser instead.)*

### Step 2 of 3 — Launch Live Threat Intel Preview
Click **`Run Step 2: Open Live Preview`**:
- Loads the resulting Cyberbro analysis report (`/results/{analysisId}` when an analysis ID was returned, or `/cyberbro` root) directly inside the embedded **Live Threat Intel** iframe (`#cyberbroFrame`).
- Smoothly scrolls to `#cyberbroCard`. Opening the start page `/cyberbro` logs `cyberbro.live_ui.open` in the audit ledger; opening a report does not.
- Advances the tracker to Step 3.

### Step 3 of 3 — Review Case & Audit Trail
Click **`Jump to Audit Log`**:
- Scrolls directly to the **Audit Ledger** (`#auditCard`) so you can verify that `case.create` was appended and cryptographically SHA-256 hash-chained. The lookup of the new case is part of that entry.

## Additional Demo Controls

- **Jump Straight to Live Preview (`#demoOpenLiveBtn`)**: Skips Step 1 and immediately opens `/cyberbro` (or the latest analysis report) inside the embedded preview frame.
- **Close Demo (`#closeDemoBtn`)**: Hides the walkthrough banner at any time without removing any created demo cases or audit entries.

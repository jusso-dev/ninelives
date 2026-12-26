# Guided tour

<RoleBadges
  :roles="['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['cases:create', 'enrich:cyberbro']"
/>

The tour shows a new colleague, or whoever has just installed NineLives, how a case is made. It uses harmless sample indicators. Its case and its entries in the ledger are real and stay.

<ScreenshotFigure
  src="/screenshots/13-guided-demo-walkthrough.png"
  alt="The banner of the guided tour above the overview"
  title="Guided tour"
  caption="The banner stays on top while the tour leads through the workspaces."
  :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
/>

Click your address at the top right, then **Guided Tour**. The command palette (`⌘K`) has it, too. A `SocViewer` does not, because the first step creates a case.

1. **Create Sample Case** fills in the form **Link or text** and creates the case "Demo: Suspected Credential Phishing Alert". The sample link is not opened. With `enrich:cyberbro` but without `cases:create`, the step looks up `1.1.1.1` instead.
2. **Open Threat Intelligence** opens the report of these indicators in the analyser. The ledger records `cyberbro.live_ui.open` when somebody opens its start page.
3. **Open Audit Ledger** leads to the entry `case.create`.

**Close Tour** hides the banner and deletes nothing.

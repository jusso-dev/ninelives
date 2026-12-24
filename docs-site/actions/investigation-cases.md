# Investigation Cases Queue & Tabbed Case Inspector Drawer

<RoleBadges
  :roles="['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['cases:read', 'enrich:cyberbro', 'sentinel:writeback']"
  label="View (All Roles) · Pivot/Write-Back (Analyst+):"
/>

The **Investigation Cases** deck (`#casesCard`) and its 5-tab slide-over **Case Inspector Drawer** (`#caseDetailDrawer`) provide a unified incident workbench modeled after Microsoft Sentinel / Defender XDR, CrowdStrike Falcon, and ServiceNow Next Experience.

<ScreenshotFigure
  src="/screenshots/17-investigation-cases-queue.png"
  alt="Investigation Cases faceted queue with verdict pills, visual risk score meters, and Inspect buttons"
  title="Investigation Cases Queue — Search, Verdict Facet Pills & Inline Risk Meters"
  caption="Shows both manual cases, SampleUpload static artefact cases, and Microsoft Sentinel Logic App ingested cases with live CrowdStrike-style verdict facet counts, 0–100 visual risk meters, IoC counts, UTC timestamps, and one-click Inspect."
  :roles="['All Authenticated']"
/>

## Filtering & Navigating the Incident Queue (`#casesCard`)

| Control | Element ID | Functionality |
| :--- | :--- | :--- |
| **Full-Text Search** | `#caseFilter` | Instant client-side filter across `Case ID`, `Title`, `Source` (`Manual`, `SampleUpload`, `MicrosoftSentinel`), `Verdict`, and `CreatedBy`. |
| **Verdict Dropdown** | `#caseVerdictFilter` | Filter by `All verdicts`, `Malicious`, `Suspicious`, `Benign`, or `Unknown`. Synchronised automatically with the facet pills below. |
| **Verdict Facet Pills** | `#caseFacetBar` | One-click inline CrowdStrike-style chips (`All`, `Malicious`, `Suspicious`, `Benign`, `Unknown`) displaying live case counts (`#facetAllCount`, etc.). |
| **Refresh** | `#refreshCasesBtn` | Reloads up to 50 latest cases from `GET /api/v1/cases?limit=50`. |
| **Row Click / Inspect Button** | `[data-testid="inspect-case-btn"]` | Clicking anywhere on a case row—or clicking **Inspect**—opens the slide-over **Case Inspector Drawer** and fetches the latest full dossier via `GET /api/v1/cases/{caseId}`. |

### Table Columns Explained
- **Case ID**: Unique monospace identifier (e.g., `CASE-20261218-93BAB8C9`).
- **Title**: Case headline from manual intake, artefact filename, or Sentinel Incident title.
- **Source**: Origin (`Manual`, `SampleUpload`, or `MicrosoftSentinel`).
- **Verdict**: Colour-coded semantic pill (`Malicious` red, `Suspicious` amber, `Benign` green, `Unknown` neutral).
- **Risk Score**: Inline progress meter (`0/100` to `100/100`: red ≥ 70, amber ≥ 35, neutral < 35).
- **IoCs**: Total count of extracted and carved indicators attached to the case.
- **Created (UTC)**: Formatted UTC timestamp with full ISO-8601 tooltip on hover.

## The 4-Tab Slide-Over Case Inspector Drawer (`#caseDetailDrawer`)

The address bar shows a link to the open case (`/cases/{caseId}`), which you can share with anyone who can read cases. Sentinel comments use the same link, and it still opens the case if you have to sign in first.

Press **`Escape`**, click **Close** (`#caseDrawerCloseBtn`), or click the backdrop at any time to dismiss the drawer.

### Tab 1: `Overview`
Displays structured case metadata, contextual action buttons, and the extracted indicator list:
- **Metadata Grid**: Verdict badge, Risk Score meter, Severity & Status, Created By, Created (UTC), Updated (UTC), and (for Sentinel-originated cases) **Sentinel Incident ID & Incident Number**.
- **Contextual Action Bar**:
  - **Copy Case JSON** *(all roles)*: Copies the complete pretty-printed JSON dossier to clipboard.
  - **Open Live Threat Intel Report** *(requires `enrich:cyberbro` + existing Cyberbro report)*: Closes the drawer, loads `/results/{analysisId}` in the embedded Live Threat Intel frame, and scrolls to `#cyberbroCard`.
  - **Write Back to Sentinel** *(requires `sentinel:writeback` + `sentinelIncidentId`)*: Invokes `POST /api/v1/sentinel/cases/{caseId}/writeback` to post a sanitised Markdown summary comment to the Microsoft Sentinel Incident and upload confirmed STIX 2.1 Threat Intelligence indicators, then refreshes the audit ledger (`sentinel.writeback`).

<ScreenshotFigure
  src="/screenshots/04-case-inspector-drawer.png"
  alt="Tabbed Case Inspector Drawer showing Overview tab and extracted defanged indicators"
  title="Case Inspector Drawer — Overview Tab & Extracted Defanged Indicators"
  caption="Slide-over ServiceNow/Sentinel-style inspector showing Verdict (Malicious), Risk Score (95/100), Severity/Status, Copy Case JSON, and defanged indicators with one-click Copy and Enrich pivot actions."
  :roles="['All Authenticated']"
/>

### Tab 2: `Indicators (N)`
Dedicated focused view of every extracted and carved indicator (`Url`, `Domain`, `IpAddress`, `Sha256`, `Sha1`, `Md5`, `Email`, `Cve`), displayed in safe **defanged** form (`203[.]0[.]113[.]77`, `hxxp://evil-c2[.]example/stage2`):
- **Copy**: Copies the defanged indicator safely to your clipboard.
- **Enrich** *(requires `enrich:cyberbro`)*: Closes the drawer, injects the indicator into the Live Threat Intel bar, scrolls to `#cyberbroCard`, and runs enrichment immediately.

### Tab 3: `Evidence & Sandboxes (N)`
Aggregates all forensic evidence linked to the case in three structured sub-sections:
1. **URL & Phishing Inspections**: Original URL, Final URL (or SSRF `BlockedReason`), HTTP Status, TLS Issuer, and every itemized phishing finding.
2. **Static Artifact Analyses**: Filename, Detected File Type & Size, full SHA-256 hash, Shannon Entropy (flagged `(High)` when `>= 7.2`), and every matched YARA-style rule (`[NL-YARA-001] PowerShell_Encoded_Or_DownloadCradle (High): ...`).
3. **Linked Detonation Chambers**: Every Kasm CE or legacy Neko chamber provisioned for the case, showing live Status badge (`Running`, `Quarantined`, `Burned`), Chamber ID, and Browser Profile.

<ScreenshotFigure
  src="/screenshots/18-case-inspector-evidence-tab.png"
  alt="Case Inspector Drawer Evidence & Sandboxes tab showing YARA rule matches and linked chambers"
  title="Case Inspector Drawer — Evidence & Sandboxes Tab"
  caption="Surfaces full static artefact analysis telemetry (SHA-256, Shannon entropy, matched NL-YARA-001/006/008/010 rules) alongside linked Running and Quarantined Kasm CE detonation chambers."
  :roles="['All Authenticated']"
/>

### Tab 4: `Exposure & Response`
Shows which devices and users met the case's indicators, existing Defender blocks, and, for `PlatformAdmin`, the form to block indicators tenant-wide. See [Microsoft Defender XDR Response](/integrations/defender).

### Tab 5: `Raw JSON`
Renders the complete, unmodified `InvestigationCase` JSON record returned by `GET /api/v1/cases/{caseId}` in a scrollable monospace viewer for debugging, ticketing, or SIEM ingestion.

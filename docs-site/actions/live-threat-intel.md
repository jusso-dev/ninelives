# Live Threat Intel (Cyberbro Observable Analyser)

<RoleBadges
  :roles="['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['enrich:cyberbro']"
/>

NineLives runs **`ghcr.io/stanfrbd/cyberbro`** strictly on an isolated internal Docker bridge network (`ninelives_cti_egress_net`, `10.219.4.0/28`) with **zero host ports exposed**—completely neutralising Cyberbro's lack of native authentication (`TM-02`). Authorized analysts interact with Cyberbro both programmatically via `POST /api/v1/enrich/cyberbro` and interactively via NineLives' RBAC-gated reverse proxy (`/cyberbro`).

<ScreenshotFigure
  src="/screenshots/14-live-threat-intel-preview.png"
  alt="NineLives Interactive Observable Analyser with quick lookup, sample chips, verdict summary, and embedded live preview"
  title="Interactive Observable Analyser — Quick Lookup, Sample Chips & Embedded Live Preview"
  caption="Paste any raw text containing IPs, domains, URLs, SHA-256 hashes, or CVEs (or click a quick sample chip), submit 'Analyse & Preview', view the aggregated verdict strip, and interact with the authenticated Cyberbro workbench directly inside the portal."
  :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
/>

## Toolbar Controls (`#cyberbroCard`)

| Control | Element ID | Action |
| :--- | :--- | :--- |
| **Load Live Preview** | `#cyberbroLiveBtn` | Loads `/cyberbro` directly inside the embedded `#cyberbroFrame` iframe and records `cyberbro.live_ui.open` in the audit ledger. |
| **History** | `#cyberbroHistoryBtn` | Navigates the embedded iframe to `/history` to browse past Cyberbro analyses. |
| **Open Fullscreen** | `#cyberbroFullscreenBtn` | Opens `/cyberbro` in a full-size browser tab (`target="_blank" rel="noopener"`), still authenticated via your NineLives session cookie. |
| **Quick Observable Input** | `#quickIntelInput` | Accepts raw text, defanged URLs, IPs, domains, file hashes, or CVEs. |
| **Analyse & Preview** | `#quickIntelSubmitBtn` | Calls `POST /api/v1/enrich/cyberbro`, renders the summary verdict strip (`#quickIntelSummary`), and automatically opens the live analysis report (`/results/{analysisId}`) in the embedded frame. |

## One-Click Sample Observable Chips

Below the lookup bar, four preset chips (`[data-sample-ioc]`) immediately populate `#quickIntelInput` and focus it for rapid testing:
- `1.1.1.1` (Public IPv4)
- `8.8.8.8` (Public IPv4)
- `hxxps://example[.]com/oauth` (Defanged URL — automatically refanged by NineLives `IocExtractor`)
- `CVE-2026-1337` (Vulnerability identifier)

## Default CTI Enrichment Engines

Configured under `Cyberbro:DefaultEngines` (customisable per deployment or per API request via `engines`):

| Engine Key | Intelligence Source |
| :--- | :--- |
| `reverse_dns` | PTR / Reverse DNS resolution |
| `rdap_whois` | RDAP & WHOIS domain/ASN ownership |
| `ipquery` | IP geolocation, ASN, proxy/VPN/Tor flags |
| `threatfox` | abuse.ch ThreatFox IOC database |
| `urlhaus` | abuse.ch URLhaus malicious URL database |
| `virustotal` | VirusTotal multi-AV & URL reputation |
| `abuseipdb` | AbuseIPDB IP abuse confidence scoring |
| `google_safe_browsing` | Google Safe Browsing phishing/malware list |
| `mde` | Microsoft Defender for Endpoint threat intelligence |

## Verdict Calculation & Summary Strip

After `POST /api/v1/enrich/cyberbro` completes, the portal renders `#quickIntelSummary`:
- **`Malicious`**: `maliciousEngineCount > 0`
- **`Suspicious`**: `suspiciousEngineCount > 0`
- **`Benign`**: `completed === true` with zero malicious/suspicious hits
- **`Unknown`**: Sidecar disabled / dry-run or incomplete

The summary strip displays the verdict pill, total submitted IoC count, malicious/suspicious engine counts, and a quick button to **Open Report in Live Preview**.

## Pivoting From Investigation Cases

Every extracted indicator inside the **[Case Inspector Drawer](/actions/investigation-cases)** includes an **Enrich** button (for roles holding `enrich:cyberbro`). Clicking **Enrich**:
1. Closes the drawer.
2. Populates `#quickIntelInput` with that indicator.
3. Scrolls to `#cyberbroCard` and automatically submits the lookup.

## RBAC-Gated Live Proxy Routes & Security Controls

NineLives proxies only an explicit allowlist of Cyberbro routes—all requiring `enrich:cyberbro` (`401` if unauthenticated, `403` for `SocViewer`):
- `GET /cyberbro` (audited via `cyberbro.live_ui.open`)
- `POST /analyze`
- `GET /results/{analysisId}`, `GET /graph/{analysisId}`, `GET /export/{analysisId}`
- `GET /history`, `GET /stats`, `GET /about`, `GET /static/{**assetPath}`
- `GET /api/is_analysis_complete/{analysisId}`, `GET /api/results/{analysisId}`

Security safeguards enforced by `ProxyToCyberbroAsync`:
- Path traversal sequences (`..`, `\`) are rejected with `400 Bad Request`.
- Absolute internal upstream redirects (`Location` headers pointing to `http://cyberbro:5000/...`) are rewritten to safe relative paths.
- When `Cyberbro:Enabled=false` (e.g., offline CI/test environments), `/cyberbro` serves a clean dry-run placeholder page instead of failing with `502`.
- Upstream errors are sanitised via `Redactor.Sanitize(...)` so internal credentials or host details never leak.

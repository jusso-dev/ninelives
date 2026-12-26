# Live Threat Intel (Cyberbro Observable Analyser)

<RoleBadges
  :roles="['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['enrich:cyberbro']"
/>

NineLives runs **`ghcr.io/stanfrbd/cyberbro`** strictly on an isolated internal Docker bridge network (`ninelives_internal_net`; its only way out is the egress proxy, over `ninelives_cti_egress_net`) with **zero host ports exposed**—completely neutralising Cyberbro's lack of native authentication (`TM-02`). Authorized analysts interact with Cyberbro both programmatically via `POST /api/v1/enrich/cyberbro` and interactively via NineLives' RBAC-gated reverse proxy (`/cyberbro`).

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
| `virustotal` | VirusTotal multi-AV & URL reputation |
| `abuseipdb` | AbuseIPDB IP abuse confidence scoring |
| `google_safe_browsing` | Google Safe Browsing phishing/malware list |
| `mde` | Microsoft Defender for Endpoint threat intelligence |

NineLives sends only the indicators it finds in the text, never the text itself, and at most 50 per lookup. The strip says how many were left out or got no answer. Links and names inside your network, such as `http://intranet/` or `files.local`, are never sent, email addresses are not either, and a link is sent without the part from the first `?` or `#` on, which often names the recipient. A result that rests on the shorter link says so, and never makes the link Benign.

## Verdict Calculation & Summary Strip

After `POST /api/v1/enrich/cyberbro` completes, the portal renders `#quickIntelSummary`:
- **`Malicious`**: at least one engine calls an indicator malicious.
- **`Suspicious`**: at least one engine calls an indicator suspicious.
- **`Benign`**: no hits, and at least one engine that rates indicators found nothing against them.
- **`Unknown`**: nobody gave an opinion. Ownership and DNS lookups are not an all-clear.

Each engine is read by its own meaning:

| Engine | Malicious | Suspicious |
| :--- | :--- | :--- |
| `virustotal` | 3 or more vendors | 1 or 2 vendors |
| `abuseipdb` | Confidence of 75% or more | 25% to 74% |
| `threatfox` | Listed | - |
| `google_safe_browsing` | Threat found | - |
| `mde` | Determination `Malware` | `Pua` |
| `ipquery` | - | Tor, proxy, or a risk score of 75 or more |

The number of AbuseIPDB reports does not count, because public resolvers have hundreds of them and a confidence of 0%. A ThreatFox entry for a shared platform such as GitHub does not count either, because Cyberbro looks up the host of a link and not the page. `phishtank`, `crowdstrike`, `misp`, `opencti`, `alienvault`, `criminalip`, `rl_analyze` and `bad_asn` have rules too, for deployments that add them to `Cyberbro:DefaultEngines`.

The summary strip displays the verdict pill, the number of indicators, how many engines found something, and a quick button to **Open Report in Live Preview**. It also names the engines that gave **no answer**. An engine without an API key never answers, so check `CYBERBRO_*_API_KEY` in `.env` when the same names keep appearing.

## Lookups From Investigation Cases

Every indicator that engines can look up has an **Enrich** button in the **[Case Inspector Drawer](/actions/investigation-cases)**. It needs `enrich:cyberbro` and `cases:update`. The answers appear next to the indicator, stay with the case, and count towards its verdict. A lookup in the Live Threat Intel bar is not saved with any case.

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
- Pages run only the script that Cyberbro's server rendered. Script that arrives through an indicator or an engine's answer is blocked by the Content Security Policy.
- When `Cyberbro:Enabled=false` (e.g., offline CI/test environments), `/cyberbro` serves a clean dry-run placeholder page instead of failing with `502`.
- Upstream errors are sanitised via `Redactor.Sanitize(...)` so internal credentials or host details never leak.

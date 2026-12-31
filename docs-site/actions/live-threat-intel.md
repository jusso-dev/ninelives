# Threat intelligence

<RoleBadges
  :roles="['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['enrich:cyberbro']"
/>

Has anybody seen this address, domain, link or hash before? **Threat intelligence** asks several services at once through [Cyberbro](https://github.com/stanfrbd/cyberbro), which runs next to NineLives. Nobody can reach it directly, because it has no sign-in of its own.

<ScreenshotFigure
  src="/screenshots/14-live-threat-intel-preview.png"
  alt="A lookup with its verdict and the full report below"
  title="Threat intelligence"
  caption="The verdict first, and the full report of Cyberbro below it. The link and the answers are an example."
  :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
/>

## Look something up

Enter one or more indicators, or a text that contains them, and choose **Look Up**. The result has a verdict and the report of each service.

- **History** shows what was looked up before, and **New Tab** opens Cyberbro itself.
- In a case, **Enrich** next to an indicator adds the answers to the case and to its verdict.
- When you create a case or upload a file, NineLives asks by itself unless you switch it off.

## Whom it asks

`Cyberbro:DefaultEngines` has the list, and a request to the API can name others in `engines`:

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

## What the verdict means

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

The result also names the services that gave **no answer**. One without an API key never answers, so check `CYBERBRO_*_API_KEY` in `.env` when the same names keep appearing.

## In a case

**Enrich** next to an indicator needs `enrich:cyberbro` and `cases:update`. The answers appear next to the indicator, stay with the case, and count towards its verdict. A lookup under **Threat intelligence** is not saved with any case.

## How Cyberbro is protected

Cyberbro has no sign-in, and its pages show text that comes from elsewhere. So it has no port of its own, its only way out is the egress proxy, and NineLives stands in front of it:

- Only a few of its pages can be reached, and only with `enrich:cyberbro`. Opening `/cyberbro` is recorded in the ledger as `cyberbro.live_ui.open`, submitting observables via `POST /analyze` as `cyberbro.live_ui.analyze` (with the first 50 defanged indicators), and exporting or downloading results via `GET /export/{analysisId}` or `GET /api/results/{analysisId}` as `cyberbro.live_ui.export`.
- Only the scripts of Cyberbro itself run on its pages. One that arrives through an indicator or the answer of a service is blocked.
- Addresses that lead out of its folder are refused, and errors do not name internal hosts.
- **Resilience against broken or dishonest responses:** NineLives rejects results for observables it did not request (so another sample's verdict can never be injected into a case), resolves duplicate conflicting engine answers to the strongest verdict (`Malicious` over `Suspicious` over `Benign`), caps result responses at **4 MiB** (64 KiB on status/submit calls) to prevent memory exhaustion, and never lets a `"Benign"` Cyberbro answer downgrade static email/file or phishing-inspection detections.

The [threat model](/architecture/threat-model) has the details under `TM-02` and `TM-27`.

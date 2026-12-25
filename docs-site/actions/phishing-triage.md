# Phishing & IoC Triage

<RoleBadges
  :roles="['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['cases:create', 'inspect:url', 'enrich:cyberbro', 'chambers:launch']"
/>

The **Phishing & IoC Triage** workbench (`#triageCard`) is the primary manual incident intake workflow. In a single form submission, analysts create a persisted `InvestigationCase`, automatically extract and defang all embedded IoCs, execute SSRF-guarded URL/TLS pre-flight inspection, enrich indicators via Cyberbro, and (for `DetonationOperator`/`PlatformAdmin`) launch a linked disposable browser chamber.

<ScreenshotFigure
  src="/screenshots/15-phishing-and-artifact-triage.png"
  alt="Phishing & IoC Triage and Static Artefact Triage side-by-side results in NineLives"
  title="Phishing & IoC Triage (Left) + Static Artefact Analysis (Right)"
  caption="Completed intake showing extracted IoC count, visual verdict & risk meter summary card, the strongest reasons, the 'Open Case' button, and a copyable JSON telemetry panel."
  :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
/>

## Form Fields & Options (`#caseForm`)

| Field | Element ID | Required | Description |
| :--- | :--- | :---: | :--- |
| **Case Title** | `#caseTitle` | Yes | Short descriptive incident title (e.g., `Credential Harvest Lure — Finance Portal`). |
| **Target URL** | `#targetUrl` | No | Suspicious URL to inspect (SSRF-guarded) and/or pre-load in a detonation chamber. A defanged one, such as `hxxps://example[.]com`, can be pasted as it is. |
| **Raw Threat Text / Defanged IoCs / Email Headers** | `#rawInput` | No | Free-form email body, headers, chat alert, or logs containing URLs (`hxxps://...`), defanged domains (`example[.]com`), IPs (`198[.]51[.]100[.]42`), MD5/SHA-1/SHA-256 hashes, email addresses, or CVE IDs. |
| **Inspect URL** | `#runPhishing` | Default: On | Inspects the `Target URL` and the links found in `Raw Input`, up to 10 together. |
| **Threat Intel Enrichment** | `#runCyberbro` | Default: On | Submits extracted IoCs to the internal Cyberbro CTI sidecar. |
| **Launch Detonation Chamber** | `#launchNeko` | Default: Off | **Visible only to roles with `chambers:launch` (`DetonationOperator`, `SoarAutomation`, `PlatformAdmin`).** Provisions a disposable browser sandbox attached to the new case. |
| **Browser Profile** | `#browserProfile` | Default: `Firefox` | Choose `Firefox`, `Chromium`, or `TorBrowser` when launching a chamber. |
| **TTL (min)** | `#chamberTtl` | Default: `15` | Sandbox lifetime between `1` and `60` minutes before automatic reaping. |

::: info Role-Gated Permission Escalation Check
Submitting `POST /api/v1/cases` with `launchDetonationChamber: false` requires **`cases:create`**. Submitting with `launchDetonationChamber: true` enforces **`chambers:launch`** server-side—so even a crafted API call from a `SocAnalyst` is rejected with `403 Forbidden`.
:::

## Automatic IoC Extraction & Defanging (`IocExtractor`)

NineLives automatically parses `Raw Input` and `Target URL`, refanging the notations of analysts and tools (`hxxp://`, `h**p://`, `[://]`, `[.]`, `(dot)`, ` DOT ` in an address, `[@]`, `(at)`, `*.example.com`), unwrapping links rewritten by Microsoft Safe Links, Proofpoint and Barracuda, and storing **both** the raw value and a safe defanged representation for display and Sentinel write-back across **8 IoC types**:

- `Url` (`hxxps://example[.]com/login`)
- `Domain` (`example[.]com`)
- `IpAddress` (`198[.]51[.]100[.]42`)
- `Sha256`, `Sha1`, `Md5`
- `Email` (`attacker[@]example[.]com`)
- `Cve` (`CVE-2026-1337`)

Mail and chat programs also make a link out of `www.example.com` and `example.com/page`. In an email and in the text of a case, NineLives reads both as `https://…`.

A name such as `invoice.zip` could be a file or a site. It only counts as a `Domain` in an address or when a dot is in brackets. Addresses that every computer has, such as `127.0.0.1`, are left out. An address that is a part of another one, such as `?url=https%3A%2F%2F…`, is an indicator of its own. So is the one behind a link that Google, Bing, Facebook, LinkedIn or YouTube passes on.

## SSRF-Guarded Pre-Flight Phishing Inspection (`PhishingInspector` & `SsrfGuard`)

When **Inspect URL** is enabled (or when calling `POST /api/v1/inspect/url` standalone), NineLives inspects the URL **without** rendering it in a browser:

1. **Strict SSRF Guard (`T-11`)**:
   - Permits only `http://` and `https://` schemes.
   - Resolves DNS **before** connecting and blocks RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), cloud metadata IMDS (`169.254.169.254`), link-local, CGNAT/Tailnet (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and multicast ranges.
   - **Re-validates every HTTP 3xx redirect hop** against `SsrfGuard` to defeat open-redirect / DNS-rebinding SSRF attacks.
   - A host that no longer resolves is reported as such and is not treated as an attack on your network. Phishing domains are often taken down within hours.
   - **A link to an address inside a network is Unknown.** Emails and shortcuts in an organisation lead to its own servers every day. This concerns private addresses, names such as `intranet` or `files.local`, and hosts of your `Defender__ProtectedDomains`. NineLives does not open them.
   - A redirect into a private network, and a link to the service of a cloud that gives out passwords, always count as an attack.
   - Blocked probes return `BlockedReason` and log `phishing.inspect.blocked_ssrf` (`Outcome: Denied`) to the audit ledger (monitored by Sentinel KQL Rule #1). A link to your own network that arrives in an email or an incident is no entry, because it is nobody's attempt.
2. **Telemetry Collected**:
   - Complete redirect chain (`OriginalUrl` → intermediate hops → `FinalUrl`)
   - Resolved public IP addresses
   - HTTP status code
   - X.509 TLS certificate details (`TlsSubject`, `TlsIssuer`, `TlsValidFromUtc`, `TlsValidToUtc`)
   - Punycode / IDN lookalike domain detection (`xn--...`)
   - Structured phishing findings, numeric `RiskScore` (`0–100`), and `Verdict` (`Benign`, `Suspicious`, `Malicious`, `Unknown`)

## Post-Triage Actions

Once **Run Triage** (`#runTriageBtn`) completes:
1. A visual **Verdict Summary Card** (`#triageSummaryCard`) appears showing the Verdict badge, inline Risk Score meter (`0–100`), extracted IoC count, Case ID, the three strongest reasons, and what was not checked.
2. Click **Open Case** to open the **[Case Inspector Drawer](/actions/investigation-cases)** for the new case.
3. Click **Open Report in Live Preview**, when threat intelligence was asked, to jump to the Cyberbro workbench for that analysis.
4. Open **Raw Result (JSON)** and click **Copy JSON** (`#copyTriageJsonBtn`) to copy the complete `InvestigationCase` payload to your clipboard.
5. The **Investigation Cases**, **Detonation Chambers**, **KPI Strip**, and **Audit Ledger** refresh automatically.

## How a URL Is Scored

NineLives judges the address, the certificate and the page itself. It opens the page once, without running scripts, and reads up to 4 MB of it.

A link can also lead to a **file**. NineLives downloads up to 10 MB of it into memory, analyses it like an [uploaded file](/actions/artifact-analysis), and keeps it with the case as evidence with its own verdict and hashes.

::: info When a link is Unknown
A phishing site decides what it sends to whom, so an answer without the page is no all-clear. A link that looks harmless is **Unknown** instead of Benign when the site answered with an error, sent an empty page, broke off, took too long or sent more than is read, when the redirects lead nowhere or are too many, and when the page shows next to nothing without its scripts. The case lists the reason under **Not Checked** and stays Unknown itself unless something else in it is suspicious. Open such a link in a detonation chamber: **Open Isolated** next to the link in the case fills in the form.
:::

| Signal | Points |
| :--- | ---: |
| The page asks for a password and copies Microsoft's sign-in page | +60 |
| The page copies a command and tells the visitor to paste it after Win+R, or to prove that they are human (ClickFix) | +60 |
| The page copies a command and explains Win+R or the address bar of the File Explorer. When it only tells to paste the command into a terminal, as instructions for software do, the result is Unknown instead. | +30 |
| The page has the code of Microsoft's sign-in page on a site that is not Microsoft's, as kits such as Evilginx show it. They pass the real page on and steal the session, so a second factor does not help. Not on the domains in `Defender__ProtectedDomains`, because Microsoft lets an organisation have its page there. | +60 |
| The page gives its address as that of a known site or of your organisation where people sign in, but is on another one | +50 |
| The page asks for a password, and its title names a brand that does not own the site together with words such as "log in" | +50 |
| The page asks for a password right below the address of another sign-in page, as in a browser window that is only drawn (browser in the browser) | +50 |
| A short page gives a code, or tells to enter one, and leads to a page where codes sign in another device | +50 |
| The page asks for a password and has a script that sends messages to a Telegram or Discord chat | +40 |
| The page hides its password form in encoded text (Base64, escapes, numbers, pieces or backwards) | +30 |
| The page sends the password to another site, or by email. Another site at the same hoster, such as `onrender.com`, makes the result Unknown instead, because it is often the other half of the same application. | +25 |
| The page asks for a password and its title only mentions such a brand | +20 |
| The host imitates a brand with look-alike characters, such as `micr0soft`, `rnicrosoft` or a Cyrillic `а` | +45 |
| A redirect leads into a private network, or the link to the service of a cloud that gives out passwords | +40 |
| The link asks to give an application access to emails or files at Microsoft or Google. When only a redirect leads there, +15. | +35 |
| The link is a page where a code signs in another device, such as `microsoft.com/devicelogin` | +30 |
| The host uses the name of a brand that does not own it, such as `microsoft-login.sbs` | +30 |
| The host differs from a brand or the name of your organisation in one letter, such as `micosoft.com` and `contosso.com`, or uses the name of your organisation, such as `contoso-login.com` | +20 |
| International characters in the host (punycode) | +25 |
| An IP address instead of a host name | +25 |
| A TLD that phishing campaigns favour, such as `.sbs`, `.top` or `.zip` | +15 |
| Words such as `login` or `verify` in the path, except on the sites of known providers | +15 |
| Plain HTTP, an invalid certificate, or one issued in the last 14 days | +15 |
| Three or more redirects, or a redirect to a domain of somebody else | +15 |
| Many dots or hyphens in the host | +10 |
| The path mentions a brand that does not own the site, or the name of your organisation is in front of the name of another one, such as `contoso.vendor.com` | +10 |

NineLives takes the names of your organisation from [`Defender:ProtectedDomains`](/reference/configuration). Without that list, it only knows the brands that attackers imitate most often.

An HTML **file** is judged in the same way in [Artefact Triage](/actions/artifact-analysis). A file has less reason than a site to ask for a password: when a script in it sends something to another site, that adds 25 points, and when it only has scripts, it is **Unknown**.

60 or more is `Malicious` and 25 or more is `Suspicious`. A site that never answered is `Unknown` rather than `Benign`, because nothing was seen of it.

The requests look like those of an ordinary browser, and cookies are kept for the length of one inspection, because phishing pages hide from scanners. Redirects are followed whether the server sends them or the page contains them (`meta refresh`, or a script on a page that shows next to nothing else). The page behind a redirect does not make up for the one in front of it: the strongest evidence counts. A script redirect on a page that asks for a password is reported and not followed. The request looks like an ordinary browser, because phishing kits show scanners a harmless page. It still comes from your egress address, and some kits only show themselves to certain countries or once per visitor. When a page looks harmless but the email does not, open it in a [detonation chamber](/actions/detonation-chambers).

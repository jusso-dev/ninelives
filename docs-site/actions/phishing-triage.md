# Links and text

<RoleBadges
  :roles="['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['cases:create', 'inspect:url', 'enrich:cyberbro', 'chambers:launch']"
/>

**Link or text** in **Triage** is for everything that is not a file: a link from a chat, an alert that somebody has copied, a list of addresses. NineLives finds the indicators in it, looks at the links, asks threat intelligence, and creates a [case](/actions/investigation-cases). For an email or a file, use [Email or file](/actions/artifact-analysis) next to it.

<ScreenshotFigure
  src="/screenshots/15-phishing-and-artifact-triage.png"
  alt="Triage with the forms for files and for links, and the result of a check"
  title="Triage"
  caption="The result has the verdict, the strongest reasons and what was not checked. Open Case has the rest."
  :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
/>

## Fill in the form

| Field | Meaning |
| :--- | :--- |
| **Case title** | What a colleague should read in the queue. |
| **Link** | The link that matters most. A chamber opens this one. |
| **Text** | Anything with links, addresses, hashes or CVE numbers in it: an alert, a log, a message, headers. |
| **Look up in threat intelligence** | Asks [Cyberbro](/actions/live-threat-intel) about the indicators. |
| **Open the links** | NineLives requests up to 10 links from the server. Their owner can see that somebody has been there. |
| **Open in a chamber** | Starts a [disposable browser](/actions/detonation-chambers) for the case, with **Browser** and **Minutes**. Only for roles with `chambers:launch`. |

Paste links as you have them. NineLives reads `hxxps://example[.]com`, `example(dot)com` and most other ways to make a link harmless, and always shows them in such a form itself.

What you have typed stays in the tab until the case is there, also after a reload. The result says what became of the same link before, if a colleague has confirmed it.

## What counts as an indicator

Links, domains, IP addresses, email addresses, hashes (MD5, SHA-1, SHA-256) and CVE numbers.

- Links that Microsoft Safe Links, Proofpoint, Barracuda, Cisco, Sophos, Trend Micro or Trellix have rewritten are turned back into the original. For Mimecast (`mimecastprotect.com` / `mimecast.com`), NineLives records the Mimecast link itself as an indicator and inspects its `?domain=` parameter during email link mismatch checks (`NL-MAIL-003`) rather than extracting a separate target-domain indicator. The address inside another one, such as `?url=https%3A%2F%2F…`, is an indicator of its own, and so is the one behind a link of Google, Bing, Facebook, LinkedIn or YouTube.
- Mail and chat programs also make a link out of `www.example.com` and `example.com/page`. In an email and in the text of a case, NineLives reads both as `https://…`.
- `invoice.zip` could be a file or a site. It only counts as a domain in an address, or when its dot is in brackets.
- Addresses that every computer has, such as `127.0.0.1`, are left out.

## What NineLives does not open

A link must not lead NineLives into your own network or touch non-web services, whoever has sent it. Before each request, and again after each redirect, it checks both the TCP port and where the hostname resolves, refusing private, local, reserved addresses, and non-web ports.

By default, NineLives only opens standard web ports: **`80`, `443`, `8080`, and `8443`**. Both initial links and redirect hops (for example, a normal `:443` tracker redirecting to `:8444`) are refused if their port is outside that list.

| Link | Result |
| :--- | :--- |
| To an address inside a network, such as `10.1.1.1`, `intranet` or `files.local`, or to your own domains in `Defender__ProtectedDomains` | **Unknown.** Emails in an organisation lead to its own servers every day. |
| A recognized personal one-click action link pattern (exact action path segments such as `/unsubscribe`, `/approve`, `/reset-password`, `/magic-link`, or `/rsvp` with query parameters or an opaque path token, `?action=approve` / `?response=accept`, or a redirect hop leading to one) | **Not opened automatically** for those recognized patterns, reducing the risk of unsubscribing a user, approving a request, burning a password-reset token, or replying to a meeting in their name (this is a URL-pattern heuristic — unrecognized custom action URLs may still be fetched like any other link). URL heuristics still run and `Benign` is lifted to **Unknown** with an explicit **Not Checked** entry (lookalike/malicious hosts still score `Suspicious` or `Malicious`). Sensitive personal query tokens (`token`, `code`, `key`, `sig`, `secret`, `auth`, `otp`, `jwt`, `x-amz-signature`, etc.) are also stripped before publishing indicators to STIX, Sentinel, Defender, firewall block lists, or Defender audit logs (Cyberbro already strips everything from `?` and `#` on). |
| A redirect into a private network, or a link to the service of a cloud that gives out passwords | **Suspicious** (+40 points) and listed under **Not Checked**. Counts as an attack. |
| To a non-standard TCP port on a public host (for example `:8444`, `:3000`, `:22`, `:2375`) — or any redirect from `:80`/`:443` to a non-standard port | **Suspicious** (+40 points, never `Benign` and never auto-closed). Listed under **Not Checked** with the blocked port and safe next steps. Direct links to internal-network hosts (such as `http://10.0.0.1:22/`) remain **Unknown** (`0`) unless a redirect leads there or targets cloud metadata. |
| To a host that no longer exists | Says so. Phishing sites are often gone within hours. |

**How to inspect a blocked non-standard port safely:**
1. Look up the domain or IP in **Threat Intelligence** (`Enrich`) and search **Defender** exposure without opening the port.
2. If the port belongs to a legitimate external web portal your users receive mail from, a [PlatformAdmin](/roles/platform-admin) can add it with `Security__AllowedOutboundWebPorts__0=8444` (see [Operate it](/getting-started/operations#allowing-an-extra-outbound-web-port)). Private/internal IPs, DNS rebinding, and non-web service ports (`22`, `25`, `2375`, `3306`, `6379`, `10250`, etc.) remain strictly blocked even when extra web ports are configured.
3. For a suspicious phishing link on an unapproved port, inspect it in a separate isolated browser outside NineLives — do not assume the email is harmless just because the page was not fetched.

A refused link that somebody has entered is in the audit ledger as `phishing.inspect.blocked_ssrf`, and Sentinel can [alert on it](/integrations/sentinel-soar). One that has arrived in an email or an incident is there only when it counts as an attack. The entry names whoever brought the email in, who has not entered the link.

::: info Misleading email formatting and direction-override characters
Attackers sometimes disguise file names, sender names, subjects, or links using hidden Unicode right-to-left override/isolate characters (such as `U+202E` RLO so `Invoice_\u202efdp.exe` appears as `Invoice_exe.pdf`) or pad subjects to hundreds of characters to push real alerts out of sight. NineLives strips invisible direction characters from case titles, comments, and extracted URLs, truncates overlong subjects in summary findings, and raises **`NL-MAIL-017` (`Email_Uses_Direction_Override`, High, `T1036.002`)** whenever an `.eml` or `.msg` email uses directional override/isolate characters (including HTML numeric entities) so it can never be scored `Benign`.
:::

## How a link is judged

NineLives judges the address, the certificate and the page itself. It opens the page once, without running scripts, and reads up to 4 MB of it.

A link can also lead to a **file**. NineLives downloads up to 10 MB of it into memory, analyses it like an [uploaded file](/actions/artifact-analysis), and keeps it with the case as evidence with its own verdict and hashes.

::: info When a link is Unknown
NineLives goes where a visitor would end up: it follows up to 8 redirects (so ordinary click-tracking newsletters, link shorteners, parcel tracking, and SSO sign-in redirects finish normally), including redirects in a page or a simple script, and opens another site in a frame that fills the page or has next to nothing around it. A phishing site decides what it sends to whom, so an answer without the page is no all-clear. A link that looks harmless is **Unknown** instead of Benign when the site answered with an error, sent an empty page, broke off, took too long or sent more than is read, when the redirects hit the 8-hop limit, loop, are malformed, or error mid-chain, and when the page shows next to nothing without its scripts. The case lists the reason under **Not Checked** — and for unfinished redirect chains (8-hop limit, loop, malformed redirect, or mid-chain timeout/error) also names the next step (**Re-check Links** or **Open in Chamber**) — and stays Unknown itself unless something else in it is suspicious. Open such a link in a detonation chamber: **Open in Chamber** next to the link in the case fills in the form.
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

An HTML **file** is judged in the same way in [Email or file](/actions/artifact-analysis). A file has less reason than a site to ask for a password: when a script in it sends something to another site, that adds 25 points, and when it only has scripts, it is **Unknown**.

60 or more is `Malicious` and 25 or more is `Suspicious`. A site that never answered is `Unknown` rather than `Benign`, because nothing was seen of it.

The requests look like those of an ordinary browser, and cookies are kept for the length of one inspection, because phishing kits show scanners a harmless page. Redirects are followed whether the server sends them or the page contains them (`meta refresh`, or a script on a page that shows next to nothing else). The page behind a redirect does not make up for the one in front of it: the strongest evidence counts. A script redirect on a page that asks for a password is reported and not followed. If a link is checked again on the same case and lands on a different registrable domain than an earlier check, NineLives notes the host switch as possible cloaking or a changing redirect and raises a `Benign` result to `Suspicious`, except for expected benign destinations (same owner, same verified brand, `Defender:ProtectedDomains` pairs, same non-brand vendor across `.com` and national ccTLDs, or a benign direct redirect from a non-hoster, non-impersonating origin to a fixed trusted SSO provider whose callback parameters target the original site or owner, or a fixed trusted sign-in host). Brand lookalikes (`micros0ft.com` ↔ `micros0ft.de`), unowned brand or protected-domain ccTLDs (`docusign.eu` ↔ `docusign.cn`, `contoso.co.uk` ↔ `contoso.de`), cross-tenant hosters, and SSO redirects carrying callback detours to other external domains (`redirect_uri`, `continue`, `returnUrl`, `retURL`, `wreply`, `RelayState`, etc.) are not exempted and still flag `Suspicious`.

The requests still come from your egress address, and some kits only show themselves to certain countries, or once to each visitor. When a page looks harmless but the email does not, open it in a [detonation chamber](/actions/detonation-chambers).

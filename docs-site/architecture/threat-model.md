# Threat model

NineLives reads emails that attackers have written, opens their links, and may act in your tenant. So it treats everything that comes in as hostile, and expects that a chamber can be taken over by the page in it. This page says what can go wrong, what stops it, and what remains. [THREAT_MODEL.md](https://github.com/jusso-dev/ninelives/blob/main/docs/THREAT_MODEL.md) has every detail.

::: warning Nobody outside the project has reviewed this
The project's own reviews have found 41 problems so far, listed as `TM-01` to `TM-41` with what was done and what remains. There was no review or penetration test by an outside party. Have one done before you rely on it for more than reported emails.
:::

## What is worth attacking

| What | Why |
| :--- | :--- |
| The identity in Azure | It can write to Sentinel, block in Defender and, if you allow it, remove emails from every mailbox. |
| The key for sessions | Whoever has it can sign in as anybody, with every role. |
| The API keys, and the address of the Teams workflow | They bring cases in, or write to your channel. |
| Cases and the ledger | They name people and what they did, and are evidence. |
| The network around the browsers | A page that takes over a browser reaches what the browser reaches. |

## What an attacker can try

| They | What stops it | What remains |
| :--- | :--- | :--- |
| **send an email that attacks NineLives itself** | Files are read, never run. Every step has a limit on time, size and memory. The program has no shell and no rights on its server. | A flaw in the reading of files that nobody has found yet |
| **look like a colleague or a known company** | What your mail server has found out about the sender counts, and not what the email says of itself. | A mail server that [writes no result](/actions/artifact-analysis), or a stranger's domain without DMARC, SPF and DKIM. With your own domain in **From**, such an email is Unknown. |
| **write text that acts in the console, a report, Sentinel or Teams** | Text is always shown as text. The console runs only its own scripts. Links are broken wherever others read them. | |
| **have NineLives open an address inside your network** | Names are looked up first and private addresses refused, again after each redirect. | Addresses that are public, but only answer your server |
| **take over a browser in a chamber** | It is on another server, has no data of yours, and is destroyed after minutes. | It reaches [whatever the server of Kasm reaches](/getting-started/operations#what-a-browser-session-can-reach), until you close that. |
| **use the link to somebody else's chamber** | Only people with `chambers:access` get it, and nobody else can read it, not even in the JSON of a case. A quarantine makes it invalid. | Kasm checks only the link. Whoever has it can use it until the session ends. |
| **forge a sign-in** | Only your certificate is accepted, only what it has signed counts, and each sign-in ends in the browser that started it. Without a role, nobody gets in. | Your identity provider: whoever is an administrator there, is one here |
| **make a colleague's browser do something** | Changes need a header that other sites cannot send. | |
| **replay a request of a playbook** | A signature counts once and for five minutes. API keys are compared without leaking them. | After a restart, a signed request can be repeated until its five minutes are over. An API key that got out works until you change it. |
| **choose the address that the ledger names** | Only Caddy, and the proxy in `TRUSTED_PROXY`, are believed. | |
| **change the ledger** | Each entry has the hash of the one before. NineLives checks new entries every five minutes, and all of them every 15. | Whoever can write to the database can compute a new chain. NineLives notices that at the next start, unless they have changed `audit.jsonl` in the same volume as well. Then only the [copy in Sentinel](/actions/audit-and-compliance#what-the-chain-proves-and-what-it-does-not) shows that, and you have to make the alert. |
| **bury a warning under thousands of reports** | Reports of the same email collapse into one row in the queue (**Group identical reports**), in Teams messages, and on the overview, while the reported-email playbook pulls both the oldest waiting and newest unread reports on each run. Colleagues who wrote something or received a differing email stand out as their own rows. | A queue that is too long for your team |
| **get a harmless sender blocked, or real emails removed** | A person decides, with a reason. Your own domains and shared platforms are refused. The [block list for a firewall](/integrations/own-tools#a-list-for-the-firewall) takes no decision of a script. | A wrong decision, which can be taken back. Everybody with `cases:update` can put a site on the block list, so their accounts need a second factor. |

## Before you go live

- [ ] **Roles:** nobody gets in without one (`SAML2_REQUIRE_MAPPED_ROLE=true`, the default in Compose). Few people are `PlatformAdmin`, and only for a limited time if your identity provider can do that.
- [ ] **Conditional access:** the application in Entra ID asks for a second factor.
- [ ] **Network of Kasm:** closed to your own networks, and you have tried it from a chamber.
- [ ] **Certificate of Kasm:** `KASM_BASE_URL` begins with `https`. System warns otherwise.
- [ ] **Copy of the ledger:** `NineLivesAudit_CL` receives entries, and query 3 of the [hunting pack](/integrations/sentinel-soar) is an analytics rule.
- [ ] **Your domains** are in `DEFENDER_PROTECTED_DOMAIN`, and have DMARC.
- [ ] **Your mail server** writes the topmost [`Authentication-Results`](/actions/artifact-analysis) into emails from outside.
- [ ] **A gateway in front** is in [`TRUSTED_PROXY`](/architecture/overview#behind-a-gateway-or-load-balancer).
- [ ] **Backup:** you have restored one.
- [ ] **Secrets** are only in `.env` on the server, or in your vault, and you know how to [change each of them](/getting-started/operations).

The [runbook](/getting-started/operations) has the whole list.

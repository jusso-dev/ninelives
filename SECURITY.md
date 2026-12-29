# Security

## Report a vulnerability

Please **do not** open a public issue. Use **Security → Advisories → Report a vulnerability** on GitHub, or write to the maintainer directly. Say which part is affected, how to repeat it, and what somebody could do with it.

You get an answer within 48 hours and a first assessment within five working days. If you want, you are named when the problem is published.

| Version | Gets fixes |
| :--- | :--- |
| The latest release, and `main` | Yes |
| Anything older | No |

## What was reviewed

The project reviews itself. 38 problems were found and handled so far, and the [threat model](./docs/THREAT_MODEL.md) lists each of them (`TM-01` to `TM-38`) with what remains. **Nobody outside the project has reviewed or tested NineLives.** The README says [how each integration was tested](./README.md#status-and-help).

## What protects what

| Against | What NineLives does | What it does not do |
| :--- | :--- | :--- |
| **Forged sign-ins** | Accepts only assertions that one of your pinned certificates has signed, reads only what was signed, forbids DTDs, uses each assertion once, and ties a sign-in to the browser that started it | It trusts your identity provider completely |
| **Stolen sessions** | Encrypts them (AES-256-GCM) into a cookie that scripts cannot read, ends them on sign-out and on request of an administrator | |
| **Requests from other sites** | Requires a header that other sites cannot send, or the right origin, for every change | |
| **Links into your network** | Looks names up first, refuses private and reserved addresses, and does so again after each redirect. These requests do not go through Squid. | It cannot know a public address that only answers your server |
| **Hostile files** | Reads them in memory with limits on time, size, depth and memory. Never runs them, never stores them. | |
| **Hostile text** | Shows it as text in the console, and escapes it in reports, comments in Sentinel and messages to Teams | |
| **A chamber that was taken over** | Runs it on another server, with no data of yours, and destroys it when its time is over | It does not limit what Kasm can reach. [Close your network to it.](./docs-site/getting-started/operations.md#what-a-browser-session-can-reach) |
| **A session as evidence** | A quarantine gives out no link any more, and asks Kasm for a new one, which makes the old one invalid | The browser itself goes on. End the session as well to be certain. |
| **A changed ledger** | Chains the entries with SHA-256, checks new ones every five minutes and all of them every 15. [Anybody can check an export](./docs-site/actions/audit-and-compliance.md) without NineLives. | Whoever can write to the database can compute a new chain. The next start notices it, unless `audit.jsonl` in the same volume was changed as well. Then only the copy in Sentinel shows it, and you have to set that up. |
| **Repeated webhooks** | Accepts each signature once and for five minutes | After a restart, one can be repeated until its five minutes are over |
| **A broken container** | Ships no shell and no tools, as a user without rights, with a read-only file system and no capabilities | |

**What is in the ledger:** every sign-in, change and chamber, every report, table, STIX and CEF export, and refused attempts. What anybody can repeat without end is recorded in part: the first 20 of a kind in an hour, then number 100, 1,000 and so on. Reading a case leaves no entry, also not as JSON.

**The older Neko backend** (`KASM_ENABLED=false`) is weaker. NineLives has to create containers for it, which is as good as root on its server, and the chambers run there. See the [architecture](./docs-site/architecture/overview.md#neko-chambers).

**Kasm without TLS:** NineLives accepts an address that begins with `http://`, and warns about it. The API key of Kasm is then sent without encryption.

## Where the parts come from

- **The image** is built from this repository by GitHub Actions on each release tag (`ghcr.io/jusso-dev/ninelives:<version>`). `gh attestation verify oci://ghcr.io/jusso-dev/ninelives:VERSION --repo jusso-dev/ninelives` proves its provenance, and **System** in the console shows the running version and commit.
- **The list of parts (SBOM)** is attached to each published image: `docker buildx imagetools inspect ghcr.io/jusso-dev/ninelives:VERSION --format '{{ json .SBOM.SPDX }}'`.
- **Known vulnerabilities** in the packages are looked for every week ([workflow](./.github/workflows/security-audit.yml)), and Dependabot proposes updates. The actions and the images of the other services are pinned to a commit or digest. The base images of NineLives follow their tag, so that each build has the newest fixes.
- **The program** has no shell and cannot change itself. `scripts/smoke-container.sh` checks that for each image.

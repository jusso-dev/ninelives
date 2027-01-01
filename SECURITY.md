# Security

## Report a vulnerability

**GitHub private vulnerability reporting is disabled for this repository** (checked 1 January 2027). No alternative private reporting address has been verified here. Keep vulnerability details, samples and reproduction steps out of public issues. If you already have a trusted private contact for the maintainer, confirm the channel with them first. Otherwise request a private contact without disclosing the finding.

Once the maintainer receives a private report, the response targets are an acknowledgement within 48 hours and a first assessment within five working days. You may request credit when the issue is published.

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
| **A chamber that was taken over** | Kasm runs a separate browser. NineLives requests destruction on expiry and retries known failures with an ID. | Confirm termination on the host, especially after an interrupted launch. NineLives records the initial target and access issuance. Later navigation depends on the workspace network. [Restrict egress.](./docs-site/getting-started/operations.md#what-a-browser-session-can-reach) |
| **A session as evidence** | Quarantine stops new access through NineLives and requests link rotation in Kasm. | The workspace may still run. Check the rotation result and confirm termination separately on the host. |
| **A changed ledger** | Chains the entries with SHA-256, checks new ones every five minutes and all of them every 15. [Anybody can check an export](./docs-site/actions/audit-and-compliance.md) without NineLives. | Whoever can write to the database can compute a new chain. The next start notices it, unless `audit.jsonl` in the same volume was changed as well. Then only the copy in Sentinel shows it, and you have to set that up. |
| **Repeated webhooks** | Accepts each signature once and for five minutes | After a restart, one can be repeated until its five minutes are over |
| **A broken container** | Ships no shell and no tools, as a user without rights, with a read-only file system and no capabilities | |

**Ledger coverage.** Recorded operations include successful SAML sign-ins, case updates, chamber launches and access issuance, and server preparation of HTML reports, queue CSV, STIX and audit exports. An export entry cannot prove receipt, a local save or a print. Every signed-in role can read all cases. API keys may have narrower scopes. `case.read` records account, case ID or IDs, UTC time and outcome for full cases, indicators and reply drafts. Each nonempty recent-case selection and each campaign reply request uses one entry. It omits message and attachment data. It cannot prove receipt or human attention. Queue summaries, ledger searches, `/related`, `/same-email` and `/defender/block-options` have no individual read event. A paginated CEF request adds no `audit.export` entry if the page is empty or contains only the requesting actor’s own `audit.export` entries.

**Sampling.** NineLives samples repeated refusals per action over one-hour windows. For unauthenticated requests the counter uses the source network. For authenticated permission denials it uses the actor and required permission. Each counter records attempts 1–20, then 100, 1,000 and subsequent powers of ten. Once 10,000 groups are active, new groups share an overflow counter per action. Even the first refusal from a new source can go unrecorded. Keep independent access logs where complete request records are required.

**The older Neko backend** (`KASM_ENABLED=false`) is weaker. NineLives has to create containers for it, which is as good as root on its server, and the chambers run there. See the [architecture](./docs-site/architecture/overview.md#neko-chambers).

**Kasm without TLS:** NineLives accepts an address that begins with `http://`, and warns about it. The API key of Kasm is then sent without encryption.

## Where the parts come from

- **The image** is built from this repository by GitHub Actions on each release tag (`ghcr.io/jusso-dev/ninelives:<version>`). `gh attestation verify oci://ghcr.io/jusso-dev/ninelives:VERSION --repo jusso-dev/ninelives` proves its provenance, and **System** in the console shows the running version and commit.
- **The image inventory** is attached as SPDX. The v1.2.18 inventory showed Debian packages. Coverage of .NET and NuGet dependencies has not been established. The provenance attestation identifies the built image digest. It does not establish inventory completeness. Inspect the inventory with `docker buildx imagetools inspect ghcr.io/jusso-dev/ninelives:VERSION --format '{{ json .SBOM.SPDX }}'`.
- **Dependency checks** run [weekly](./.github/workflows/security-audit.yml), and Dependabot proposes updates. Standard Compose entries for Caddy, Cyberbro, the socket proxy and Squid use digests. The NineLives image uses a version tag by default. The .NET build and runtime bases also use tags. Check optional images and separately managed Kasm workspace images independently.
- **The program** has no shell and cannot change itself. `scripts/smoke-container.sh` checks that for each image.

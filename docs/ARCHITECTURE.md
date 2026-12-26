# Architecture for people who change the code

[What runs where, the networks and the firewall](../docs-site/architecture/overview.md) is in the guide, and [what can go wrong](THREAT_MODEL.md) in the threat model. This page is about the code.

![Analysts reach NineLives through Caddy, and the disposable browsers directly on the server of Kasm. NineLives opens links itself, and asks threat intelligence through Cyberbro and Squid.](diagrams/architecture.svg)

## The projects

| Project | What is in it |
| :--- | :--- |
| `NineLives.Core` | The models and settings, and everything that decides about an email, a file or a link: `StaticArtifactAnalyzer`, `PhishingInspector`, `SsrfGuard`, `IocExtractor`, `CaseExplainer`. Also the hash chain of the ledger and the list of all types that become JSON (`NineLivesJsonContext`). |
| `NineLives.Security` | The SAML service provider (`Saml2ServiceProvider`, `XmlDsigVerifier`, `ExclusiveXmlCanonicalizer`), tokens for sessions and chambers, signed webhooks, and the middleware: sign-in, limits, headers, protection against requests from other sites. |
| `NineLives.Orchestrator` | The database (`SqliteAuditAndCaseStore`) and everything that talks to others: `DetonationWorkflowService` for the life of a case, `ChamberOrchestrator` with one class each for Kasm and Neko, `CyberbroClient`, `SentinelSoarClient`, `DefenderClient`, `CaseNotificationService` for Teams, and the services in the background. |
| `NineLives.Api` | The endpoints, and the console in `wwwroot`: plain HTML, CSS and JavaScript without a build step. |

`tests/NineLives.Tests` has the unit and API tests, `tests/e2e` the journeys in a real browser, and `scripts/smoke-container.sh` tests the image as it is shipped.

## Rules that the code depends on

- **One process, one database.** Locks, limits and the list of seen signatures are in memory. SQLite runs in WAL mode on a local disk.
- **Compiled ahead of time.** There is no reflection over types. Every type in a request or an answer needs an entry in `NineLivesJsonContext`, and every setting one in `UnknownSettings`. Warnings of the compiler are errors.
- **A change of a case and its entry in the ledger are one transaction.** For something that happens elsewhere, such as a block in Defender, the entry follows when the answer has arrived.
- **Whatever an attacker can write stays text.** The console sets `textContent`, never `innerHTML`, and its policy allows no scripts but its own files.
- **"Not checked" is a result.** A step that fails, runs out of time or does not understand something says so in the case (`AnalysisGap`). Otherwise silence would read as harmless.

## What happens with an incident

```mermaid
sequenceDiagram
    autonumber
    participant S as Playbook in Azure
    participant A as NineLives
    participant W as Sites behind links
    participant C as Cyberbro
    participant D as Defender
    participant K as Kasm

    S->>A: Incident with links, addresses and hashes (API key)
    A->>A: Store the case and its ledger entry
    par All at once, with a time limit
        A->>W: Open the links, never private addresses
    and
        A->>C: Ask threat intelligence
    and
        A->>D: Search for who had contact
    end
    A->>A: Verdict, reasons, and what was not checked
    opt When the playbook asks for it, and there is a link
        A->>K: Start a browser with the link
    end
    A->>S: Comment in the incident, indicators of confirmed cases
```

Every minute, and independent of this, `AuditShippingService` sends new entries of the ledger to Sentinel when that is set up.

## The image

The build stage compiles for Linux on x64 or Arm. The image that is shipped starts from `mcr.microsoft.com/dotnet/runtime-deps:11.0-resolute-chiseled` and has the program, the files of the console and nothing else: no shell, no package manager, no `curl`. It runs as user `1654`. Compose adds a read-only file system, no capabilities, `no-new-privileges` and limits on memory and processes. The health check is the program itself with `--healthcheck`.

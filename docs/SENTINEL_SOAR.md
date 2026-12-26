# Microsoft Sentinel

The guide is [`docs-site/integrations/sentinel-soar.md`](../docs-site/integrations/sentinel-soar.md), also [on the web](https://jusso-dev.github.io/ninelives/integrations/sentinel-soar). It has the steps for the identity, the audit table and the playbooks, what each identity may do, how to sign requests, which indicators are published, and the queries.

What it deploys is in [`deploy/sentinel/`](../deploy/sentinel):

| File | What it is |
| :--- | :--- |
| `NineLives-Audit-DCR.json` | The table `NineLivesAudit_CL` and the way into it for the ledger of NineLives |
| `NineLives-AutoTriage-Phishing.json` | Playbook A: triages each new incident |
| `NineLives-Malware-Detonation.json` | Playbook B: triages an alert and opens its link in a detonation chamber |
| `NineLives-Reported-Email.json` | Playbook C: analyses the emails that people report in Outlook |
| `kql/ninelives-hunting.kql` | Queries for analytics rules and hunting |

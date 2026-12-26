# Microsoft Sentinel SOAR Integration Guide

NineLives provides bidirectional integration with **Microsoft Sentinel**:

1. **Inbound SOAR Automation:** Sentinel Logic App playbooks invoke `POST /api/v1/sentinel/incidents/ingest` with a scoped API key to automatically triage phishing URLs, enrich IOCs via Cyberbro, and optionally provision ephemeral **Kasm Workspaces CE** (or legacy `m1k1o/neko`) browser detonation sessions.
2. **Outbound Sentinel Write-Back:** NineLives posts structured triage summaries as **Sentinel Incident Comments** and publishes confirmed malicious IOCs as **STIX 2.1 Threat Intelligence Indicators**.
3. **Tamper-Evident Audit Streaming:** NineLives ships its SHA-256 hash-chained audit ledger (including admin `chamber.quarantine` and `chamber.quarantine.released` events) into the custom Log Analytics table `NineLivesAudit_CL` via an **Azure Monitor Data Collection Rule (DCR)**.

## 1. Prerequisites & Shared Secrets

Generate strong random credentials locally and store them in **Azure Key Vault** (never hardcode secrets in Logic App definitions):

```bash
# Scoped SOAR Automation API key (Security__ApiKeys__0__Secret)
openssl rand -hex 32
```

Store it in your Azure Key Vault as `ninelives-soar-api-key` and set the same value as `SOAR_API_KEY_SECRET` in your NineLives `.env`.

## 2. Deploy the Audit DCR & Custom Table (`NineLivesAudit_CL`)

Deploy `deploy/sentinel/NineLives-Audit-DCR.json` to create the Data Collection Endpoint (DCE), custom Analytics table `NineLivesAudit_CL`, and Data Collection Rule (DCR):

```bash
az deployment group create \
  --resource-group rg-sentinel-soc \
  --template-file deploy/sentinel/NineLives-Audit-DCR.json \
  --parameters WorkspaceName=law-sentinel-soc
```

Capture the deployment outputs (`dcrImmutableId`, `dceLogsIngestionEndpoint`, `auditStreamName`) and populate your NineLives `.env`:

```env
SENTINEL_ENABLED=true
SENTINEL_DCR_IMMUTABLE_ID=dcr-...
SENTINEL_DCE_ENDPOINT=https://dce-ninelives-audit-xxxx.australiaeast-1.ingest.monitor.azure.com
SENTINEL_AUDIT_STREAM_NAME=Custom-NineLivesAudit_CL
```

## 3. Deploy Microsoft Sentinel Playbooks

### Playbook A: Auto-Triage Phishing Incidents
Triggered on Microsoft Sentinel Incident creation. Extracts URL and IP entities, runs Cyberbro + NineLives pre-flight phishing inspection, optionally spins up an isolated **Firefox** detonation chamber (via Kasm Workspaces CE), and escalates confirmed malicious incidents to `High` severity.

```bash
az deployment group create \
  --resource-group rg-sentinel-soc \
  --template-file deploy/sentinel/NineLives-AutoTriage-Phishing.json \
  --parameters \
    NineLivesBaseUrl=https://soar.example.com \
    KeyVaultName=kv-sentinel-soc \
    AutoLaunchDetonation=false \
    BrowserProfile=Firefox
```

### Playbook B: Malware Detonation & STIX Threat Intelligence
Triggered on Microsoft Sentinel Alert creation (FileHash / URL entities). Enriches hashes via Cyberbro, launches an ephemeral **TorBrowser** (or Firefox) detonation chamber via Kasm Workspaces CE, and uploads confirmed malicious/suspicious IOCs back to Sentinel Threat Intelligence.

```bash
az deployment group create \
  --resource-group rg-sentinel-soc \
  --template-file deploy/sentinel/NineLives-Malware-Detonation.json \
  --parameters \
    NineLivesBaseUrl=https://soar.example.com \
    KeyVaultName=kv-sentinel-soc \
    SentinelWorkspaceName=law-sentinel-soc \
    DetonationBrowserProfile=TorBrowser
```

The playbook looks up the alert's incident, and NineLives writes the results to it. An alert without an incident is triaged in NineLives only.

### Playbook C: Emails That Users Report
`deploy/sentinel/NineLives-Reported-Email.json` checks a reporting mailbox in Exchange Online every few minutes, has each email that somebody has reported in Outlook analysed in full, and marks it with the verdict. It needs steps in the Defender portal and in Exchange Online PowerShell, which are in the [documentation](../docs-site/integrations/sentinel-soar.md).

## 4. Required Managed Identity & Entra ID RBAC Permissions

The playbooks use **System-Assigned Managed Identities** and NineLives supports either **Azure Managed Identity** (`SENTINEL_USE_MANAGED_IDENTITY=true`) or an **Entra ID App Registration** (`SENTINEL_TENANT_ID`, `SENTINEL_CLIENT_ID`, `SENTINEL_CLIENT_SECRET`).

### A. Logic App Playbook Managed Identities
Grant each playbook's `playbookPrincipalId` (from ARM deployment output):

| Target Resource | Azure RBAC Role | Purpose |
| :--- | :--- | :--- |
| Azure Key Vault | **Key Vault Secrets User** | Read the SOAR API key at runtime (masked via `secureData`). |
| Sentinel Resource Group / Workspace | **Microsoft Sentinel Responder** | Read incidents and entities, post comments and escalate severity. |

### B. NineLives Service Identity (Outbound Write-Back & Audit DCR)
Grant the NineLives Managed Identity or Entra App Registration:

| Target Resource | Azure RBAC Role | Purpose |
| :--- | :--- | :--- |
| Sentinel Workspace | **Microsoft Sentinel Contributor** | Post incident triage comments and push STIX 2.1 Threat Intelligence indicators. |
| Audit DCR (`dcr-ninelives-audit`) | **Monitoring Metrics Publisher** | Ingest tamper-evident audit batches into `Custom-NineLivesAudit_CL` via Azure Monitor Logs Ingestion API. |

## 5. Webhook Authentication

The playbooks authenticate with the scoped `SoarAutomation` API key in `X-Api-Key`, read from Key Vault at run time and masked with `secureData`. Logic Apps has no HMAC function, so playbooks cannot sign requests themselves.

Clients that can sign (an Azure Function, a CI job, another SOAR) may use HMAC-SHA256 instead of, or as well as, the API key:
- `X-NineLives-Timestamp`: Unix epoch seconds or an ISO-8601 UTC timestamp, within ±5 minutes. Required unless `Sentinel__RequireWebhookTimestamp=false`, because a signature without a timestamp can be replayed forever.
- `X-NineLives-Signature`: `sha256=<hex-encoded HMAC-SHA256>` computed over `{timestamp}.{rawRequestBody}` using `Sentinel__WebhookHmacSecret` (`SENTINEL_WEBHOOK_HMAC_SECRET`). A legacy client allowed to omit the timestamp signs the raw body alone. Each signature is accepted once.

NineLives verifies signatures using constant-time comparison (`CryptographicOperations.FixedTimeEquals`) to prevent timing side-channel attacks.

### Retries

Logic Apps retries a call that times out. NineLives stores the case before it runs any check, and finishes the first request even after Logic Apps stops waiting. Checks run at the same time and stop after `Sentinel__TriageTimeoutSeconds` (75). A link that never answers is listed as not assessed, and does not hold up the case. For 10 minutes, the same incident with the same indicators returns the existing case, so a retry does not create a second case, comment or detonation session. If the incident comment failed the first time, the retry posts it. Another alert in the same incident has different indicators and gets its own case. Run the playbook again after that to triage the incident afresh.

### Which indicators are published

A `Malicious` case, or a `Suspicious` one with a risk score of 60 or more, publishes indicators to Sentinel threat intelligence for 30 days. A phishing email also contains genuine links of the brand it imitates, so each indicator needs its own evidence:

| Indicator | Published when |
| :--- | :--- |
| URL | Its inspection was malicious or suspicious, or a Cyberbro engine calls it malicious |
| Domain | It hosts a URL whose inspection was malicious and did not redirect to another site, or a Cyberbro engine calls it malicious |
| IP address | A Cyberbro engine calls it malicious |
| File hash | It belongs to a sample analysed as malicious or suspicious, or a Cyberbro engine calls it malicious |

These are never published, whatever the evidence:

- your domains in `Defender__ProtectedDomains` (this applies even when Defender is disabled) and the NineLives portal
- private and reserved addresses, and public DNS resolvers
- whole shared platforms such as `microsoft.com`; a specific page on one can be
- email addresses, because NineLives cannot tell a sender from a recipient
- anything from a case closed as a false or benign positive

When a case is closed as a false positive or as harmless, write it back once more: NineLives deletes the indicators that it has published for it.

A case publishes at most 50 indicators. Writing a case back again adds a comment and publishes only indicators that Sentinel does not have yet. STIX exports follow the same rules. **Set your own domains before you enable Sentinel**; NineLives warns at startup when none are set.

## 6. Importing KQL Analytics & Hunting Rules

The file [`deploy/sentinel/kql/ninelives-hunting.kql`](../deploy/sentinel/kql/ninelives-hunting.kql) contains six production-ready KQL queries you can import as Microsoft Sentinel Scheduled Analytics Rules or Hunting Queries:

1. **SSRF & Blocked Internal Network Probe Attempts** (`High`)
2. **SAML 2.0 / XSW / Replay Authentication Anomalies** (`High`)
3. **Tamper-Evident Audit Hash Chain Integrity Break** (`Critical`: verifies `prev(EntryHash) == PreviousHash` across `SequenceId`)
4. **High-Risk / Malicious Detonations, Quarantine & Burn Audit Trail** (`Hunting`)
5. **Active Detonation Chamber Abuse & Orphan Detection** (`Medium`)
6. **NineLives STIX TI Correlation vs Live DNS Telemetry** (`Hunting`)

# Microsoft Sentinel SOAR Integration Guide

NineLives provides bidirectional integration with **Microsoft Sentinel**:

1. **Inbound SOAR Automation:** Sentinel Logic App playbooks invoke `POST /api/v1/sentinel/incidents/ingest` with HMAC-SHA256 signatures to automatically triage phishing URLs, enrich IOCs via Cyberbro, and optionally provision ephemeral **Kasm Workspaces CE** (or legacy `m1k1o/neko`) browser detonation sessions.
2. **Outbound Sentinel Write-Back:** NineLives posts structured triage summaries as **Sentinel Incident Comments** and publishes confirmed malicious IOCs as **STIX 2.1 Threat Intelligence Indicators**.
3. **Tamper-Evident Audit Streaming:** NineLives ships its SHA-256 hash-chained audit ledger (including admin `chamber.quarantine` and `chamber.quarantine.released` events) into the custom Log Analytics table `NineLivesAudit_CL` via an **Azure Monitor Data Collection Rule (DCR)**.

## 1. Prerequisites & Shared Secrets

Generate strong random credentials locally and store them in **Azure Key Vault** (never hardcode secrets in Logic App definitions):

```bash
# Shared HMAC-SHA256 webhook signing secret (Sentinel__WebhookHmacSecret)
openssl rand -hex 32

# Scoped SOAR Automation API Key (Security__ApiKeys__0__Secret)
openssl rand -hex 32
```

Store both secrets in your Azure Key Vault:
- `ninelives-sentinel-hmac-secret`
- `ninelives-soar-api-key`

Set the matching values in your NineLives `.env` (`SENTINEL_WEBHOOK_HMAC_SECRET` and `SOAR_API_KEY_SECRET`).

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

## 4. Required Managed Identity & Entra ID RBAC Permissions

Both playbooks use **System-Assigned Managed Identities** and NineLives supports either **Azure Managed Identity** (`SENTINEL_USE_MANAGED_IDENTITY=true`) or an **Entra ID App Registration** (`SENTINEL_TENANT_ID`, `SENTINEL_CLIENT_ID`, `SENTINEL_CLIENT_SECRET`).

### A. Logic App Playbook Managed Identities
Grant each playbook's `playbookPrincipalId` (from ARM deployment output):

| Target Resource | Azure RBAC Role | Purpose |
| :--- | :--- | :--- |
| Azure Key Vault | **Key Vault Secrets User** | Read HMAC secret and SOAR API key at runtime (masked via `secureData`). |
| Sentinel Resource Group / Workspace | **Microsoft Sentinel Responder** (`AutoTriage`) / **Microsoft Sentinel Contributor** (`Malware-Detonation`) | Read incident entities, post comments, escalate severity, and create Threat Intelligence indicators. |

### B. NineLives Service Identity (Outbound Write-Back & Audit DCR)
Grant the NineLives Managed Identity or Entra App Registration:

| Target Resource | Azure RBAC Role | Purpose |
| :--- | :--- | :--- |
| Sentinel Workspace | **Microsoft Sentinel Contributor** | Post incident triage comments and push STIX 2.1 Threat Intelligence indicators. |
| Audit DCR (`dcr-ninelives-audit`) | **Monitoring Metrics Publisher** | Ingest tamper-evident audit batches into `Custom-NineLivesAudit_CL` via Azure Monitor Logs Ingestion API. |

## 5. HMAC-SHA256 Webhook Signing Protocol

Every Sentinel webhook call to `POST /api/v1/sentinel/incidents/ingest` is authenticated with:
- `X-NineLives-Timestamp`: ISO-8601 UTC timestamp (`yyyy-MM-ddTHH:mm:ss.fffffffZ`) to prevent replay attacks outside the allowed clock skew window.
- `X-NineLives-Signature`: `sha256=<hex-encoded HMAC-SHA256>` computed over `{timestamp}.{rawRequestBody}` (or raw body when timestamp header is omitted) using `Sentinel__WebhookHmacSecret`.
- `X-Api-Key`: Optional scoped `SoarAutomation` key for defence-in-depth identity binding.

NineLives verifies signatures using constant-time comparison (`CryptographicOperations.FixedTimeEquals`) to prevent timing side-channel attacks.

## 6. Importing KQL Analytics & Hunting Rules

The file [`deploy/sentinel/kql/ninelives-hunting.kql`](../deploy/sentinel/kql/ninelives-hunting.kql) contains six production-ready KQL queries you can import as Microsoft Sentinel Scheduled Analytics Rules or Hunting Queries:

1. **SSRF & Blocked Internal Network Probe Attempts** (`High`)
2. **SAML 2.0 / XSW / Replay Authentication Anomalies** (`High`)
3. **Tamper-Evident Audit Hash Chain Integrity Break** (`Critical`: verifies `prev(EntryHash) == PreviousHash` across `SequenceId`)
4. **High-Risk / Malicious Detonations, Quarantine & Burn Audit Trail** (`Hunting`)
5. **Active Detonation Chamber Abuse & Orphan Detection** (`Medium`)
6. **NineLives STIX TI Correlation vs Live DNS Telemetry** (`Hunting`)

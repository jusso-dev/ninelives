# Microsoft Sentinel Bidirectional SOAR Integration

NineLives integrates bidirectionally with **Microsoft Sentinel**:

1. **Inbound SOAR Automation**: Azure Logic App playbooks invoke `POST /api/v1/sentinel/incidents/ingest` with a scoped API key to triage phishing URLs, enrich IoCs via Cyberbro, and optionally provision disposable Kasm Workspaces CE detonation chambers.
2. **Outbound Sentinel Write-Back**: NineLives posts sanitised Markdown triage summaries as **Sentinel Incident Comments** (`TM-06`) and uploads confirmed malicious/suspicious IoCs as **STIX 2.1 Threat Intelligence Indicators**.
3. **Tamper-Evident Audit Streaming**: NineLives ships its SHA-256 hash-chained audit ledger (including `chamber.quarantine`, `chamber.quarantine.released`, and `chamber.burn`) into the custom Log Analytics table **`NineLivesAudit_CL`** via an **Azure Monitor Data Collection Rule (DCR)**.

## 1. Prerequisites & Shared Secrets

Generate strong random credentials and store them in **Azure Key Vault** (never hardcode secrets in ARM templates or Logic App definitions):

```bash
# Scoped SOAR Automation API key (Security__ApiKeys__0__Secret)
openssl rand -hex 32
```

Store it in Azure Key Vault as `ninelives-soar-api-key` and set the same value as `SOAR_API_KEY_SECRET` in NineLives.

## 2. Deploy the Audit DCR & Custom Table (`NineLivesAudit_CL`)

Deploy `deploy/sentinel/NineLives-Audit-DCR.json` to provision the Data Collection Endpoint (DCE), custom Analytics table `NineLivesAudit_CL`, and Data Collection Rule (DCR):

```bash
az deployment group create \
  --resource-group rg-sentinel-soc \
  --template-file deploy/sentinel/NineLives-Audit-DCR.json \
  --parameters WorkspaceName=law-sentinel-soc
```

Capture the outputs (`dcrImmutableId`, `dceLogsIngestionEndpoint`, `auditStreamName`) and configure NineLives:

```dotenv
SENTINEL_ENABLED=true
SENTINEL_DCR_IMMUTABLE_ID=dcr-...
SENTINEL_DCE_ENDPOINT=https://dce-ninelives-audit-xxxx.australiaeast-1.ingest.monitor.azure.com
SENTINEL_AUDIT_STREAM_NAME=Custom-NineLivesAudit_CL
```

## 3. Deploy Microsoft Sentinel Logic App Playbooks

### Playbook A: Auto-Triage Phishing Incidents (`NineLives-AutoTriage-Phishing.json`)
Triggered on Microsoft Sentinel Incident creation. Extracts URL & IP entities, runs Cyberbro + pre-flight phishing inspection, optionally spins up an isolated **Firefox** Kasm CE detonation chamber, posts a sanitised comment, and escalates confirmed malicious incidents to `High` severity.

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

### Playbook B: Malware Detonation & STIX Threat Intelligence (`NineLives-Malware-Detonation.json`)
Triggered on Microsoft Sentinel Alert creation (FileHash / URL entities). Enriches hashes via Cyberbro, launches an ephemeral **TorBrowser** (or Firefox) Kasm CE detonation chamber, and uploads confirmed malicious/suspicious IoCs back to Sentinel Threat Intelligence.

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

## 4. Required Azure RBAC & Managed Identity Permissions

Both Logic Apps use **System-Assigned Managed Identities** with `secureData` masking enabled. NineLives supports either **Azure Managed Identity** (`SENTINEL_USE_MANAGED_IDENTITY=true`) or an **Entra ID App Registration** (`SENTINEL_TENANT_ID`, `SENTINEL_CLIENT_ID`, `SENTINEL_CLIENT_SECRET`).

### Logic App Playbook Managed Identities (`playbookPrincipalId`)

| Target Resource | Azure RBAC Role | Purpose |
| :--- | :--- | :--- |
| Azure Key Vault | **Key Vault Secrets User** | Read the SOAR API key at runtime (masked via `secureData`). |
| Sentinel Resource Group / Workspace | **Microsoft Sentinel Responder** (`AutoTriage`) / **Microsoft Sentinel Contributor** (`Malware-Detonation`) | Read incident entities, post comments, escalate severity, and create STIX TI indicators. |

### NineLives Service Identity (Outbound Write-Back & Audit DCR)

| Target Resource | Azure RBAC Role | Purpose |
| :--- | :--- | :--- |
| Sentinel Workspace | **Microsoft Sentinel Contributor** | Post sanitised incident comments and push STIX 2.1 Threat Intelligence indicators. |
| Audit DCR (`dcr-ninelives-audit`) | **Monitoring Metrics Publisher** | Ingest tamper-evident audit batches into `Custom-NineLivesAudit_CL` via Azure Monitor Logs Ingestion API. |

## 5. Webhook Authentication (`TM-05`)

The playbooks authenticate with the scoped `SoarAutomation` API key in `X-Api-Key`, read from Key Vault at run time and masked with `secureData`. Logic Apps has no HMAC function, so playbooks cannot sign requests themselves.

Clients that can sign (an Azure Function, a CI job, another SOAR) may use HMAC-SHA256 instead of, or as well as, the API key:
- `X-NineLives-Timestamp`: Unix epoch seconds or ISO-8601 UTC timestamp (`yyyy-MM-ddTHH:mm:ss.fffffffZ`) validated within a ±5-minute skew window. Required unless `Sentinel__RequireWebhookTimestamp=false`.
- `X-NineLives-Signature`: `sha256=<64-char-lowercase-hex>` computed over `{timestamp}.{rawRequestBody}` using `Sentinel__WebhookHmacSecret`. A legacy client allowed to omit the timestamp signs the raw body alone.

`SentinelHmacValidator` performs constant-time comparison (`CryptographicOperations.FixedTimeEquals`) and enforces a **bounded single-use replay cache** rejecting any replayed signature within the validity window (`401 Unauthorized`).

### Retries

Logic Apps retries a call that times out. NineLives returns the existing case for an incident it triaged in the last 10 minutes, so a retry does not create a second case, comment or detonation session. Run the playbook again after that to triage the incident afresh.

## 6. KQL Analytics & Hunting Pack (`deploy/sentinel/kql/ninelives-hunting.kql`)

Import all six production-ready KQL queries as Microsoft Sentinel Scheduled Analytics Rules or Hunting Queries:

| # | Rule / Hunting Query | Severity | Detection Focus |
| :---: | :--- | :---: | :--- |
| **1** | **SSRF & Blocked Internal Network Probe Attempts** | High | Alerts on `phishing.inspect.blocked_ssrf` events targeting RFC1918 / IMDS / loopback. |
| **2** | **SAML 2.0 / XSW / Replay Authentication Anomalies** | High | Alerts on spikes or malformed `saml.acs.rejected` assertions. |
| **3** | **Tamper-Evident Audit Hash Chain Integrity Break** | **Critical** | Independently verifies `prev(EntryHash) == PreviousHash` across `SequenceId` in `NineLivesAudit_CL`. |
| **4** | **High-Risk / Malicious Detonations, Quarantine & Burn Audit Trail** | Hunting | Correlates `chamber.launch`, `chamber.quarantine`, `chamber.quarantine.released`, and `chamber.burn` with actor and reason. |
| **5** | **Active Detonation Chamber Abuse & Orphan Detection** | Medium | Flags excessive launches, concurrency pressure, or denied chamber token/authorize attempts. |
| **6** | **NineLives STIX TI Correlation vs Live DNS Telemetry** | Hunting | Joins NineLives-published STIX indicators against corporate DNS/firewall logs. |

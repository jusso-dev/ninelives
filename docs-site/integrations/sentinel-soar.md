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
Triggered on Microsoft Sentinel Incident creation. Extracts URL and IP entities and the sender, subject and links of the emails in the incident, runs Cyberbro + pre-flight phishing inspection, optionally spins up an isolated **Firefox** Kasm CE detonation chamber, posts a sanitised comment, and escalates confirmed malicious incidents to `High` severity.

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

The playbook looks up the alert's incident, and NineLives writes the results to it. An alert without an incident is triaged in NineLives only.

### Playbook C: Emails That Users Report (`NineLives-Reported-Email.json`)
When somebody chooses **Report** in Outlook, Exchange Online can send the untouched message to a **reporting mailbox** of yours. This playbook checks that mailbox every five minutes, sends each report to NineLives for a full analysis (sender checks, attachments, QR codes and links), and marks it with a category such as **NineLives: Malicious**. The case is named after the reported email, and its history names who reported it.

An incident only names links and addresses of an email. This way, NineLives gets the email itself. It works without Defender for Office 365 Plan 2 and without Sentinel incidents, and the only mail that it can read is that of the reporting mailbox.

You need the role **Exchange Administrator** (or *Organization Management* in Exchange Online), **Security Administrator** for the Defender portal, and **Owner** or **User Access Administrator** for the key vault.

1. **Choose a mailbox that is used for nothing else.** The playbook sends **every message in its inbox** to NineLives, and marks it. A shared mailbox is enough. In the Defender portal, open **Settings → Email & collaboration → User reported settings**, and send reported messages to *My reporting mailbox only* or to *Microsoft and my reporting mailbox*. Without a mailbox of your choice, Exchange uses that of the global administrator.
2. **Keep filters away from it.** Microsoft [requires](https://learn.microsoft.com/defender-office-365/submissions-user-reported-messages-custom-mailbox) two things, or reports arrive changed or not at all: configure it as a **SecOps mailbox** in the advanced delivery policy, and exclude it from data loss prevention. Because nothing is filtered there, let only people in your organisation send to it.
3. **Deploy the playbook:**

   ```bash
   az deployment group create \
     --resource-group rg-sentinel-soc \
     --template-file deploy/sentinel/NineLives-Reported-Email.json \
     --parameters \
       NineLivesBaseUrl=https://soar.example.com \
       KeyVaultName=kv-sentinel-soc \
       ReportingMailbox=phishing-reports@example.com
   ```

   Take the **object ID** from its output `playbookPrincipalId`, and the **application ID** from `az ad sp show --id <object-id> --query appId`. The runs fail until the next two steps are done, which does no harm.

4. **Let it read the API key:**

   ```bash
   az role assignment create \
     --role "Key Vault Secrets User" \
     --assignee-object-id <object-id> --assignee-principal-type ServicePrincipal \
     --scope "$(az keyvault show --name kv-sentinel-soc --query id --output tsv)"
   ```

   This is for a vault with the permission model *Azure role-based access control*. For one with access policies, use `az keyvault set-policy --name kv-sentinel-soc --object-id <object-id> --secret-permissions get`.

5. **Give it access to this one mailbox** with [RBAC for Applications](https://learn.microsoft.com/exchange/permissions-exo/application-rbac) in Exchange Online PowerShell:

   ```powershell
   New-ServicePrincipal -AppId <application-id> -ObjectId <object-id> -DisplayName "NineLives-Reported-Email"
   New-ManagementScope -Name "Phishing reports" -RecipientRestrictionFilter "Alias -eq 'phishing-reports'"
   New-ManagementRoleAssignment -App <object-id> -Role "Application Mail.ReadWrite" -CustomResourceScope "Phishing reports"

   # InScope has to be True for the reporting mailbox and False for every other one
   Test-ServicePrincipalAuthorization -Identity <object-id> -Resource phishing-reports@example.com
   Test-ServicePrincipalAuthorization -Identity <object-id> -Resource somebody.else@example.com
   ```

   If Exchange says that the organisation has to be customised first, run `Enable-OrganizationCustomization` once. A new assignment can take up to two hours to work.

   **Do not grant `Mail.ReadWrite` in Entra ID as well.** That permission is for all mailboxes, and Exchange adds the two together.

6. **Set an alert on failed runs** of the Logic App. A run is *Failed* whenever a report was not analysed, NineLives did not answer, or the mailbox could not be read.

The categories show where each report is. The playbook goes by them, so it does not matter whether somebody has already read a report, and it leaves other categories alone:

| Category | Meaning |
| :--- | :--- |
| none | New. It is analysed in the next run. |
| **NineLives: Malicious**, **Suspicious**, **Unknown** or **Benign** | Analysed, and marked as read. |
| **NineLives: in progress (1)** | An attempt has started. If it stays for more than a few minutes, that attempt failed, and the next run makes another one, up to three. |
| **NineLives: not analysed** | Refused, for example because it is too large, or without an answer three times. Upload it by hand. |

Remove the category to have a report analysed again. While NineLives is down or does not accept the key, no report is touched and no attempt counts. Reports of the last seven days are picked up afterwards, and older ones are not, so nothing happens to what is in the mailbox from before.

**In a campaign, everybody reports the same email.** Each report is a case with a verdict of its own, because the sender decides how much two emails look alike, and a page behind a link can change between two reports. The queue says how many open reports have the same subject. When you close one, the console offers to close the others with it that have the same email and the same verdict. Everything in the two emails has to be the same, also pictures and attachments, apart from the name of the person who has reported it and the end of links to ordinary sites. A case that a colleague has taken, noted something in or launched a chamber for is not offered, and neither is one with which the reporter has written something, also in the subject.

What somebody writes with a report, such as "I have entered my password", is under **Activity**.

A case is named after the reported email when the report itself says nothing, as those of Outlook do. **Reported by** in its history comes from the sender of the report. *The sender is not confirmed* means that neither DMARC nor your Exchange vouches for it, or that your domains are not in `Defender__ProtectedDomains`.

NineLives opens up to 10 links of each reported email, and their owner can see that. Deploy with `VisitLinks=false` if you do not want this.

::: warning Not yet tried in a real tenant
The expressions of all playbooks are tested with stand-ins for Microsoft's services on every change (`scripts/test-sentinel-playbooks.py`), and this one also ran against a real NineLives. Try it before you announce it, also with an email that has an attachment of some megabytes, and with one that has letters such as ü or é.
:::

### Let Sentinel run them

Playbook C runs by itself. For A and B:

A deployed playbook does nothing until Sentinel may run it and a rule calls it:

1. **Permission:** In Microsoft Sentinel (or under **Settings → Microsoft Sentinel** in the Defender portal), open **Playbook permissions → Configure permissions** and select the resource group of the playbooks. This gives Sentinel's own service account the role **Microsoft Sentinel Automation Contributor** there. You need to be **Owner** or **User Access Administrator** of the group.
2. **Rule:** Under **Automation**, create an automation rule with the trigger *When incident is created* for playbook A, or *When alert is created* for playbook B. Limit it to the analytics rules that should be triaged, and choose the action **Run playbook**.
3. **Test:** Run playbook A by hand on one incident, and check that the comment of NineLives arrives.

## 4. Required Azure RBAC & Managed Identity Permissions

All Logic Apps use **System-Assigned Managed Identities** with `secureData` masking enabled. NineLives supports either **Azure Managed Identity** (`SENTINEL_USE_MANAGED_IDENTITY=true`) or an **Entra ID App Registration** (`SENTINEL_TENANT_ID`, `SENTINEL_CLIENT_ID`, `SENTINEL_CLIENT_SECRET`).

### Logic App Playbook Managed Identities (`playbookPrincipalId`)

| Target Resource | Azure RBAC Role | Purpose |
| :--- | :--- | :--- |
| Azure Key Vault | **Key Vault Secrets User** | Read the SOAR API key at runtime (masked via `secureData`). |
| Sentinel Resource Group / Workspace | **Microsoft Sentinel Responder** | Playbooks A and B: read incidents and entities, post comments and escalate severity. |
| Reporting mailbox (Exchange Online) | **Application Mail.ReadWrite**, limited to this mailbox | Playbook C: read the reports and mark them. |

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

`SentinelHmacValidator` performs constant-time comparison (`CryptographicOperations.FixedTimeEquals`) and enforces a **bounded single-use replay cache** rejecting any replayed signature within the validity window (`401 Unauthorized`). A client that retries must therefore sign again with a new timestamp, not repeat the request as it was.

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
- whole shared platforms such as `microsoft.com`; a specific page on one can be, and so can the site of one customer at a hoster, such as `fabrikam-login.pages.dev`
- email addresses, because NineLives cannot tell a sender from a recipient
- anything from a case closed as a false or benign positive

When a case is closed as a false positive or as harmless, write it back once more: NineLives deletes the indicators that it has published for it.

A case publishes at most 50 indicators. Writing a case back again adds a comment and publishes only indicators that Sentinel does not have yet. STIX exports follow the same rules. **Set your own domains before you enable Sentinel**; NineLives warns at startup when none are set.

## 6. KQL Analytics & Hunting Pack (`deploy/sentinel/kql/ninelives-hunting.kql`)

Import all six production-ready KQL queries as Microsoft Sentinel Scheduled Analytics Rules or Hunting Queries:

| # | Rule / Hunting Query | Severity | Detection Focus |
| :---: | :--- | :---: | :--- |
| **1** | **SSRF & Blocked Internal Network Probe Attempts** | High | Alerts on `phishing.inspect.blocked_ssrf` events targeting RFC1918 / IMDS / loopback. |
| **2** | **SAML 2.0 / XSW / Replay Authentication Anomalies** | High | Alerts on spikes or malformed `saml.acs.rejected` assertions and `sentinel.ingest.rejected` webhooks. |
| **3** | **Tamper-Evident Audit Hash Chain Integrity Break** | **Critical** | Independently verifies `prev(EntryHash) == PreviousHash` across `SequenceId` in `NineLivesAudit_CL`. |
| **4** | **High-Risk / Malicious Detonations, Quarantine & Burn Audit Trail** | Hunting | Correlates malicious cases with their `chamber.launch` and `chamber.burn` events. |
| **5** | **Active Detonation Chamber Abuse & Orphan Detection** | Medium | Flags more than five launches by one person in 15 minutes, and chambers that were never burned. |
| **6** | **NineLives STIX TI Correlation vs Live DNS Telemetry** | Hunting | Joins indicators published by NineLives (`ThreatIntelIndicators`) against DNS logs. |

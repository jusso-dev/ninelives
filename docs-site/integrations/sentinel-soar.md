# Microsoft Sentinel

NineLives integrates bidirectionally with **Microsoft Sentinel**:

1. **Inbound SOAR Automation**: Azure Logic App playbooks invoke `POST /api/v1/sentinel/incidents/ingest` with a scoped API key to triage phishing URLs, enrich IoCs via Cyberbro, and optionally provision disposable Kasm Workspaces CE detonation chambers.
2. **Outbound Sentinel Write-Back**: NineLives posts sanitised Markdown triage summaries as **Sentinel Incident Comments** (`TM-06`), with the reasons for the verdict and what could not be checked, and uploads confirmed malicious/suspicious IoCs as **STIX 2.1 Threat Intelligence Indicators**.
3. **Tamper-Evident Audit Streaming**: NineLives ships its SHA-256 hash-chained audit ledger (including `chamber.quarantine`, `chamber.quarantine.released`, and `chamber.burn`) into the custom Log Analytics table **`NineLivesAudit_CL`** via an **Azure Monitor Data Collection Rule (DCR)**.

## 1. Before you start

**Azure has to reach NineLives.** The playbooks run in Azure and call `https://soar.example.com`, so that name needs a public DNS entry, port 443 has to be open for the [outbound addresses of Logic Apps](https://learn.microsoft.com/azure/logic-apps/logic-apps-limits-and-config#firewall-ip-configuration) in your region, and the certificate has to come from an authority that Azure trusts. With `CADDY_TLS_DIRECTIVE=` (empty) in `.env`, Caddy gets one from Let's Encrypt. With the `tls internal` of the template, every run of a playbook fails.

**NineLives needs an identity in Azure** to write to Sentinel. On a virtual machine in Azure, that can be its [managed identity](https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/overview). Everywhere else, create an app registration:

```bash
# Prints appId, password and tenant. The password is shown only once and expires after a year.
az ad sp create-for-rbac --name NineLives --years 1
```

```dotenv
SENTINEL_TENANT_ID=<tenant>
SENTINEL_CLIENT_ID=<appId>
SENTINEL_CLIENT_SECRET=<password>
# With a managed identity instead: leave all three empty, or set the client ID of a user-assigned one
SENTINEL_USE_MANAGED_IDENTITY=false
```

Give it the role for the workspace. For the role assignments on this page, you need to be **Owner** or **User Access Administrator**.

```bash
# For a managed identity, take its object ID from the page "Identity" of the machine
ninelives=$(az ad sp show --id <appId> --query id --output tsv)
workspace=$(az monitor log-analytics workspace show --resource-group rg-sentinel-soc --workspace-name law-sentinel-soc --query id --output tsv)

az role assignment create --role "Microsoft Sentinel Contributor" \
  --assignee-object-id "$ninelives" --assignee-principal-type ServicePrincipal --scope "$workspace"
```

**The playbooks need the API key of NineLives.** Generate it with `openssl rand -hex 32`, set it as `SOAR_API_KEY_SECRET` in `.env`, and store the same value in Azure Key Vault, never in a template or a Logic App:

```bash
az keyvault secret set --vault-name kv-sentinel-soc --name ninelives-soar-api-key --value "<the key>" --output none
```

## 2. Deploy the Audit DCR & Custom Table (`NineLivesAudit_CL`)

Deploy `deploy/sentinel/NineLives-Audit-DCR.json` to provision the Data Collection Endpoint (DCE), custom Analytics table `NineLivesAudit_CL`, and Data Collection Rule (DCR):

```bash
# Azure Monitor wants the rule in the region of the workspace, which can differ from that of the resource group
az deployment group create \
  --resource-group rg-sentinel-soc \
  --template-file deploy/sentinel/NineLives-Audit-DCR.json \
  --parameters WorkspaceName=law-sentinel-soc \
    Location=$(az monitor log-analytics workspace show --resource-group rg-sentinel-soc --workspace-name law-sentinel-soc --query location --output tsv)

# What NineLives has to know, and the rule that it may write to
az deployment group show --resource-group rg-sentinel-soc --name NineLives-Audit-DCR --query properties.outputs

az role assignment create --role "Monitoring Metrics Publisher" \
  --assignee-object-id "$ninelives" --assignee-principal-type ServicePrincipal \
  --scope "$(az deployment group show --resource-group rg-sentinel-soc --name NineLives-Audit-DCR --query properties.outputs.dcrResourceId.value --output tsv)"
```

Complete `.env` with the outputs and the workspace, and start NineLives again with `docker compose up -d`:

```dotenv
SENTINEL_ENABLED=true
SENTINEL_SUBSCRIPTION_ID=<az account show --query id>
SENTINEL_RESOURCE_GROUP=rg-sentinel-soc
SENTINEL_WORKSPACE_NAME=law-sentinel-soc
# dcrImmutableId, dceLogsIngestionEndpoint and auditStreamName
SENTINEL_DCR_IMMUTABLE_ID=dcr-...
SENTINEL_DCE_ENDPOINT=https://dce-ninelives-audit-xxxx.australiaeast-1.ingest.monitor.azure.com
SENTINEL_AUDIT_STREAM_NAME=Custom-NineLivesAudit_CL
```

NineLives sends its ledger every minute. A new role, and the first entries of a new table, can take some minutes. `docker logs ninelives-api` says when Azure refuses something.

## 3. Deploy Microsoft Sentinel Logic App Playbooks

### Playbook A: Auto-Triage Phishing Incidents (`NineLives-AutoTriage-Phishing.json`)
Triggered on Microsoft Sentinel Incident creation. Extracts links, IP addresses, file hashes and domains, and the sender, subject and links of the emails in the incident, runs Cyberbro + pre-flight phishing inspection, optionally spins up an isolated **Firefox** Kasm CE detonation chamber, posts a sanitised comment, and escalates confirmed malicious incidents to `High` severity.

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

Accounts, computers and the names of files are not passed on. Look for them in the incident.

### Playbook B: Malware alerts and threat intelligence (`NineLives-Malware-Detonation.json`)
Triggered on Microsoft Sentinel Alert creation (file hashes, links and IP addresses). Enriches hashes via Cyberbro, opens the link of the alert in a chamber with **TorBrowser** (or Firefox), and uploads confirmed malicious/suspicious IoCs back to Sentinel Threat Intelligence.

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

**It does not run the malware.** NineLives never sees the file, only its hash and what threat intelligence knows of it. An alert without a link starts no chamber, and the case says that the file was not seen.

The playbook looks up the alert's incident, and NineLives writes the results to it. An alert without an incident is triaged in NineLives only.

### Roles for playbooks A and B

Each playbook has an identity of its own. Give both the API key and the incidents:

```bash
for playbook in NineLives-AutoTriage-Phishing NineLives-Malware-Detonation; do
  id=$(az deployment group show --resource-group rg-sentinel-soc --name "$playbook" --query properties.outputs.playbookPrincipalId.value --output tsv)
  az role assignment create --role "Key Vault Secrets User" --assignee-object-id "$id" --assignee-principal-type ServicePrincipal \
    --scope "$(az keyvault show --name kv-sentinel-soc --query id --output tsv)"
  az role assignment create --role "Microsoft Sentinel Responder" --assignee-object-id "$id" --assignee-principal-type ServicePrincipal --scope "$workspace"
done
```

The first line works when the vault has the permission model *Azure role-based access control*. For one with access policies, use `az keyvault set-policy --name kv-sentinel-soc --object-id "$id" --secret-permissions get`.

### Playbook C: Emails That Users Report (`NineLives-Reported-Email.json`)

::: warning Upgrading from v1.1.0 or v1.1.1
Redeploy `deploy/sentinel/NineLives-Reported-Email.json` in Azure after upgrading the container image. Without redeploying this Logic App template, a large campaign of identical reports can delay newer, unrelated reports by several hours.
:::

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

To have a report analysed again, upload it by hand. When you only remove its category, the next run finds the case that is there and marks the email with its verdict. While NineLives is down or does not accept the key, no report is touched and no attempt counts. Reports of the last seven days are picked up afterwards, and older ones are not, so nothing happens to what is in the mailbox from before.

One run analyses 10 reports, which is 120 an hour. Some are the oldest that wait and some the newest unread, so a new report does not wait behind hundreds of copies of an older one. While more reports arrive than a run takes, some of them wait. For more, redeploy with `MaxReportsPerRun=30` (50 at most) or `IntervalMinutes=2`, within what a run can finish before the next one starts.

**In a campaign, everybody reports the same email.** Each report is a case with a verdict and reporter reply of its own, because the sender decides how much two emails look alike, and a page behind a link can change between two reports. In the queue, **Group identical reports** (on by default) collapses identical untouched or jointly handed-over open reports of one campaign into a single row so analysts can inspect, hand over with a shared note, or close them together without drowning in duplicates, while differing emails and reporter messages stand out separately. When you close one case in its drawer, the console also offers to close the other open reports with the exact same email and verdict. Everything in the two emails has to be the same, also pictures and attachments, apart from the name of the person who has reported it and the end of links to ordinary sites. A case that a colleague has taken, noted something in individually, or launched a chamber for is not grouped or offered, and neither is one with which the reporter has written something, also in the subject.

What somebody writes with a report, such as "I have entered my password", is shown directly in the queue and at the top of the case (as well as under **Activity**).

A case is named after the reported email when the report itself says nothing, as those of Outlook do. **Reported by** in its history comes from the sender of the report. *(unverified sender)* means that neither DMARC nor your Exchange vouches for it, or that your domains are not in `Defender__ProtectedDomains`.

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

## 4. What each identity may do

The steps above have assigned all of these. This is for whoever has to approve them.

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

`SentinelHmacValidator` performs constant-time comparison (`CryptographicOperations.FixedTimeEquals`) and accepts each signature once (`401 Unauthorized` after that). The list of seen signatures is in memory, so after a restart a request can be repeated until its timestamp is more than five minutes old. A client that retries must therefore sign again with a new timestamp, not repeat the request as it was.

### Retries

Logic Apps retries a call that times out. NineLives stores the case before it runs any check, and finishes the first request even after Logic Apps stops waiting. Checks run at the same time and stop after `Sentinel__TriageTimeoutSeconds` (75). A link that never answers is listed as not assessed, and does not hold up the case. For 10 minutes, the same incident returns the existing case when it brings no new indicator, whatever else has changed. An incident without any indicator has to have the same text. So a retry does not create a second case, comment or detonation session. A retry can repeat a failed comment or a launch that definitely failed. Another alert in the same incident with an indicator of its own gets its own case. Run the playbook again after that to triage the incident afresh.

If `detonationError` says the provider may have started the session, pause retries and [verify the missing ID](/actions/detonation-chambers#record-a-provider-check). A repeated delivery cannot launch a replacement while any earlier launch for this case remains uncertain. A recorded provider check or successful automatic cleanup clears that attempt. Within the 10-minute window, retry the same incident with the original link and `autoLaunchDetonation` enabled. When all earlier launches failed and all are resolved, look for one running chamber on the existing case. The check itself starts nothing. If any chamber has a status other than **Failed**, a retry skips the replacement and may return no error. Check **Unconfirmed workspaces** for outstanding launches even when `detonationError` is absent. If an error remains, check the latest failed launch before trying again. After 10 minutes search the queue for the incident ID first, because a new delivery can create a separate case.

### Which indicators are published

**When an analyst has closed the case as a true positive and named the malicious indicators, exactly these are published,** with a confidence of 95. When a script has named them, the confidence is the risk score of the case. What was published before and is not among them is deleted with the next write-back.

Otherwise the checks decide. A `Malicious` case, or a `Suspicious` one with a risk score of 60 or more, publishes indicators to Sentinel threat intelligence for 30 days. A phishing email also contains genuine links of the brand it imitates, so each indicator needs its own evidence:

| Indicator | Published when |
| :--- | :--- |
| URL | Its inspection was malicious or suspicious, or a Cyberbro engine calls it malicious |
| Domain | It hosts a URL whose inspection was malicious and did not redirect to another site, or a Cyberbro engine calls it malicious |
| IP address | A Cyberbro engine calls it malicious |
| File hash | It belongs to a file analysed as malicious or suspicious, or a Cyberbro engine calls it malicious. The hash of an email itself does not count, because each copy is different. |

These are never published, whatever the evidence:

- your domains in `Defender__ProtectedDomains` (this applies even when Defender is disabled) and the NineLives portal
- private and reserved addresses, and public DNS resolvers
- whole shared platforms such as `microsoft.com`; a specific page on one can be, and so can the site of one customer at a hoster, such as `fabrikam-login.pages.dev`
- email addresses, because NineLives cannot tell a sender from a recipient
- anything from a case closed as a false or benign positive

When a case is closed as a false positive or as harmless, write it back once more: NineLives deletes the indicators that it has published for it.

A case publishes at most 50 indicators. Writing a case back again adds a comment and publishes only indicators that Sentinel does not have yet. STIX exports need the same evidence for each indicator, but also have those of a `Suspicious` case with a risk below 60. In both, an indicator is valid for 30 days: in Sentinel from the write-back, in a STIX export from the last change of the case. Export the case again to renew them. A link is published as a browser sends it: without what follows a `#`, which often is the address of the victim and which no log has, and without a user name. **Set your own domains before you enable Sentinel**; NineLives warns at startup when none are set.

## 6. KQL Analytics & Hunting Pack (`deploy/sentinel/kql/ninelives-hunting.kql`)

The file has seven topics with ten queries, because number 5 has three and number 7 has two. Copy each query into a scheduled analytics rule or a hunting query of its own. Nothing alerts you before you have done that:

| # | Rule / Hunting Query | Severity | Detection Focus |
| :---: | :--- | :---: | :--- |
| **1** | **SSRF & Blocked Internal Network Probe Attempts** | High | Alerts on `phishing.inspect.blocked_ssrf` events targeting RFC1918 / IMDS / loopback. |
| **2** | **SAML 2.0 / XSW / Replay Authentication Anomalies** | High | Alerts on spikes or malformed `saml.acs.rejected` assertions and `sentinel.ingest.rejected` webhooks. |
| **3** | **Tamper-Evident Audit Hash Chain Integrity Break** | High | Independently verifies `prev(EntryHash) == PreviousHash` across `SequenceId` in `NineLivesAudit_CL`, and passes on what NineLives reports as `audit.chain.broken`. Set **Lookup data from the last** to 14 days. |
| **4** | **High-Risk / Malicious Detonations & Burn Audit Trail** | Hunting | Correlates malicious cases with their `chamber.launch` and `chamber.burn` events. |
| **5** | **Active Detonation Chamber Abuse & Orphan Detection** | Medium | Flags more than five launches by one person in 15 minutes, chambers that were not burned within 65 minutes and got neither more time nor a quarantine, and launches that Kasm did not answer. |
| **6** | **NineLives STIX TI Correlation vs Live DNS Telemetry** | Hunting | Joins indicators published by NineLives (`ThreatIntelIndicators`) against DNS logs. |
| **7** | **What an Administrator Does Not Do Every Day** | Medium | Reports deleted cases, restored backups, lifted blocks and emails that were put back, each with who and why, and a start of NineLives that lets others in than before, such as a new API key or group. Run both once an hour, and set **Lookup data from the last** to 14 days. |

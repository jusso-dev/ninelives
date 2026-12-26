# SoarAutomation Role Guide (Headless SOAR)

<RoleBadges
  :roles="['SoarAutomation']"
  :permissions="['artifacts:analyze', 'audit:read', 'cases:create', 'cases:read', 'cases:update', 'chambers:burn', 'chambers:launch', 'chambers:read', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:ingest', 'sentinel:writeback']"
  label="Role:"
/>

**`SoarAutomation`** (Entra ID App Role: `NineLives.SoarAutomation`) is a dedicated **headless workload identity** engineered for **Microsoft Sentinel Logic Apps** and automated SOAR pipelines.

It can ingest Sentinel incidents, create cases, run phishing URL inspection, enrich IoCs through Cyberbro, analyse artefacts, provision and burn ephemeral detonation chambers, and write findings + STIX 2.1 indicators back to Sentinel—while **intentionally omitting** interactive KasmVNC browser access (`chambers:access`), CEF export (`audit:export`), workspace quarantine (`chambers:quarantine`), and RBAC/DCR admin controls.

## What Uses This Role

Three playbooks come with NineLives, and all three use this role. [Sentinel & SOAR](/integrations/sentinel-soar) explains how to install them:

| Playbook | Starts | Calls |
| :--- | :--- | :--- |
| `NineLives-AutoTriage-Phishing` | For a Sentinel incident | `sentinel/incidents/ingest` |
| `NineLives-Malware-Detonation` | For a Sentinel alert | `sentinel/incidents/ingest` |
| `NineLives-Reported-Email` | Every few minutes, for emails that people reported in Outlook | `artifacts/analyze` |

## Why `chambers:access` Is Intentionally Omitted

::: important Least-Privilege Design Principle
An automated SOAR playbook or compromised Logic App API key should **never** be able to mint interactive KasmVNC session tokens (`POST /api/v1/chambers/{id}/token`) or pass browser `forward_auth` (`GET /api/v1/chambers/{id}/authorize`). `SoarAutomation` can pre-stage a disposable chamber (`chambers:launch`) and clean it up (`chambers:burn`), while only a SAML-authenticated human [`DetonationOperator`](/roles/detonation-operator) or [`PlatformAdmin`](/roles/platform-admin) can interactively connect to the live browser stream.
:::

## Granted Permissions (13 of 22)

| Permission | Automated SOAR Purpose |
| :--- | :--- |
| `sentinel:ingest` | Invoke `POST /api/v1/sentinel/incidents/ingest` (in addition to or paired with HMAC-SHA256 webhook verification). |
| `sentinel:writeback` | Post sanitised Markdown triage comments and STIX 2.1 Threat Intelligence indicators back to Microsoft Sentinel. |
| `cases:read`, `cases:create`, `cases:update` | Create and query cases, and assign, annotate or close them. |
| `defender:hunt` | Search Defender XDR for who already met a case's indicators, and for copies of its emails. |
| `inspect:url` | Execute automated SSRF-guarded URL redirect & TLS pre-flight inspection on Sentinel URL entities. |
| `enrich:cyberbro` | Submit extracted incident IoCs to the internal Cyberbro CTI engine. |
| `artifacts:analyze` | Run in-memory static analysis on suspicious attachments forwarded by playbooks. |
| `chambers:read`, `chambers:launch`, `chambers:burn` | Pre-provision ephemeral browser chambers for high-severity incidents and tear them down programmatically. |
| `audit:read` | Verify audit chain health and scrape Prometheus `/metrics`. |

## Authentication Modes for `SoarAutomation`

`SoarAutomation` workloads authenticate in one of two ways. Use one of them. With a valid API key, the signature is not checked, so sending both does not make a request safer:

### 1. Timestamped HMAC-SHA256 Webhook Signatures (clients that can sign)
Logic Apps has no HMAC function, so the shipped playbooks use the API key below. Signed calls to `POST /api/v1/sentinel/incidents/ingest` include:
- `X-NineLives-Timestamp`: Unix epoch seconds or ISO-8601 UTC timestamp (enforced within a ±5-minute clock skew window).
- `X-NineLives-Signature`: `sha256=<64-char-lowercase-hex>` computed as `HMAC-SHA256(Sentinel:WebhookHmacSecret, "{timestamp}.{rawRequestBody}")`.

NineLives validates signatures in constant time (`CryptographicOperations.FixedTimeEquals`) and caches every accepted signature/nonce in a **single-use replay cache (`TM-05`)**. Replaying the identical request even 1 second later is rejected with **HTTP `401 Unauthorized`**.

When authenticated solely via valid HMAC, NineLives synthesises an audited principal:
- `Subject`: `sentinel-playbook`
- `Email`: `sentinel-soar@azure.local`
- `Roles`: `["SoarAutomation"]`
- `AuthMethod`: `SentinelHMAC`

### 2. Scoped API Key (`X-Api-Key`, used by the Sentinel playbooks)
Configure scoped automation keys in `Security:ApiKeys` (stored in Azure Key Vault):

```json
{
  "Security": {
    "ApiKeys": [
      {
        "Name": "sentinel-soar-playbook",
        "Secret": "<32-byte-random-hex-from-key-vault>",
        "Roles": ["SoarAutomation"]
      }
    ]
  }
}
```

Pass the key via the `X-Api-Key` header on any permitted REST endpoint (no CSRF cookie check is required for API-key-authenticated requests).

## Example: Send an Email as It Is

A script can send an email file without encoding it. The answer has the `verdict`, the `riskScore` and the findings, and a case is created:

```bash
curl -sS -X POST "https://soar.example.com/api/v1/artifacts/analyze?fileName=report.eml&runPhishingInspection=false" \
  -H "X-Api-Key: $NINELIVES_API_KEY" \
  -H "Content-Type: message/rfc822" \
  --data-binary @report.eml | jq '{verdict, riskScore, findings}'
```

## Example: Signed Sentinel Incident Ingestion Call

```bash
BODY='{"incidentId":"inc-2026-4918","incidentNumber":4918,"title":"O365 OAuth Phishing Lure","severity":"High","entities":[{"kind":"Url","value":"hxxps://login-m365-verify[.]xyz/oauth"}],"autoLaunchDetonation":true,"browserProfile":"Firefox","writeBackToSentinel":true}'
TS=$(date -u +%s)
SIG="sha256=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SENTINEL_WEBHOOK_HMAC_SECRET" | awk '{print $2}')"

curl -sS -X POST "https://soar.example.com/api/v1/sentinel/incidents/ingest" \
  -H "Content-Type: application/json" \
  -H "X-NineLives-Timestamp: ${TS}" \
  -H "X-NineLives-Signature: ${SIG}" \
  -d "$BODY" | jq
```

## Explicitly Blocked Actions (HTTP `403 Forbidden`)

| Blocked Capability | Blocked Endpoint(s) | Reason |
| :--- | :--- | :--- |
| Interactive browser access | `POST /api/v1/chambers/{id}/token`, `GET /api/v1/chambers/{id}/authorize` | Headless workloads must never access interactive KasmVNC sessions. |
| Workspace quarantine & release | `POST /api/v1/chambers/{id}/quarantine`, `/{id}/release` | Containment holds are exclusive to `PlatformAdmin`. |
| CEF audit export | `GET /api/v1/audit/export/cef` | Audit exports are restricted to human analysts/admins. |
| RBAC matrix & DCR audit shipping | `GET /api/v1/rbac/matrix`, `POST /api/v1/audit/ship-sentinel` | Platform governance is exclusive to `PlatformAdmin`. |

See the **[Microsoft Sentinel SOAR Integration Guide](/integrations/sentinel-soar)** for deployable Logic App ARM templates (`NineLives-AutoTriage-Phishing.json`, `NineLives-Malware-Detonation.json`) and Managed Identity RBAC setup.

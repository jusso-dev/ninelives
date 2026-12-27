# SoarAutomation

<RoleBadges
  :roles="['SoarAutomation']"
  :permissions="['artifacts:analyze', 'audit:read', 'cases:create', 'cases:read', 'cases:update', 'chambers:burn', 'chambers:launch', 'chambers:read', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:ingest', 'sentinel:writeback']"
  label="Role:"
/>

For playbooks and scripts, not for people. It can take in incidents, check files and links, work on cases, and start and burn chambers.

It cannot look into a chamber. A stolen API key must not lead into a browser that somebody is working in, so only a [DetonationOperator](/roles/detonation-operator) or a [PlatformAdmin](/roles/platform-admin) can open one. It cannot export the ledger, quarantine a chamber, or do anything else that belongs to an administrator either.

## What uses this role

Three playbooks come with NineLives. [Sentinel & SOAR](/integrations/sentinel-soar) explains how to install them:

| Playbook | Starts | Calls |
| :--- | :--- | :--- |
| `NineLives-AutoTriage-Phishing` | For a Sentinel incident | `sentinel/incidents/ingest` |
| `NineLives-Malware-Detonation` | For a Sentinel alert | `sentinel/incidents/ingest` |
| `NineLives-Reported-Email` | Every few minutes, for emails that people reported in Outlook | `artifacts/analyze` |

[The API](/reference/api) has everything else that a script can do.

## Sign in with an API key

The playbooks use this. Give each of them a key of its own, so that the ledger tells them apart and you can [replace one](/getting-started/operations#rotating-secrets) without the others:

```json
{
  "Security": {
    "ApiKeys": [
      {
        "Name": "sentinel-soar-playbook",
        "Secret": "<at least 24 random characters>",
        "Roles": ["SoarAutomation"],
        "Permissions": ["sentinel:ingest"]
      }
    ]
  }
}
```

`Permissions` takes away from the role everything that it does not name. Leave it out, and the key can do all that the role allows. Send the key as the header `X-Api-Key`. In the ledger and in the history of a case, the playbook is `sentinel-soar-playbook@automation.ninelives.local`.

## Or sign a request

Clients that can compute an HMAC can sign calls to `POST /api/v1/sentinel/incidents/ingest` instead. Logic Apps cannot, so the playbooks use a key. A signed request has two headers:

- `X-NineLives-Timestamp`: the time, as seconds since 1970 or as `2026-12-31T08:00:00Z`. It may be 5 minutes off at most.
- `X-NineLives-Signature`: `sha256=` and 64 small hexadecimal digits, the `HMAC-SHA256` of `{timestamp}.{body}` with `Sentinel:WebhookHmacSecret` as the key.

Each signature works once, so a request that somebody has recorded cannot be sent again. In the ledger, the caller is `sentinel-soar@azure.local`.

Use one of the two ways. With a valid API key, the signature is not checked, so sending both does not make a request safer.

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

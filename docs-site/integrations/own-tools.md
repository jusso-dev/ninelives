# Connect your own tools

NineLives has [playbooks for Microsoft Sentinel](/integrations/sentinel-soar). Everything else can use the [API](/reference/api): a mail gateway, a ticket system, a firewall, another SIEM. The examples need only `curl` and `jq`.

## First, a key for each tool

Give each tool [a key of its own](/getting-started/operations#a-second-api-key). The ledger then names it, **System** says when it last brought a case, and you can take it away without stopping the others.

| The tool | Role | Limited to these permissions |
| :--- | :--- | :--- |
| sends reported emails | [`SoarAutomation`](/roles/soar-automation) | `artifacts:analyze` |
| sends alerts | `SoarAutomation` | `cases:create` |
| keeps a ticket system in step | `SoarAutomation` | `cases:read`, `cases:update` |
| reads the ledger, such as a SIEM | [`SocViewer`](/roles/soc-viewer) | `audit:read` |
| fetches the block list | No key. It has [a token of its own](#a-list-for-the-firewall). | |

A key with `cases:read` or `audit:read` can read every case or the whole ledger. Keep it like the password of an administrator.

```bash
export NINELIVES=https://soar.example.com
export NINELIVES_API_KEY=...   # from a file that only the tool can read
```

## An alert becomes a case

```bash
curl -fsS -X POST "$NINELIVES/api/v1/cases" \
  -H "X-Api-Key: $NINELIVES_API_KEY" -H "Content-Type: application/json" \
  -d "$(jq -n --arg title "$TITLE" --arg text "$TEXT" --arg id "$ALERT_ID" \
        '{title: $title[0:500], rawInput: $text, externalId: $id, severity: "High"}')" |
  jq '{caseId, verdict, existing, notChecked: .explanation.notChecked}'
```

`externalId` is what your tool calls the alert. [With the same one, you get the same case](/reference/api#one-case-for-each-alert), so repeat a request as often as you like. The answer comes after the checks, which can take a minute or two when a site or a service is slow.

## A mail gateway sends reported emails

Send the email as it is, with its headers. NineLives finds the report of a colleague and the email inside it by itself.

```bash
curl -fsS -X POST "$NINELIVES/api/v1/artifacts/analyze?externalId=$(jq -rn --arg id "$MESSAGE_ID" '$id | @uri')" \
  -H "X-Api-Key: $NINELIVES_API_KEY" -H "Content-Type: message/rfc822" --data-binary @report.eml |
  jq '{caseId, caseVerdict, reasons: [.explanation.reasons[].text], notChecked: .explanation.notChecked}'
```

`Unknown` is not an all-clear. It means that something could not be checked, and `notChecked` says what.

## A ticket system follows the cases

Ask every few minutes for what has changed, and remember both the timestamp (`updatedAtUtc`) **and** the `caseId` of the last returned case. Passing `changedAfterId` together with `changedAfter` guarantees lossless pagination even if multiple cases share the exact same `updatedAtUtc` timestamp (for example during a bulk campaign update) at a 200-case page boundary:

Create a writable cursor directory owned by the sync job user once before running the loop (for example `sudo install -d -m 700 -o ticket-sync /var/lib/ticket-sync`), then poll:

```bash
cursor=/var/lib/ticket-sync/last-change
since=$(awk 'NR==1' "$cursor" 2>/dev/null || true)
since=${since:-$(date -u +%Y-%m-%dT00:00:00Z)}
after_id=$(awk 'NR==2' "$cursor" 2>/dev/null || true)
while :; do
  args=(--get -fsS -H "X-Api-Key: $NINELIVES_API_KEY"
    --data-urlencode "status=all" --data-urlencode "sort=changed"
    --data-urlencode "changedAfter=$since" --data-urlencode "limit=200")
  [ -n "$after_id" ] && args+=(--data-urlencode "changedAfterId=$after_id")
  page=$(curl "${args[@]}" "$NINELIVES/api/v1/cases/queue") || exit 1
  count=$(jq '.cases | length' <<<"$page")
  [ "$count" -eq 0 ] && break
  jq -c '.cases[] | {caseId, title, status, assignedTo, severity, classification, externalId, updatedAtUtc}' <<<"$page"
  since=$(jq -r '.cases[-1].updatedAtUtc' <<<"$page")
  after_id=$(jq -r '.cases[-1].caseId' <<<"$page")
  printf '%s\n%s\n' "$since" "$after_id" > "${cursor}.tmp" && mv "${cursor}.tmp" "$cursor" || exit 1
  [ "$count" -eq 200 ] || break
done
```

If your sync job is offline for a day and needs to catch up on thousands of changed cases, handle `429` and `503` by sleeping for `Retry-After` seconds (just like the [SIEM collector loop](/actions/audit-and-compliance#read-the-ledger-into-another-siem)), and upsert tickets idempotently by `caseId` + `updatedAtUtc`.

To write back, read the case, and send how long its history was. When somebody has changed the case in between, you get `409` and nothing is overwritten:

```bash
case=$(curl -fsS -H "X-Api-Key: $NINELIVES_API_KEY" "$NINELIVES/api/v1/cases/$CASE_ID")
curl -fsS -X PATCH "$NINELIVES/api/v1/cases/$CASE_ID" \
  -H "X-Api-Key: $NINELIVES_API_KEY" -H "Content-Type: application/json" \
  -d "$(jq -n --argjson seen "$(jq '.activity | length' <<<"$case")" --arg text "Ticket INC-7 is solved." \
        '{comment: $text, assignedTo: "ana@contoso.com", expectedActivityCount: $seen}')" | jq '{caseId, assignedTo}'
```

A case that a person has closed stays as they have closed it: an API key receives `409` with `error: "CaseClosedByAnalyst"` (distinct from optimistic-concurrency `error: "CaseChanged"`) if it tries to alter `status`, `assignedTo`, `severity`, `classification`, `isReporterAnswered`, or `maliciousIndicators` on a human-closed case. **Do not retry `CaseClosedByAnalyst` in a loop** — instead, either skip the update or send a note-only `PATCH` (`{ "comment": "..." }`) so your script's enrichment or reply confirmation is not lost:

```bash
resp=$(curl -sS -w '\n%{http_code}' -X PATCH "$NINELIVES/api/v1/cases/$CASE_ID" \
  -H "X-Api-Key: $NINELIVES_API_KEY" -H "Content-Type: application/json" \
  -d "$(jq -n --argjson seen "$(jq '.activity | length' <<<"$case")" --arg text "Enrichment finished." \
        '{severity: "Low", comment: $text, expectedActivityCount: $seen}')") || exit $?
code=$(tail -n1 <<<"$resp"); body=$(sed '$d' <<<"$resp")
if [ "$code" = "409" ] && [ "$(jq -r '.error // empty' <<<"$body")" = "CaseClosedByAnalyst" ]; then
  # Human analyst already closed the case — record the note only instead of retrying the field change.
  curl -fsS -X PATCH "$NINELIVES/api/v1/cases/$CASE_ID" \
    -H "X-Api-Key: $NINELIVES_API_KEY" -H "Content-Type: application/json" \
    -d '{"comment":"Enrichment finished (case already closed by analyst)."}' >/dev/null
elif [ "$code" -lt 200 ] || [ "$code" -ge 300 ]; then
  # Handle other failures (such as 409 CaseChanged, 401, 429, or 503) using the table below.
  printf 'PATCH failed with HTTP %s: %s\n' "$code" "$body" >&2
  exit 1
fi
```

Your own change comes back in the next round as well. Compare before you write, or the two systems answer each other for ever.

## A list for the firewall

When analysts close a case as a true positive, they say [which of its indicators are malicious](/actions/investigation-cases#work-on-it). NineLives offers these as a list that a firewall or a proxy fetches by itself. An indicator stays on it for 30 days after the decision, and is gone as soon as somebody opens the case again or finds it harmless. Your own domains, the names of shared platforms and internal addresses never get onto it, and neither does anything from a case that a script has closed, or that was closed before version 1.1. A single page on a shared platform can, such as a form.

1. Set a token in `.env` and run `docker compose up -d`. It opens the list and nothing else.

```bash
SECURITY_BLOCK_LIST_TOKEN=<openssl rand -hex 32>
```

2. Give the firewall one address for each type. It signs in with any name and the token as the password, or with `Authorization: Bearer`.

| List | Address |
| :--- | :--- |
| IP addresses | `/api/v1/block-list?type=ip&format=text` |
| Domains | `/api/v1/block-list?type=domain&format=text` |
| Links | `/api/v1/block-list?type=url&format=text` |
| Links without `https://` | `/api/v1/block-list?type=url&format=text&scheme=false` |

```bash
curl -fsS -u "firewall:$SECURITY_BLOCK_LIST_TOKEN" "$NINELIVES/api/v1/block-list?type=url&format=text&scheme=false"
```

Palo Alto Networks calls this an external dynamic list, and Fortinet an external threat feed. Look up there how a line has to look, and how many lines your model takes. Links are listed as a proxy sees them: without a user name, and without what follows a `#`. One that contains `*` or `^` is left out, because firewalls take these for "anything". `days=7` makes the list shorter.

3. Before replacing the feed, check for HTTP 200 and `X-NineLives-Truncated: false`. Include `-i` in the example above to inspect the headers, keeping those lines out of the feed. If the firewall ignores headers, validate the response in a collector first. For JSON (the default), a reader with `cases:read` or the dedicated token can check `truncated` in the body. Text requires one type. URLs keep their scheme by default.
4. A `true` flag means more than 50,000 cases matched the initial query or more than 10,000 distinct eligible indicators matched the feed. Even an empty response can be partial. The separate publication policy allows up to 50 indicators per case. A complete empty feed clears the list.
5. On error, a missing flag (including older servers) or a partial result, keep the last complete feed temporarily and alert the operator. Check for stripped headers and review stale blocks for expiry or reversed decisions. Split by type first. Shorten `days` (default 30, range 1–365) only if that shorter period covers your agreed policy. Escalate any remaining gap. No new setting is required on upgrade.

::: warning One wrong click blocks a site for everybody
Whoever may close cases decides what is on the list. Start with a rule that only logs, and look at what it would have blocked. For the devices of your colleagues, [Microsoft Defender](/integrations/defender) asks for a reason and a second confirmation.
:::

## The ledger goes into another SIEM

See [Read the ledger into another SIEM](/actions/audit-and-compliance#read-the-ledger-into-another-siem) for the atomic, rate-limit-aware catch-up loop using `GET /api/v1/audit?afterSequenceId=...` (recommended over ad-hoc CEF exports, which log an `audit.export` entry per call and may emit a `# INCOMPLETE:` trailer if a human session ends mid-stream). To be told when a source is silent, [watch the metrics](/getting-started/operations#monitoring).

## When a request fails

| Answer | What the tool should do |
| :--- | :--- |
| No answer, `502`, `503` with `Retry-After`, `429` | Wait and repeat, for `429` and `503` after the seconds in `Retry-After`. With an `externalId`, that makes no second case. |
| `409` (`CaseChanged`) | Read the case again and decide anew (with the updated `expectedActivityCount`). |
| `409` (`CaseClosedByAnalyst`) | Do not repeat the field change. A human analyst has closed the case; send a `comment`-only `PATCH` if you need to record a note. |
| `400`, `404`, `413`, `415` | Do not repeat. `message` says what is wrong, for a person. |
| `401`, `403`, `503` without `Retry-After` | Do not repeat. Tell whoever runs NineLives. |

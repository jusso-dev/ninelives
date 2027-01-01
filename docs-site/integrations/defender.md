# Microsoft Defender

NineLives connects a verdict to your own tenant: it finds who already met a case's indicators, states that in the Sentinel incident, and lets a `PlatformAdmin` block chosen indicators on every managed device.

<ScreenshotFigure
  src="/screenshots/21-exposure-and-response.png"
  alt="The Response tab with the devices and users that met the indicators, and the mailboxes that have the email"
  title="Response"
  caption="Who had contact with the indicators, and who has the same email. Below that, you block indicators and see the blocks with their last day."
  :roles="['PlatformAdmin']"
/>

::: warning Not tried in a real tenant yet
The searches, blocks and removals were tested with stand-ins that answer as Microsoft's documentation says. Try each of them with a harmless case before you rely on it.
:::

## 1. Grant permissions

NineLives uses the same managed identity or app registration as the [Sentinel integration](/integrations/sentinel-soar). Add these **application** permissions and grant admin consent:

| API | Permission | Used for |
| :--- | :--- | :--- |
| Microsoft Graph | `ThreatHunting.Read.All` | Searching Defender XDR telemetry |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Creating and removing block indicators. Omit it if NineLives must not block anything. |
| Microsoft Graph | `SecurityAnalyzedMessage.ReadWrite.All` | Removing copies of an email from mailboxes, and putting them back. Omit it unless you [want this](#_5-remove-the-copies). |

The portal cannot do this for a managed identity. These commands work for both kinds, and need a **Privileged Role Administrator**:

```bash
# For a managed identity, take its object ID from the page "Identity" of the machine
ninelives=$(az ad sp show --id <appId> --query id --output tsv)

grant() {
  api=$(az ad sp show --id "$1" --query id --output tsv)
  role=$(az ad sp show --id "$1" --query "appRoles[?value=='$2'].id" --output tsv)
  az rest --method POST --url "https://graph.microsoft.com/v1.0/servicePrincipals/$ninelives/appRoleAssignments" \
    --body "{\"principalId\": \"$ninelives\", \"resourceId\": \"$api\", \"appRoleId\": \"$role\"}"
}
grant 00000003-0000-0000-c000-000000000000 ThreatHunting.Read.All   # Microsoft Graph
grant fc780465-2017-40d4-a0c5-307022471b92 Ti.ReadWrite.All         # WindowsDefenderATP
# Only to remove emails from mailboxes:
# grant 00000003-0000-0000-c000-000000000000 SecurityAnalyzedMessage.ReadWrite.All
```

`WindowsDefenderATP` is only in tenants that use Defender for Endpoint. Azure can take up to a day to notice a new permission of a managed identity that is already in use.

## 2. Enable it

```dotenv
DEFENDER_ENABLED=true
# Your primary domain. NineLives never blocks it or its subdomains.
DEFENDER_PROTECTED_DOMAIN=contoso.com
```

The identity settings (`SENTINEL_USE_MANAGED_IDENTITY`, or `SENTINEL_TENANT_ID`, `SENTINEL_CLIENT_ID` and `SENTINEL_CLIENT_SECRET`) apply even when `SENTINEL_ENABLED=false`. Add more protected domains with `Defender__ProtectedDomains__1` and so on.

## 3. Find who is affected

Open a case, choose **Response**, then **Search Defender** (`defender:hunt`). NineLives searches the last 30 days of:

- files on devices and email attachments, by hash
- network connections, by address and domain
- links clicked in email, Teams and Office apps, and links received by email

Incidents ingested from Sentinel are searched automatically, and the incident comment states how many devices and users had contact, because they opened a link, connected or have the file, and how many only received an email.

::: warning A search with zero results does not establish safety
Only the Defender products your tenant is licensed for can be searched. Your own domains and shared platforms such as `sharepoint.com` are searched by full URL, never by domain, because every user would match. As soon as a case has something suspicious, pages found harmless on these sites are left out, and so are harmless pictures, because signatures have both. Check the skipped indicators and reasons in **Response**. A match count applies only to the terms searched and the data available in that time window.
:::

### Read search coverage

1. In **Response**, use **Search Defender** for contacts or **Search Mailboxes** for email copies. Both require `defender:hunt`. Defender is off by default (`DEFENDER_ENABLED=false`). The lookback defaults to 30 days (`DEFENDER_HUNT_LOOKBACK_DAYS`, limited to 1–30).
2. Check the time and scope next to the result. A missing search, refusal or absent result list gives no reliable answer. Mailbox rows missing identifiers are counted separately. Usable rows remain visible. If none are usable, the search outcome is unknown. Only an explicit empty result list counts as a successful zero. Check licensing, permissions and service status before retrying. A failed mailbox refresh may still list earlier copies. Review the warning before acting.
3. Check the input limits. Each search uses up to 100 terms per kind. The mailbox query counts extra message IDs, sender and subject pairs, malicious hashes, suspicious hashes and web terms separately from missing or incomplete identifiers. Older mailbox searches have no saved term count. Run a new search to measure it.
4. Check the row limits separately. The hunt retains 200 sightings and the mailbox search retains 500 results. An earlier removal may remain visible for recovery. If a limit was reached, investigate omitted terms or narrower time ranges in Defender before drawing a conclusion. Repeating the same query does not raise a limit.

![Mailbox search with no returned copies and two omitted search terms](/screenshots/30-search-coverage.png)

## 4. Find copies of an email

One person reports a phishing email, and others have it in their mailbox, too. **Search Mailboxes** (`defender:hunt`) finds them through the advanced hunting tables of Defender for Office 365, `EmailEvents`, `EmailAttachmentInfo` and `EmailUrlInfo`. They need Plan 2, which is a part of Microsoft 365 E5. The search only reads and needs no other permission than the one for hunting.

NineLives looks for the message ID of the email, for its sender together with its subject, and for files and links of the case that were found malicious or suspicious. The list says which of them matched. A copy is **certain** when it has the same message ID, sender and subject, and when your mail server came to the same clear result about the sender of both (DMARC passed or failed). An email from outside with the same malicious file is certain, too. Look at all others before you act: whoever has received a harmless email can write its message ID, sender and subject into a forged one.

- For a report of a confirmed colleague, NineLives looks for the email that is attached to it. A colleague who sends an email on as text keeps its message ID out of the case, so then only the sender and the subject of the original are searched for. Ask for the original as an attachment.
- When somebody outside has attached one email to another, both are searched for and neither is certain, because the attached one can be a harmless email of a partner.
- An email with a forged address of your own organisation is not searched for by sender and subject, because that would find the real emails, too.
- Emails that were never delivered to a mailbox, for example because they are in quarantine, are in the list and marked.
- The list ends at 500 copies. Those that can be certain come first, and those that you have removed come last. After removing the first 500, search again for the rest.
- The [report](/actions/investigation-cases) and the comment in Sentinel say how many certain copies there were and how many were removed. Any uncertain (`Not certain`) copies that an administrator removed or put back are also listed in **Who got the email** and **What was done** in the exported HTML report.

## 5. Remove the copies

This is **off by default**, because it changes the mailboxes of everybody. Grant `SecurityAnalyzedMessage.ReadWrite.All` and set:

```dotenv
DEFENDER_EMAIL_REMOVAL=true
```

A `PlatformAdmin` (`defender:block`) then selects copies in the list, gives a reason, reviews and confirms. NineLives selects only the certain ones beforehand. It asks Defender for a **soft delete**: the email disappears from the mailbox, and its recipient and an administrator can still restore it. NineLives never deletes an email for good.

- **Put Back** next to a removed email has Defender move it to the inbox again. When you close a case as a false positive, NineLives offers this for all emails that it had removed.
- **No duplicate removals within or across cases:** If another administrator has already removed a copy — either in this case or in another case from the same campaign (even if that other case is already closed) — and Defender confirmed it without a later successful search (>1 hour afterward) finding it still in the mailbox, NineLives refuses the request with `400`, naming who removed it, when, and (when in another case) which case ID, refreshes the list in the console, and keeps your typed reason in place. Nothing is removed if any selected copy is refused. If the earlier removal was put back, went unconfirmed, or is contradicted by a fresh successful search more than an hour later, removal is allowed again.
- **Warning before removing a benign email:** If NineLives judged the email `Benign` (and the case is not closed as a `TruePositive`), the confirmation step warns explicitly before proceeding, guarding against a user reporting a colleague's legitimate email to have it removed.
- Only emails that the last search of the case has found can be removed, never one by its name. Emails in quarantine or outside of Microsoft 365 cannot be removed.
- Defender works on a request for some minutes and does not report back. Follow the link to its action center, or search the mailboxes again after an hour. An email that is still there by then is marked and can be selected again.
- When the answer of Defender is missing, the email counts as removed but not confirmed, so that you can put it back.
- A closed case is not deleted while its emails can be restored, which is 30 days at most.
- Every request is in the audit ledger as `defender.email.remove` or `defender.email.return`, with all recipients and the reason.
- What the sender of an internal email has in the folder for sent emails stays there.

::: warning This permission can do more than NineLives does
`SecurityAnalyzedMessage.ReadWrite.All` also allows to delete emails for good, in every mailbox, and Microsoft offers no smaller one. Whoever takes over the machine of NineLives could use it. Leave it out if you would rather remove emails in the Defender portal, and use only the list. Microsoft offers this function in its global cloud, but not in those for the US government and China.
:::

## 6. Block an indicator

`PlatformAdmin` only (`defender:block`). Select indicators, give a reason, then review and confirm. After a search, the form shows how many people and devices had contact with each of them, and the confirmation warns when it is many: that can be a site which your organisation needs. URLs, domains and IP addresses are blocked. For file hashes, Defender also quarantines copies it finds.

- Blocks expire after `DEFENDER_INDICATOR_EXPIRY_DAYS` (30 by default).
- Every request is recorded in the audit ledger as `defender.indicator.block`, with the reason and the result.
- To end a block early, click **Remove Block** next to it and say why. When you close a case as a false positive, NineLives offers to remove its blocks, which would otherwise stay until they expire. If another case has blocked the same indicator, it stays blocked for that case. Defender has one entry for each indicator, so this also ends a block that somebody has created for it in the Defender portal.

NineLives refuses to block your protected domains, its own portal, private addresses, public DNS resolvers, and whole shared platforms such as `microsoft.com`, `gmail.com` or `pages.dev`. A specific URL on a shared platform can be blocked, unless only what follows a `#` in it tells the page from the others, as in Gmail or Telegram: browsers do not send that part, so the block would hit everybody. So can the site of one customer at a hoster such as Cloudflare Pages, Azure, S3 or Zendesk, for example `fabrikam-login.pages.dev`, but not one at SharePoint, Okta, Atlassian or Slack, which can belong to a partner. Your own sites there, such as `contoso.zendesk.com`, are protected like your domains. If any selected value is refused, nothing is blocked.

Automation cannot block. `SoarAutomation` can search but does not hold `defender:block`.

Defender for Endpoint enforces network blocks only where [network protection](https://learn.microsoft.com/en-us/defender-endpoint/network-protection) is turned on, and accepts up to 15,000 active indicators per tenant.

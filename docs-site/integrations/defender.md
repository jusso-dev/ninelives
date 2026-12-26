# Microsoft Defender XDR Response

NineLives connects a verdict to your own tenant: it finds who already met a case's indicators, states that in the Sentinel incident, and lets a `PlatformAdmin` block chosen indicators on every managed device.

<ScreenshotFigure
  src="/screenshots/21-exposure-and-response.png"
  alt="Exposure and Response tab listing devices and users that met the indicators, an active Defender block, and indicators that cannot be blocked"
  title="Response"
  caption="Devices and users that met the indicators, active blocks with their expiry, and the reason any indicator cannot be blocked."
  :roles="['PlatformAdmin']"
/>

## 1. Grant permissions

NineLives uses the same managed identity or app registration as the [Sentinel integration](/integrations/sentinel-soar). Add these **application** permissions and grant admin consent:

| API | Permission | Used for |
| :--- | :--- | :--- |
| Microsoft Graph | `ThreatHunting.Read.All` | Searching Defender XDR telemetry |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Creating and removing block indicators. Omit it to keep NineLives read-only. |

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

::: warning "No matches found" is not proof of safety
Only the Defender products your tenant is licensed for can be searched. Your own domains and shared platforms such as `sharepoint.com` are searched by full URL, never by domain, because every user would match. As soon as a case has something suspicious, pages found harmless on these sites are left out, and so are harmless pictures, because signatures have both. Everything else is searched, also what looks harmless, because a phishing page can show something else to a scanner. The result lists anything that was not searched.
:::

## 4. Block an indicator

`PlatformAdmin` only (`defender:block`). Select indicators, give a reason, then review and confirm. After a search, the form shows how many people and devices had contact with each of them, and the confirmation warns when it is many: that can be a site which your organisation needs. URLs, domains and IP addresses are blocked. For file hashes, Defender also quarantines copies it finds.

- Blocks expire after `DEFENDER_INDICATOR_EXPIRY_DAYS` (30 by default).
- Every request is recorded in the audit ledger as `defender.indicator.block`, with the reason and the result.
- To end a block early, click **Remove Block** next to it and say why. When you close a case as a false positive, NineLives offers to remove its blocks, which would otherwise stay until they expire. If another case has blocked the same indicator, it stays blocked for that case. Defender has one entry for each indicator, so this also ends a block that somebody has created for it in the Defender portal.

NineLives refuses to block your protected domains, its own portal, private addresses, public DNS resolvers, and whole shared platforms such as `microsoft.com`, `gmail.com` or `pages.dev`. A specific URL on a shared platform can be blocked. So can the site of one customer at a hoster such as Cloudflare Pages, Azure, S3 or Zendesk, for example `fabrikam-login.pages.dev`, but not one at SharePoint, Okta, Atlassian or Slack, which can belong to a partner. Your own sites there, such as `contoso.zendesk.com`, are protected like your domains. If any selected value is refused, nothing is blocked.

Automation cannot block. `SoarAutomation` can search but does not hold `defender:block`.

Defender for Endpoint enforces network blocks only where [network protection](https://learn.microsoft.com/en-us/defender-endpoint/network-protection) is turned on, and accepts up to 15,000 active indicators per tenant.

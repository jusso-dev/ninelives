# Detonation chambers

<RoleBadges
  :roles="['DetonationOperator', 'PlatformAdmin', 'SoarAutomation', 'SocViewer', 'SocAnalyst']"
  :permissions="['chambers:read', 'chambers:launch', 'chambers:access', 'chambers:burn']"
  label="Roles (Scoped):"
/>

A chamber is a browser on another machine. You see its screen and can use it, but nothing of the page reaches your computer. What it can reach from there is up to you: close your network to the server of Kasm [with a firewall](/getting-started/operations#what-a-browser-session-can-reach) before you open the first page. When you are done, the whole browser is destroyed. NineLives asks Kasm for each session without a persistent profile, so that what a page leaves in one chamber is not there in the next, also when all sessions run as the same Kasm user. It runs in **Kasm Workspaces**, or in Docker with the older [Neko backend](#chambers-of-the-neko-backend).

| You want to | Permission | Roles |
| :--- | :--- | :--- |
| See the chambers | `chambers:read` | Everybody |
| Start one, or give it more time | `chambers:launch` | `DetonationOperator`, `SoarAutomation`, `PlatformAdmin` |
| Look into one | `chambers:access` | `DetonationOperator`, `PlatformAdmin` |
| Burn one | `chambers:burn` | `DetonationOperator`, `SoarAutomation`, `PlatformAdmin` |
| [Quarantine](/actions/workspace-quarantine) one | `chambers:quarantine` | `PlatformAdmin` |

## Start one

- **From a case:** **Open in Chamber** next to a link fills in the case and the link. Below a link you see who has opened it already.
- **For any link:** **Open Link in Chamber** at the top of the page. A link that nobody can click, such as `hxxps://example[.]org`, works as well.
- **Without a link:** **Launch Firefox**, **Launch Chromium** or **Launch Tor Browser** starts a blank browser for 15 minutes. The search (`⌘K`) can do the same.
- **While you create a case:** **Open in a chamber** in [Triage](/actions/phishing-triage). It opens the first link.

<ScreenshotFigure
  src="/screenshots/16-custom-chamber-launch.png"
  alt="The form for a link in a chamber"
  title="Open a link in a chamber"
  caption="The case, the link, the browser and the time."
  :roles="['DetonationOperator', 'PlatformAdmin']"
/>

| Field | Meaning |
| :--- | :--- |
| **Link** | One link. Several are refused, and so are links into your own network. |
| **Case** | The number of the case, whose history then has what was opened, and by whom. Without a number, the chamber belongs to no case. |
| **Browser** | Firefox is the usual one. Take Chromium for pages that need Chrome, and Tor Browser for onion sites or to hide where you are. |
| **Minutes** | Up to 60, unless `Kasm:MaxTtlMinutes` says otherwise. |

It takes some seconds until the browser runs. There are only a few places, five unless you change `Kasm:MaxConcurrentChambers`. When all are taken, the message says who has them and when the next one ends.

::: warning A chamber opens links, not files
NineLives does not keep the files that it analyses, so it cannot put one into a chamber. It reads them without running them, see [files](/actions/artifact-analysis). `sampleSha256` in the API only notes which file a chamber is about. To open a file, upload it to your own sandbox, or use the file transfer of Kasm if your workspace allows it.
:::

## Look at the page

**Open Chamber** shows the browser in a new tab. Keep its address to yourself: with Kasm, whoever has it can use the browser until the session ends or is quarantined.

- Never enter a real password — even if a page inside the chamber claims your NineLives or Microsoft Entra session has expired. A hostile site can render a fake sign-in screen and sees everything you type inside the chamber.
- **How to capture evidence when downloads and clipboard sync are blocked (Neko backend):** Use your workstation's own screenshot tool (for example macOS `Cmd+Shift+4` or Windows `Win+Shift+S`) to capture what the page shows — blocking browser `display-capture` stops the hostile page from recording your screen, not your operating system's screenshot tool. Copy known indicators from the NineLives case tab (not from the chamber), and type any newly observed redirect URL or host from the chamber's address bar into a case note. To inspect a downloaded file safely, submit it to [static artefact analysis](/actions/artifact-analysis) or your own offline malware lab rather than downloading it through the chamber.
- Write down what you saw as a note in the case. The browser and its history will be gone.

<ScreenshotFigure
  src="/screenshots/07-live-kasm-firefox-workspace.png"
  alt="A Firefox in a chamber with the control panel of Kasm"
  title="Firefox in a chamber"
  caption="The panel on the left belongs to Kasm: sound, full screen, clipboard and quality."
  :roles="['DetonationOperator', 'PlatformAdmin']"
/>

<ScreenshotFigure
  src="/screenshots/08-live-kasm-brave-threat-intel.png"
  alt="A Chromium-based browser (Brave) in a Kasm Workspaces chamber"
  title="Chromium-based browser in a chamber"
  caption="The page runs in Kasm. Your browser only gets its picture."
  :roles="['DetonationOperator', 'PlatformAdmin']"
/>

## The list

Each row names the link and the case, who has started the chamber and who has opened it, and its state:

| State | Meaning |
| :--- | :--- |
| **Provisioning** | The browser is starting. You can burn it already. |
| **Running** | The time that is left counts down. Two minutes before the end, the page and the title of its tab warn everybody who has started or opened it. **+15 Minutes** gives it more time, up to 8 hours in all. |
| **Quarantined** | An administrator keeps it as evidence. The row says why and until when. Nobody can open it. |
| **Terminating** | It is being ended, or Kasm has not confirmed that yet. Nobody can open it, and NineLives asks again every 30 seconds. |
| **Burned** | It is destroyed. The row says when, how long it ran, why, and by whom. |
| **Failed** | It did not start, and the row says why. Kasm can still have started a session, see [below](#a-session-that-only-kasm-knows). |

## End it

**Burn Life** destroys the browser with its memory, cookies and downloads, and wipes the stored session access URL from NineLives' database. For the chamber of a colleague, or one that is quarantined, it asks first, because nothing can be brought back.

When a `PlatformAdmin` uses **End Sessions** for a person in **Access control**, NineLives also destroys every `Running` or `Provisioning` chamber that person launched or opened and invalidates all of their previously issued chamber access tokens, cutting off any browser tab that is still streaming immediately. Chambers already `Quarantined` stay locked under quarantine.

A chamber also ends by itself when its time is over. After a crash or restart, NineLives sweeps immediately on startup (and every 30 seconds afterwards) to finish destroying any `Terminating`, expired, or interrupted chambers. When somebody has deleted its session in Kasm, NineLives notices within a minute or so and gives the place to the next one. This needs the permission `Sessions View` for the API key of Kasm.

## What stays

The browser is gone, but the record is not. The history of the case has who started, opened, quarantined and burned it. The [report](/actions/investigation-cases) of the case says the same, with the times. In the [audit ledger](/actions/audit-and-compliance), search for the link or for the number of the chamber.

To start a browser is not to look at the page. So the record keeps both apart, and a link counts as opened only when somebody has opened the chamber.

## A session that only Kasm knows

When Kasm does not answer the request for a session, NineLives cannot know whether it runs. The chamber is `Failed`, and its reason and the ledger name the environment variable `NINELIVES_CHAMBER_ID` of the session to look for. Delete it in Kasm. Otherwise Kasm ends a session by itself when nobody has been connected for an hour, unless the group setting `keepalive_expiration` says something else.

Containers of the Neko backend have a name that NineLives knows beforehand, so it ends these itself.

## Chambers of the Neko backend

Neko opens in the same way, with a link that is valid for five minutes. The link signs you in to the page of the chamber, and the browser in it has already opened the target. Its traffic goes through the egress proxy, and it cannot resolve names by itself. The ad blocker of the Neko image is left out, because it would hide what a hostile page does.

These chambers have the address of the console, so NineLives treats them as hostile. Caddy passes them no cookies, refuses every request arriving from `detonation_net` (`{$DETONATION_NET_CIDR:10.219.3.0/26}`) with `403` so a compromised chamber container cannot reach the console's pages or `/api/*`, and forwards only the response headers that a page needs. Its chamber `Content-Security-Policy` lets their page talk only to its own path, omits `allow-downloads` and `allow-popups` so a compromised chamber cannot push files onto your workstation or open new windows, and refuses redirects; its `Permissions-Policy` blocks `clipboard-read`, `clipboard-write`, and `display-capture` so Neko cannot silently read or overwrite your workstation clipboard on tab focus. Inside each Neko container, NineLives also updates any Firefox, Tor Browser, or Chromium enterprise `policies.json` file present in the image to block pop-ups, browser notifications, password saving, extensions, and (in Chromium) file downloads. A hostile page can still sign you out of the console, but not act as you. If you use another proxy, it has to do the same for `/chambers/*` and block requests from the chamber subnet; the rules are in `deploy/caddy/Caddyfile`.

At start-up (and when an administrator runs **Check Connections** in **System**), NineLives runs a short-lived hardened probe container on `ninelives_detonation_net` to verify that both the host `INPUT` and `DOCKER-USER` firewall rules from [Architecture → Neko chambers](/architecture/overview#neko-chambers) are in place, warning clearly if either is missing or could not be checked.

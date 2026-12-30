# DetonationOperator

<RoleBadges
  :roles="['DetonationOperator']"
  :permissions="['artifacts:analyze', 'audit:export', 'audit:read', 'cases:create', 'cases:read', 'cases:update', 'chambers:access', 'chambers:burn', 'chambers:launch', 'chambers:read', 'defender:hunt', 'enrich:cyberbro', 'inspect:url', 'sentinel:writeback']"
  label="Role:"
/>

For analysts who also look at suspicious pages as their visitors do, in a disposable browser that has nothing to do with your network. The role has everything that a [SocAnalyst](/roles/soc-analyst) has, and three more permissions: to start chambers, to open them and to burn them.

<ScreenshotFigure
  src="/screenshots/11-role-detonation-operator.png"
  alt="The overview of a DetonationOperator"
  title="The console of a DetonationOperator"
  caption="The overview shows which chambers run and whose they are. Detonation chambers in the menu has all of them."
  :roles="['DetonationOperator']"
/>

## Look at a page

1. **Start from the case.** Next to each link, **Open in Chamber** fills in the case and the link. Below the link you see whether a colleague has opened it already. You can also choose **Open Link in Chamber**, or launch a blank browser.
2. **Open Chamber** shows the browser in a new tab. Never enter a real password there — even if a page inside the chamber claims your NineLives or Microsoft Entra session expired. The page can see everything you type. On the Neko backend, NineLives blocks host clipboard sync, downloads, and pop-ups on the `/chambers/*` route and browser policies; on Kasm Workspaces, clipboard and file-transfer restrictions depend on your administrator's Kasm configuration.
3. **Capture evidence safely and write down what you saw** as a note in the case, because the browser and everything in it will be gone. On the Neko backend, take screenshots with your workstation's own screenshot tool (Neko's download and clipboard buttons are intentionally disabled), copy known links from the NineLives case tab, and type any newly observed redirect URL or host into the case note. Click on the number of the case in the list to get back to it.
4. **Burn Life** ends the chamber. Otherwise it ends by itself when its time is over. The page and the title of its tab warn you two minutes before, and **+15 Minutes** gives it more time.

The history of the case, its report and the audit ledger say who has started, opened and burned which browser, and when.

## Sandbox evasion and credential traps

The **Detonation chambers** view displays a permanent safety reminder before you open any browser:

- **Never enter real passwords, session cookies, or MFA codes inside a chamber.** A malicious page inside the chamber can capture every keystroke, even if it displays a convincing Microsoft Entra, Okta, or NineLives "session expired" prompt. If you need to test whether a form submits credentials, enter obviously fake test data only (such as `test-user@example.invalid` / `not-a-real-password`).
- **A harmless page inside a chamber does not prove a link is safe.** Phishing kits often detect datacenter egress IPs, fresh browser profiles, time zones, or automated browsers and serve a benign decoy page (or redirect to a legitimate website) while serving the real credential harvester only to residential or targeted corporate visitors. Always weigh the email headers, sender authentication, lookalike domain, and Threat Intelligence alongside what the chamber displays.
- **Non-standard ports (`80`, `443`, `8080`, `8443` by default) and DNS rebinding:** Chambers refuse URLs on non-standard TCP ports unless a [PlatformAdmin](/roles/platform-admin) explicitly adds that public port via `Security:AllowedOutboundWebPorts` (see [Links and text](/actions/phishing-triage#what-ninelives-does-not-open)). Direct link inspection in NineLives also re-validates DNS and port rules at TCP connect time to stop DNS rebinding; inside a running chamber browser, post-launch DNS rebinding is blocked by Squid's `blocked_dst_ipv4` (against which Squid also normalizes IPv4-mapped IPv6 addresses) and `blocked_dst_ipv6` rules plus the host firewall on legacy Neko, or by your Kasm Workspaces egress proxy/firewall when using Kasm CE.

## When a chamber will not start

- **All places are taken:** There are only a few places, five unless you change `Kasm:MaxConcurrentChambers`. The message says who has them and when the next one ends.
- **Legacy Neko firewall rules missing or unverifiable:** If NineLives runs the legacy Neko backend (`KASM_ENABLED=false`) and the host input/egress firewall rules are missing or cannot be verified (for example on an air-gapped host where `NEKO_FIREWALL_PROBE_TARGET` is not set yet), **Detonation chambers** shows a warning banner before you click launch and NineLives refuses to start the chamber (`503 SandboxNotIsolated`) so you do not open a dangerous link in an exposed browser. Ask a [PlatformAdmin](/roles/platform-admin) to apply the [host firewall rules](/architecture/overview#production-linux-host-firewall-hardening-docker-user) (using `DROP` or ICMP `REJECT` across TCP and UDP). Once host firewall rules are applied, the next launch automatically re-verifies them and succeeds without a restart. If the administrator sets or changes `NEKO_FIREWALL_PROBE_TARGET` in `.env`, they must recreate the `ninelives-api` container (`docker compose up -d --no-build`) so it receives the new setting before retrying. Note that a passing firewall probe is cached for up to 5 minutes, so rules removed during that window may not be caught before launch — the banner is a safety check, not a live per-packet guarantee.

## With others

- Anybody with this role can open a running chamber, so a colleague can look at the same page.
- Burning the chamber of somebody else asks first.
- The overview lists the chambers that run now, for the handover.

## When a chamber is quarantined

A [PlatformAdmin](/roles/platform-admin) can lock a chamber to keep it as evidence. Nobody can open it then, and its row says who wants to keep it and why. You can still burn it, because something can be too dangerous to keep, but only after a question. The ledger then has the name and the reason of the person who wanted to keep it.

## What you cannot do

Quarantine or release a chamber, open a file in one, block something for everybody, or change who has which role.

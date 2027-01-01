# Signing in

Without a sign-in, NineLives shows its sign-in page and nothing else. The API answers `401 Unauthorized`, and `/healthz` does not say how many chambers run.

<ScreenshotFigure
  src="/screenshots/01-sso-gate.png"
  alt="The sign-in page"
  title="The sign-in page"
  caption="People sign in with their work account. The form for local development only appears when it is switched on."
  :roles="['Unauthenticated']"
/>

## Who signs in how

| Who | How | In production |
| :--- | :--- | :---: |
| People | **Sign In with SSO**, through SAML 2.0 with Entra ID, Okta, Ping, Authentik or another identity provider | **Yes** |
| Playbooks and scripts | An API key in the header `X-Api-Key`, see [SoarAutomation](/roles/soar-automation) | **Yes** |
| Clients that can sign a webhook | An HMAC over the request, only for incidents from Sentinel | **Yes** |
| Developers | A form without a password (`Security__EnableDevBootstrapAuth=true`) | **No** |

NineLives refuses to start in production when the form for developers is switched on.

## What happens when somebody signs in

1. The browser goes to the identity provider with a request that is valid once. The password, MFA and Conditional Access are its business, and NineLives sees none of them.
2. The identity provider sends the browser back with a signed answer. NineLives accepts it when:
   - it is signed with a certificate that you have configured (`Saml2:IdpSigningCertificatesPem`), and not with one that it brings along,
   - it is meant for this address, belongs to a sign-in that this browser has started, is in time, and was not used before,
   - it gives the person [a role](/roles/#how-somebody-gets-a-role).
3. NineLives sets an encrypted cookie that scripts cannot read. On a new database it ends after 15 minutes without reported activity or 12 hours from sign-in, whichever comes first. Existing databases retain the previous 8-hour default with idle lock off unless configured. For [PlatformAdmin](/roles/platform-admin) it can be shorter (`Security:AdminSessionTtlMinutes`).

Successful SAML sign-ins are recorded as `saml.acs.authenticated`. Assertion refusals use `saml.acs.rejected` with a reason. NineLives samples repeated refusals per action over one-hour windows. For unauthenticated requests the counter uses the source network. For authenticated permission denials it uses the actor and required permission. Each counter records attempts 1–20, then 100, 1,000 and subsequent powers of ten. Once 10,000 groups are active, new groups share an overflow counter per action. Even the first refusal from a new source can go unrecorded. Use proxy logs to count all requests. [Entra ID and SAML](/integrations/saml-entra-id) explains the setup and what to do when it does not work.

## When another account signs in

Tabs in the same browser profile share the NineLives sign-in. This applies to every console role. Use separate browser profiles for concurrent accounts.

1. Before changing accounts, save your work and sign out. Check the address at the top right after signing in again.
2. If a tab detects a different account, its controls stop responding while it reloads. NineLives shows the new address in a warning. The tab discards pending actions instead of replaying them.
3. Check the account and the case’s **Activity** before continuing. The warning covers the refused request. Work already accepted by the server may have completed. If the wrong account is active, sign out and sign back in with the intended account.
4. If the tab stays inactive, check connectivity and reload it manually. If the change was unexpected, tell your administrator the time and case ID so they can check the sign-in and case history.

![Account change warning after the console reloads](/screenshots/40-account-change.png)

This protection has no settings or role changes. After upgrading, reload all open console tabs to use the updated code.

## See your own session

Choose your address at the top right. **Idle lock** is the maximum gap between recorded interactions. **Latest end (UTC)** is the absolute end set at sign-in. An administrator can end access earlier.

Typing, pressing a pointer or touch control, and scrolling with the wheel in a visible console report activity at most once every ten seconds. No keystrokes or pointer positions are sent. Reading, background refresh, exports and working only in a separate workspace do not count. Tabs sharing a cookie share that deadline. Another browser has its own. Allow for up to ten seconds of unreported activity. If you see a recording warning, save your work and check the connection.

The server checks access on requests. The console updates its timer when the server accepts activity. A late activity response from your previous session cannot sign you out of a new one. It rechecks at the deadline, including when returning to a suspended tab. If the status request fails, it tries once more after one second. If the console closes, check connectivity and sign in again. A suspended or offline screen may retain already displayed information. Lock the device when you step away. After expiry sign in again. If the limit looks wrong, ask an administrator to check [System and session policy](/roles/platform-admin#session-policy).

Session expiry stops new NineLives requests and limits the lifetime of NineLives chamber tokens used by the Neko proxy. Expiry leaves the workspace running. Kasm issues its own direct link. That link and existing display streams can outlive the console session. Follow your team's procedure for ending a workspace and confirm termination with the provider.

If access changed during sign-in, wait a few seconds and start a new sign-in. An old response from a tab left open before a cutoff cannot restore access. Ask your administrator to check the identity provider clock if this repeats.

<ScreenshotFigure
  src="/screenshots/12-account-popover.png"
  alt="The account menu with the roles and permissions of the session"
  title="Your session"
  caption="Your roles, the end of the session, and what you may do."
  :roles="['All Authenticated']"
/>

## Signing out

**Sign Out** ends the session on the server, and clears what the browser has loaded and any text that you have not saved. When a session ends by itself, for example after an idle period, that text stays in the tab until you have signed in again.

### At the identity provider, too

Signing out of NineLives does not sign you out of Microsoft or another identity provider, so on a shared computer the next person could continue with one click. When `SAML2_IDP_SLO_URL` is set, the sign-in page says so after **Sign Out** and offers **Sign Out There Too**. In Entra ID, that ends the session of all Microsoft applications in this browser.

It also works the other way round. When someone signs out at the identity provider, it calls `/saml/slo` (alias `/api/auth/saml/slo`), and NineLives ends the sessions that began with that sign-in. For this, register the address as **Logout URL**. The request names the session by its `SessionIndex`, which nobody else knows, so it needs no signature, and it also works when the browser sends no cookie with it.

## Requests from other websites

A page that you visit must not be able to act in your name. So a request that changes something needs a proof that it comes from the console: the header `X-Requested-With: NineLives`, `Sec-Fetch-Site: same-origin`, or an `Origin` with the address of the server. Without one, the answer is `403 Forbidden` (`CsrfValidationFailed`). This does not apply to requests with an API key or a signature.

## Development without an identity provider

With `Security__EnableDevBootstrapAuth=true`, for example in `docker-compose.dev.yml`, the sign-in page also has a form for an address and a role. **Sign In Without a Password** signs you in as that role, which is recorded as `auth.dev_login`.

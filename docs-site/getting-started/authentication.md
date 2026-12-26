# Authentication, SSO & Session Management

NineLives enforces a **Zero-Leak Authentication Gate**: unauthenticated visitors receive zero telemetry, zero case or chamber metadata, and HTTP `401 Unauthorized` on every protected API endpoint.

## Zero-Leak Enterprise SSO Portal

When you navigate to NineLives without a valid session cookie, the portal displays only the split-panel **Enterprise SSO Gate** (`#authGate`):

- **Left panel**: High-level platform overview (Isolated Detonation Chambers, Unified Threat Intelligence & Triage, Immutable Hash-Chained Audit Ledger).
- **Right panel**: Primary **Sign in with SSO** action (`GET /saml/login`) that initiates an SP-initiated SAML 2.0 `AuthnRequest` redirect to your configured Identity Provider (Microsoft Entra ID, Okta, Ping, or Authentik/BlakID).
- **Topbar status**: Shows `Sign in required`; the sidebar toggle, `⌘K` Command Palette, `Audit Chain` pill, `Chambers` pill, and `Sign Out` button are all hidden.

<ScreenshotFigure
  src="/screenshots/01-sso-gate.png"
  alt="NineLives Zero-Leak Enterprise SSO Portal Gate"
  title="Zero-Leak Enterprise SSO Portal Gate"
  caption="Unauthenticated view showing the primary 'Sign in with SSO' CTA. The 'Local Development Bootstrap' form below the divider is only rendered when Security:EnableDevBootstrapAuth=true (strictly disabled in production)."
  :roles="['Unauthenticated']"
/>

### Zero-Leak Enforcement Guarantees

When unauthenticated:
- All SOC workspace sections (`soc-workspace`, `triage-card`, `sample-card`, `chambers-card`, `cases-card`, `audit-card`, `rbac-card`) remain hidden in the DOM and contain zero fetched data.
- `/healthz` reports `activeChambers: 0` to unauthenticated callers to avoid leaking operational volume.
- Direct requests to `/api/v1/cases`, `/api/v1/chambers`, `/api/v1/audit`, `/api/v1/rbac/me`, `/api/v1/rbac/matrix`, `/cyberbro`, and `/metrics` (unless `RequireAuthForMetrics=false`) fail closed with **HTTP `401 Unauthorized`**.

## Authentication Methods Supported

NineLives supports **four** distinct authentication mechanisms depending on whether the caller is a human SOC operator, a developer running locally, or a headless SOAR playbook:

| Auth Method | Target Audience | Credential / Transport | Production Allowed? |
| :--- | :--- | :--- | :---: |
| **Enterprise SAML 2.0 SSO** (`SAML2`) | Human SOC users (`SocViewer`, `SocAnalyst`, `DetonationOperator`, `PlatformAdmin`) | SP-initiated SAML 2.0 `AuthnRequest` → `POST /saml/acs` → AES-256-GCM `__Host-ninelives_session` cookie | **Yes (Primary)** |
| **Sentinel HMAC-SHA256 Webhook** (`SentinelHMAC`) | SOAR clients that can sign (Logic Apps use an API key) | `X-NineLives-Timestamp` + `X-NineLives-Signature: sha256=<hex>` (single-use replay cache) | **Yes** |
| **Scoped API Keys** (`ApiKey`) | Headless SOAR / automation (`SoarAutomation` or scoped roles) | `X-Api-Key: <secret>` header mapped to `Security:ApiKeys` | **Yes** |
| **Local Dev Bootstrap** (`DevBootstrap`) | Local workstation development only | `POST /api/v1/auth/dev-login` (email + selectable role) | **No** (`EnableDevBootstrapAuth=false`) |

## Enterprise SAML 2.0 Sign-In Flow

1. Click **Sign in with SSO** (`#samlLoginBtn` → `GET /saml/login`).
2. NineLives generates a unique `AuthnRequest` ID, records a `saml.authn_request.issued` audit entry, and redirects your browser to `Saml2:IdpSsoUrl`.
3. Authenticate with your enterprise IdP (including Conditional Access & MFA).
4. The IdP posts a signed `SAMLResponse` form back to `POST /saml/acs`.
5. `Saml2ServiceProvider` validates:
   - Strict XML parsing (`DtdProcessing.Prohibit`, `XmlResolver = null`) blocking XXE / Billion Laughs.
   - Enveloped XMLDSig RSA-SHA256 signature over canonicalised XML (`xml-exc-c14n#`) verified strictly against pinned `Saml2:IdpSigningCertificatesPem` (blocking XSW 1–8 and rogue `<KeyInfo>` certs).
   - A `bearer` subject confirmation whose `Recipient` is this service's ACS URL, sent back by the browser that started the sign-in.
   - `InResponseTo` correlation from the signed part of the response, `Conditions/@NotBefore` / `@NotOnOrAfter` clock skew, `AudienceRestriction`, and single-use `Assertion/@ID` replay cache.
   - Role resolution via `GroupToRoleMap`, `NineLives.*` App Role prefix, or direct valid role claim.
6. **Fail-Closed Role Check (`RequireMappedRole=true`)**: If the user has **zero** matching Entra ID groups or App Roles, `/saml/acs` rejects the assertion with **HTTP `401 Unauthorized` (`SamlValidationFailed`)** and logs `saml.acs.rejected` instead of silently granting `DefaultRole`.
7. On success, NineLives mints an **AES-256-GCM encrypted session token**, sets the `HttpOnly; Secure; SameSite=Lax; Path=/` cookie (`__Host-ninelives_session`), logs `saml.acs.authenticated`, and redirects (`302`) to the SOC Control Plane.

::: info Session Lifetime vs SAML Assertion Validity
SAML `Conditions/@NotOnOrAfter` governs only the short assertion validation window (commonly 5 minutes in Microsoft Entra ID and Authentik). Once validated, your authenticated NineLives session uses `Security:SessionTtlMinutes` (default **480 minutes / 8 hours**, clamped between 5 and 1440 minutes).
:::

## Local Development Bootstrap Sign-In

When running locally with `Security__EnableDevBootstrapAuth=true` (such as via `docker-compose.dev.yml`), the **Local Development Bootstrap** section appears on the auth gate:

1. Enter any **Analyst Email** (e.g. `analyst@ninelives.local`).
2. Choose an **RBAC Role** from the dropdown (`PlatformAdmin`, `DetonationOperator`, `SocAnalyst`, `SocViewer`, or `SoarAutomation`) to test any role perspective immediately.
3. Click **Sign In Without a Password** (`POST /api/v1/auth/dev-login`).

Every dev bootstrap login is audited under `auth.dev_login` with `AuthMethod: DevBootstrap`. In production (`EnableDevBootstrapAuth=false`), the UI section is hidden and the API returns `403 Forbidden`.

## Inspecting Your Active Session (Account Popover)

Once signed in, click your identity pill in the top-right navigation bar (e.g., `admin@ninelives.corp.au (PlatformAdmin)`) to open the Okta/Entra-style **Session Account Popover** (`#accountPopover`).

<ScreenshotFigure
  src="/screenshots/12-account-popover.png"
  alt="NineLives Session Account Popover showing identity metadata and granted permissions"
  title="Session Account Popover — Identity, Session Metadata & Granted Permissions"
  caption="Clicking the topbar identity pill opens the Session Account Popover showing Display Name, Email, Auth Method, Session ID, Assigned Roles, Session Expiry (UTC), and every resolved granular RBAC permission chip. Press Escape or click outside to dismiss."
  :roles="['All Authenticated']"
/>

The popover displays live data from `GET /api/v1/auth/status` (and is also queryable via `GET /api/v1/rbac/me`):
- **Display Name & Email**
- **Auth Method** (`SAML2`, `DevBootstrap`, `ApiKey`, etc.)
- **Session ID** (e.g. `sess-...` or `dev-...`)
- **Roles** (all resolved roles—including multi-group union roles such as `SocAnalyst, PlatformAdmin`)
- **Expires (UTC)** (exact session cookie expiration timestamp)
- **Granted Permissions** (sorted list of every permission active for your session)

## Signing Out & Immediate Session Lockout

Click **Sign Out** (`#logoutBtn`) in the top-right corner at any time to terminate your session:

1. Calls `POST /api/v1/auth/logout` with the `X-Requested-With: NineLives` CSRF header.
2. Deletes the `__Host-ninelives_session` cookie server-side and appends an `auth.logout` entry to the SHA-256 audit ledger.
3. Clears **all** in-memory client state (cached cases, chambers, audit rows, RBAC matrix, active drawer/modals, Live Threat Intel iframe `src`, and filter inputs).
4. Immediately returns the browser to the Zero-Leak SSO Gate; subsequent API requests return `401 Unauthorized`.

### At the identity provider, too

Signing out of NineLives does not sign you out of Microsoft or another identity provider, so on a shared computer the next person could continue with one click. When `SAML2_IDP_SLO_URL` is set, the sign-in page says so after **Sign Out** and offers **Sign Out There Too**. In Entra ID, that ends the session of all Microsoft applications in this browser.

It also works the other way round. When someone signs out at the identity provider, it calls `/saml/slo` (alias `/api/auth/saml/slo`), and NineLives ends the sessions that began with that sign-in. For this, register the address as **Logout URL**. The request names the session by its `SessionIndex`, which nobody else knows, so it needs no signature, and it also works when the browser sends no cookie with it.

## CSRF Protection on Cookie-Authenticated Actions (`TM-04`)

All cookie-authenticated state-changing API requests (`POST`, `PUT`, `PATCH`, `DELETE`) are protected by `CsrfOriginValidationMiddleware`:
- A request needs one proof that it comes from the console itself: the header **`X-Requested-With: NineLives`** (which the console always sends, and which a browser lets another site send only after asking the server), `Sec-Fetch-Site: same-origin`, or an `Origin` that matches the address of the server.
- Everything else is rejected with **HTTP `403 Forbidden` (`CsrfValidationFailed`)**. `Referer` is not used.
- SAML ACS (`POST /saml/acs`) and HMAC/API-key-authenticated automation endpoints are explicitly exempted from cookie CSRF checks.

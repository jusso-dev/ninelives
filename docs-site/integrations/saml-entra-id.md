# Sign-in with Entra ID

NineLives ships with a zero-dependency, **.NET 11 Native AOT** SAML 2.0 Service Provider (`Saml2ServiceProvider`, `ExclusiveXmlCanonicalizer`, `XmlDsigVerifier`) hardened against XXE, XML Signature Wrapping (XSW 1–8), rogue `<KeyInfo>` certificate injection, and assertion replay attacks.

::: warning Not tried with a real Entra ID tenant yet
The sign-in was tested with a test identity provider and with made-up answers of an attacker. Keep the old way in open until somebody from your team has signed in.
:::

## 1. Enterprise RBAC & Entra ID Mapping Overview

NineLives maps Microsoft Entra ID **App Roles**, **Security Group Object GUIDs**, or direct role claims to five least-privilege RBAC roles:

| NineLives Role | Entra ID App Role Value | Granted Permissions | Recommended Entra ID Security Group |
| :--- | :--- | :--- | :--- |
| [`SocViewer`](/roles/soc-viewer) | `NineLives.SocViewer` | `cases:read`, `chambers:read`, `audit:read`, `audit:export` | `SG-NineLives-SocViewer` |
| [`SocAnalyst`](/roles/soc-analyst) | `NineLives.SocAnalyst` | `SocViewer` + `cases:create`, `cases:update`, `inspect:url`, `enrich:cyberbro`, `artifacts:analyze`, `defender:hunt`, `sentinel:writeback` | `SG-NineLives-SocAnalyst` |
| [`DetonationOperator`](/roles/detonation-operator) | `NineLives.DetonationOperator` | `SocAnalyst` + `chambers:launch`, `chambers:access`, `chambers:burn` | `SG-NineLives-DetonationOperator` |
| [`SoarAutomation`](/roles/soar-automation) | `NineLives.SoarAutomation` | `cases:read`, `cases:create`, `cases:update`, `inspect:url`, `enrich:cyberbro`, `artifacts:analyze`, `defender:hunt`, `chambers:read/launch/burn`, `audit:read`, `sentinel:ingest/writeback` | *(HMAC + Scoped API Key / Workload App Role)* |
| [`PlatformAdmin`](/roles/platform-admin) | `NineLives.PlatformAdmin` | All 22 permissions (including `defender:block`, `chambers:quarantine`, `cases:delete`, `admin:sessions`, `admin:system`, `admin:audit_ship`, `admin:rbac_read`, `sentinel:ingest`) | `SG-NineLives-PlatformAdmin` |

When a user belongs to multiple mapped Entra ID groups or App Roles, NineLives resolves the **deduplicated union** of all assigned roles and permissions.

## 2. Role Resolution Patterns & Fail-Closed Production Mode

`Saml2ServiceProvider` inspects `Saml2:RoleAttributeNames` (`http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`, `http://schemas.microsoft.com/ws/2008/06/identity/claims/role`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/role`, `http://schemas.xmlsoap.org/claims/Group`, `groups`, `roles`) and resolves roles via all three patterns:

1. **Explicit `GroupToRoleMap`**: Maps Entra ID Security Group Object GUIDs (e.g., `11111111-2222-3333-4444-555555555555 → DetonationOperator`) or group display names (`SOC-Analysts → SocAnalyst`).
2. **Entra ID App Role with `AppRolePrefix`** (default `NineLives.`): Automatically maps `NineLives.DetonationOperator → DetonationOperator` (case-insensitive).
3. **Direct Valid `NineLivesRoles` Value**: Maps direct role names such as `SocAnalyst`.

### Fail-Closed Authorisation (`Saml2__RequireMappedRole=true`)
For all production deployments, set **`Saml2__RequireMappedRole=true`**:
- Any authenticated IdP user with **zero** matching security group mappings, `NineLives.*` App Roles, or direct role claims is **rejected with HTTP `401` (`SamlValidationFailed`)** instead of falling back to `DefaultRole`.
- When `Saml2__RequireMappedRole=false`, everybody whom the identity provider lets in gets `Saml2__DefaultRole`, which is `SocViewer` unless you change it. `docker-compose.homelab.yml` does this with the role `PlatformAdmin`, so there everybody becomes an administrator.

## 3. Configuring Microsoft Entra ID

NineLives has to run already, with your domain in `.env`, as after step 2 of the [quickstart](/getting-started/quickstart#in-this-order). Nobody can sign in until step 4 is done.

### Step 1: Create the Enterprise Application
1. Sign in to the [Microsoft Entra admin centre](https://entra.microsoft.com).
2. Go to **Identity → Applications → Enterprise applications → New application**.
3. Click **Create your own application**:
   - **Name**: `NineLives Cyber SOAR`
   - Select **Integrate any other application you don't find in the gallery (Non-gallery)** → **Create**.

### Step 2: Configure Basic SAML 2.0 Settings
1. Open the application → **Single sign-on → SAML**.
2. **Fastest (Option A)**: Upload NineLives SP Metadata XML downloaded from `https://<your-ninelives-domain>/saml/metadata`.
3. **Manual (Option B)**: Configure **Basic SAML Configuration**:
   - **Identifier (Entity ID)**: `https://<your-ninelives-domain>/saml/metadata`
   - **Reply URL (ACS URL)**: `https://<your-ninelives-domain>/saml/acs`
   - **Sign on URL (Optional)**: `https://<your-ninelives-domain>/saml/login`
   - **Logout URL (Recommended)**: `https://<your-ninelives-domain>/saml/slo`. With it, a sign-out at Microsoft also ends the NineLives session, and `SAML2_IDP_SLO_URL` offers the same in the other direction.

### Step 3A: Configure Entra ID App Roles (`NineLives.*`, Recommended)
1. Open **App registrations → NineLives Cyber SOAR → App roles → Create app role**.
2. Create an App Role (Allowed member types: **Users/Groups**) for each exact **Value**:
   - `NineLives.SocViewer`
   - `NineLives.SocAnalyst`
   - `NineLives.DetonationOperator`
   - `NineLives.PlatformAdmin`
3. Entra ID automatically emits assigned App Role values under `http://schemas.microsoft.com/ws/2008/06/identity/claims/role`.
4. Under **Enterprise applications → NineLives Cyber SOAR → Users and groups → Add user/group**, assign each security group or user to the corresponding App Role. Assigning groups needs Entra ID P1, and members of a group **inside** the assigned group are left out.
5. Under **Properties**, set **Assignment required?** to **Yes**. Then Microsoft refuses everybody else before they reach NineLives.

### Step 3B: Configure Security Group Object GUID Claims (Alternative / Combined)
1. Edit **Attributes & Claims**:
   - Ensure `Unique User Identifier (Name ID)` maps to `user.userprincipalname` or `user.mail`.
   - Click **Add a group claim** → select **Groups assigned to the application** → Source attribute: **`Group ID`**. With the other choices, Entra ID sends no groups at all for somebody who is in [more than 150](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-fed-group-claims). With this one, only direct members of an assigned group count.
2. Assign `SG-NineLives-PlatformAdmin`, `SG-NineLives-DetonationOperator`, `SG-NineLives-SocAnalyst`, and `SG-NineLives-SocViewer` to the Enterprise Application.

### Step 4: Pin the IdP Signing Certificate & Endpoints
1. In **SAML Certificates**, download **Certificate (Base64)**. `.env` needs it in one line, which this command writes:

   ```bash
   awk 'NF {sub(/\r/, ""); printf "%s\\n", $0}' "NineLives Cyber SOAR.cer"
   ```

2. Copy **Login URL** (`SAML2_IDP_SSO_URL`), **Microsoft Entra Identifier** (`SAML2_IDP_ENTITY_ID`), and **Logout URL** (`SAML2_IDP_SLO_URL`).
3. Configure `.env` / Azure Key Vault secrets:

```dotenv
SAML2_ENABLED=true
SAML2_IDP_ENTITY_ID=https://sts.windows.net/<TENANT-GUID>/
SAML2_IDP_SSO_URL=https://login.microsoftonline.com/<TENANT-GUID>/saml2
SAML2_IDP_SLO_URL=https://login.microsoftonline.com/<TENANT-GUID>/saml2
SAML2_IDP_SIGNING_CERT_PEM=-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----
SAML2_ALLOW_IDP_INITIATED=false
SAML2_REQUIRE_MAPPED_ROLE=true
SAML2_APP_ROLE_PREFIX=NineLives.
SAML2_DEFAULT_ROLE=SocViewer
```

4. Optionally map Entra ID Security Group GUIDs in `docker-compose.override.yml`, because `.env` cannot set variables whose name contains the group ID. Compose loads this file by itself only when you pass no `-f` option. Otherwise add `-f docker-compose.override.yml` after the other files:

```yaml
services:
  ninelives-api:
    environment:
      Saml2__RequireMappedRole: "true"
      Saml2__AppRolePrefix: "NineLives."
      Saml2__GroupToRoleMap__11111111-1111-1111-1111-111111111111: PlatformAdmin
      Saml2__GroupToRoleMap__22222222-2222-2222-2222-222222222222: DetonationOperator
      Saml2__GroupToRoleMap__33333333-3333-3333-3333-333333333333: SocAnalyst
      Saml2__GroupToRoleMap__44444444-4444-4444-4444-444444444444: SocViewer
```

### When somebody cannot sign in

The page shows the person a reason. For you, there is more in the audit ledger under `saml.acs.rejected`, and in `docker logs ninelives-api`:

| Reason | What to do |
| :--- | :--- |
| `… has no NineLives role. None of its groups and roles is mapped: …` | Assign the account or its group to an App Role in step 3A, or add one of the listed group IDs to `GroupToRoleMap`. |
| `… has no NineLives role. Entra ID has left out its groups …` | Choose **Groups assigned to the application** in step 3B, or use App Roles. |
| `… has no NineLives role. The identity provider sent no groups or roles for it.` | The account is not assigned to an App Role, or the group claim of step 3B is missing. |
| `XMLDSig signature verification failed against all pinned trusted IdP certificates.` | Entra ID signs with another certificate than the one in `.env`. See [certificate rotation](#_4-zero-downtime-signing-certificate-rotation). |
| `… AudienceRestriction does not match SP EntityId` | **Identifier** in step 2 has to be `https://<NINELIVES_DOMAIN>/saml/metadata`, or what you have set as `SAML2_ENTITY_ID`, to the letter. |
| `… does not match AssertionConsumerServiceUrl` | The same for **Reply URL** and `https://<NINELIVES_DOMAIN>/saml/acs`, or `SAML2_ACS_URL`. |
| `… Issuer … does not match configured IdpEntityId` | Copy **Microsoft Entra Identifier** into `SAML2_IDP_ENTITY_ID`, with the slash at its end. |
| `… not yet valid` or `… has expired` | The clock of this host is wrong. If the message names an `AuthnRequest`, the person took more than 10 minutes, and has to sign in again. |

## 4. Zero-Downtime Signing Certificate Rotation

`Saml2Options.IdpSigningCertificatesPem` accepts a **list** of pinned X.509 certificates so you can rotate expiring certificates with zero analyst downtime:

1. Create the new SAML signing certificate in Entra ID (keep it inactive initially).
2. Add the new PEM certificate alongside the active one in `.env`:
   ```dotenv
   SAML2_IDP_SIGNING_CERT_PEM=<current certificate>
   SAML2_IDP_SIGNING_CERT_PEM_NEXT=<new certificate>
   ```
   In `docker-compose.homelab.yml` the variables are `SAML2_IDP_CERT_PEM` and `SAML2_IDP_CERT_PEM_NEXT`.
3. Run `docker compose up -d ninelives-api`, so that both certificates are trusted. `docker compose restart` does not read `.env` again.
4. Activate the new signing certificate in Entra ID and test SSO sign-in.
5. Move the new certificate to `SAML2_IDP_SIGNING_CERT_PEM`, clear `SAML2_IDP_SIGNING_CERT_PEM_NEXT`, and run `docker compose up -d ninelives-api` again.

If you are switching to a **different identity provider** (for example Entra ID to Okta or Ping) or moving to a new server and hostname at the same time, follow the step-by-step migration and halfway-rollback checklist in [Operate it → On another host](/getting-started/operations#on-another-host) — in particular, keep the `NameID` email/UPN format consistent so existing case assignments and `End Sessions` cutoffs continue to match, update `Saml2__GroupToRoleMap`, and rotate `SECURITY_SESSION_ENCRYPTION_KEY_BASE64`.

## 5. Local Development Testing with `test-saml-idp`

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

- Extract test IdP metadata: `curl -s http://localhost:8081/simplesaml/saml2/idp/metadata.php`
- Visit `http://localhost:8080/saml/login` and sign in with:
  - **`user1` / `user1pass`** → `group1` → **`SocAnalyst`**
  - **`user2` / `user2pass`** → `group2` → **`PlatformAdmin`**
- Verify your active session and resolved permissions at `GET /api/v1/auth/status` or `GET /api/v1/rbac/me`.

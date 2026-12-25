# Enterprise SAML 2.0 SSO & RBAC Setup (Microsoft Entra ID & Local Test IdP)

NineLives ships with a zero-dependency, **.NET 11 Native AOT** SAML 2.0 Service Provider hardened against XXE, XML Signature Wrapping (XSW), certificate injection, and assertion replay attacks, paired with a granular least-privilege RBAC permission matrix and a zero-leak unauthenticated auth gate.

## 1. NineLives Enterprise RBAC & Permission Matrix

NineLives maps Microsoft Entra ID **App Roles**, **Security Group Object GUIDs**, or direct role claims to five least-privilege RBAC roles defined in `NineLivesRoles` and enforced via `NineLivesRbacPolicy`:

| NineLives Role | Entra ID App Role Value | Granted Permissions | Recommended Entra ID Security Group |
| :--- | :--- | :--- | :--- |
| `SocViewer` | `NineLives.SocViewer` | `cases:read`, `chambers:read`, `audit:read` | `SG-NineLives-SocViewer` |
| `SocAnalyst` | `NineLives.SocAnalyst` | `SocViewer` + `cases:create`, `cases:update`, `inspect:url`, `enrich:cyberbro`, `artifacts:analyze`, `defender:hunt`, `audit:export`, `sentinel:writeback` | `SG-NineLives-SocAnalyst` |
| `DetonationOperator` | `NineLives.DetonationOperator` | `SocAnalyst` + `chambers:launch`, `chambers:access`, `chambers:burn` | `SG-NineLives-DetonationOperator` |
| `SoarAutomation` | `NineLives.SoarAutomation` | `cases:read`, `cases:create`, `cases:update`, `inspect:url`, `enrich:cyberbro`, `artifacts:analyze`, `defender:hunt`, `chambers:read`, `chambers:launch`, `chambers:burn`, `audit:read`, `sentinel:ingest`, `sentinel:writeback` | *(Assigned via HMAC + Scoped API Key or Workload App Role)* |
| `PlatformAdmin` | `NineLives.PlatformAdmin` | All 19 permissions (including `defender:block`, `chambers:quarantine` workspace containment and release, `admin:audit_ship`, `admin:rbac_read`, `sentinel:ingest`, and full detonation control) | `SG-NineLives-PlatformAdmin` |

When a user belongs to multiple mapped Entra ID groups or App Roles, NineLives computes the **deduplicated union** of all assigned roles and their resolved permissions.

### Admin Workspace Quarantine Governance (`chambers:quarantine`)
- Only `PlatformAdmin` holds the `chambers:quarantine` permission (`SocViewer`, `SocAnalyst`, `DetonationOperator`, and `SoarAutomation` receive HTTP `403 Forbidden` on `/quarantine` and `/release`).
- Calling `POST /api/v1/chambers/{chamberId}/quarantine` immediately places a running Kasm CE workspace into `Quarantined` status, locks out new ephemeral token requests (`423 Locked`), rejects reverse-proxy `forward_auth` checks (`403 Forbidden`), and logs a hash-chained `chamber.quarantine` audit entry.
- Administrators can inspect the quarantined state and then either restore analyst access via `POST /api/v1/chambers/{chamberId}/release` or permanently destroy the container via `POST /api/v1/chambers/{chamberId}/burn`.

### Inspecting Effective Permissions & Policy Matrix
- **`GET /api/v1/rbac/me`** (any authenticated session/API key): returns the caller's resolved roles and sorted permission list (surfaced directly in the topbar **Session Account Popover** in the Enterprise Control Plane UI).
- **`GET /api/v1/rbac/matrix`** (`PlatformAdmin` only): returns the complete RBAC role/permission matrix, `RequireMappedRole`, `DefaultRole`, `AppRolePrefix`, and active `GroupToRoleMap` (rendered in the searchable **Access Control** panel).
- **Session Lifetime:** SAML `Conditions/@NotOnOrAfter` governs only the short assertion validation window (commonly 5 minutes in Entra ID / Authentik); authenticated NineLives sessions use `Security__SessionTtlMinutes` (default 480 minutes / 8 hours) stored in AES-256-GCM encrypted `__Host-ninelives_session` cookies.

## 2. Role Resolution Patterns & Fail-Closed Production Mode

During SAML 2.0 assertion validation, `Saml2ServiceProvider` extracts group and role claims from `Saml2:RoleAttributeNames` (including `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`, `http://schemas.microsoft.com/ws/2008/06/identity/claims/role`, `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/role`, `http://schemas.xmlsoap.org/claims/Group`, `groups`, and `roles`) and resolves roles using all three enterprise Entra ID patterns:

1. **Explicit `GroupToRoleMap` entry:** maps Entra ID Security Group Object GUIDs (for example `11111111-2222-3333-4444-555555555555` -> `DetonationOperator`) or group display names (`SOC-Analysts` -> `SocAnalyst`).
2. **Entra ID App Role with `AppRolePrefix`** (default `NineLives.`): automatically maps claims such as `NineLives.DetonationOperator` -> `DetonationOperator` and `NineLives.SocViewer` -> `SocViewer` (case-insensitive).
3. **Direct valid `NineLivesRoles` value:** maps direct role names such as `SocAnalyst` -> `SocAnalyst`.

### Fail-Closed Authorisation (`Saml2__RequireMappedRole=true`)
For production Entra ID deployments, set **`Saml2__RequireMappedRole=true`**. When enabled:
- Any authenticated IdP user who has **zero** matching Entra ID security group mappings, `NineLives.*` App Roles, or direct role claims is **rejected with HTTP 401 (`SamlValidationFailed`)** instead of falling back to `DefaultRole`.
- When `Saml2__RequireMappedRole=false` (default for local dev), unmapped users fall back to `Saml2__DefaultRole` (validated against `NineLivesRoles.All`, defaulting to `SocViewer`).

## 3. Configuring Microsoft Entra ID (Azure AD)

### Step 1: Create the Enterprise Application
1. Sign in to the [Microsoft Entra admin centre](https://entra.microsoft.com).
2. Navigate to **Identity** -> **Applications** -> **Enterprise applications** -> **New application**.
3. Click **Create your own application**.
   - **Name:** `NineLives Cyber SOAR`
   - Select **Integrate any other application you don't find in the gallery (Non-gallery)**.
4. Click **Create**.

### Step 2: Configure Basic SAML 2.0 Settings
1. Open the new application -> **Single sign-on** -> select **SAML**.
2. Option A (Fastest): Upload NineLives SP Metadata XML downloaded from:
   ```text
   https://<your-ninelives-domain>/saml/metadata
   ```
3. Option B (Manual): Edit **Basic SAML Configuration**:
   - **Identifier (Entity ID):** `https://<your-ninelives-domain>/saml/metadata`
   - **Reply URL (Assertion Consumer Service URL):** `https://<your-ninelives-domain>/saml/acs`
   - **Sign on URL (Optional):** `https://<your-ninelives-domain>/saml/login`
   - **Logout Url (Recommended):** `https://<your-ninelives-domain>/saml/slo`

### Step 3A: Configure Entra ID App Roles (`NineLives.*`, Recommended)
1. Open **App registrations** -> select **NineLives Cyber SOAR** -> **App roles** -> **Create app role**.
2. Create an App Role (Allowed member types: **Users/Groups**) for each NineLives role using the exact **Value**:
   - `NineLives.SocViewer`
   - `NineLives.SocAnalyst`
   - `NineLives.DetonationOperator`
   - `NineLives.SoarAutomation`
   - `NineLives.PlatformAdmin`
3. Entra ID automatically emits assigned App Role values under `http://schemas.microsoft.com/ws/2008/06/identity/claims/role`, which NineLives maps automatically using `Saml2__AppRolePrefix=NineLives.`.
4. Go to **Enterprise applications** -> **NineLives Cyber SOAR** -> **Users and groups** -> **Add user/group** and assign each Entra ID security group or user to the corresponding App Role.

### Step 3B: Configure Security Group Object GUID Claims (Alternative / Combined)
1. Edit **Attributes & Claims** in Entra ID:
   - Ensure `Unique User Identifier (Name ID)` maps to `user.userprincipalname` or `user.mail`.
   - Click **Add a group claim**:
     - Select **Groups assigned to the application** (recommended to avoid overage claims in large tenants).
     - **Source attribute:** `Group ID`.
     - Entra ID emits this claim under `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`.
2. Assign your Entra ID security groups (`SG-NineLives-PlatformAdmin`, `SG-NineLives-DetonationOperator`, `SG-NineLives-SocAnalyst`, `SG-NineLives-SocViewer`) to the application.

### Step 4: Pin the IdP Signing Certificate & Endpoints
1. In Entra ID **SAML Certificates**, download **Certificate (Base64)** (`.cer` / PEM format).
2. Copy the following values from section **4. Set up NineLives Cyber SOAR**:
   - **Login URL** -> `SAML2_IDP_SSO_URL`
   - **Microsoft Entra Identifier** -> `SAML2_IDP_ENTITY_ID`
   - **Logout URL** -> `SAML2_IDP_SLO_URL`
3. Configure `.env` (or container secrets):

```env
SAML2_ENABLED=true
SAML2_ENTITY_ID=https://soar.example.com/saml/metadata
SAML2_ACS_URL=https://soar.example.com/saml/acs
SAML2_SLO_URL=https://soar.example.com/saml/slo
SAML2_IDP_ENTITY_ID=https://sts.windows.net/<TENANT-GUID>/
SAML2_IDP_SSO_URL=https://login.microsoftonline.com/<TENANT-GUID>/saml2
SAML2_IDP_SLO_URL=https://login.microsoftonline.com/<TENANT-GUID>/saml2
SAML2_IDP_SIGNING_CERT_PEM=-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----
SAML2_ALLOW_IDP_INITIATED=false
SAML2_REQUIRE_MAPPED_ROLE=true
SAML2_APP_ROLE_PREFIX=NineLives.
SAML2_DEFAULT_ROLE=SocViewer
```

4. Map Entra ID Security Group Object IDs to NineLives RBAC roles in `docker-compose.override.yml`, because `.env` cannot set variables whose name contains the group ID. Compose loads this file by itself only when you pass no `-f` option. Otherwise add `-f docker-compose.override.yml` after the other files:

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

## 4. Zero-Downtime Certificate Rotation

`Saml2Options.IdpSigningCertificatesPem` accepts a **list** of pinned X.509 certificates. To rotate an expiring Entra ID SAML signing certificate without analyst downtime:

1. In Entra ID, create the **new** SAML signing certificate (keep it inactive until deployed to NineLives).
2. Add the new PEM certificate alongside the active one in `.env`:
   ```dotenv
   SAML2_IDP_SIGNING_CERT_PEM=<current certificate>
   SAML2_IDP_SIGNING_CERT_PEM_NEXT=<new certificate>
   ```
   In `docker-compose.homelab.yml` the variables are `SAML2_IDP_CERT_PEM` and `SAML2_IDP_CERT_PEM_NEXT`.
3. Run `docker compose up -d ninelives-api`, so that both certificates are trusted. `docker compose restart` does not read `.env` again.
4. Activate the new signing certificate in Entra ID and test SSO login.
5. Move the new certificate to `SAML2_IDP_SIGNING_CERT_PEM`, clear `SAML2_IDP_SIGNING_CERT_PEM_NEXT`, and run `docker compose up -d ninelives-api` again.

## 5. Local Development Testing with `test-saml-idp`

NineLives includes a ready-to-run local SAML 2.0 Identity Provider (`kristophjunge/test-saml-idp`) in `docker-compose.dev.yml`:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

1. Extract the test IdP signing certificate from its metadata endpoint:
   ```bash
   curl -s http://localhost:8081/simplesaml/saml2/idp/metadata.php
   ```
2. Navigate to `http://localhost:8080/saml/login` to be redirected to `http://localhost:8081/simplesaml/saml2/idp/SSOService.php`.
3. Sign in with the built-in test credentials:
   - **`user1` / `user1pass`** -> member of `group1` -> mapped to `SocAnalyst`
   - **`user2` / `user2pass`** -> member of `group2` -> mapped to `PlatformAdmin`
4. Verify your active session, mapped RBAC roles, and resolved permissions at `http://localhost:8080/api/v1/auth/status` or `http://localhost:8080/api/v1/rbac/me`.

> **Warning:** `docker-compose.dev.yml` sets `Security__EnableDevBootstrapAuth=true` and `Security__RequireHttpsCookies=false` strictly for local development. Never deploy `docker-compose.dev.yml` to production.

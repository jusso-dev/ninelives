# Enterprise SAML 2.0 SSO Setup (Microsoft Entra ID & Local Test IdP)

NineLives ships with a zero-dependency, **.NET 11 Native AOT** SAML 2.0 Service Provider hardened against XXE, XML Signature Wrapping (XSW), certificate injection, and assertion replay attacks.

---

## 1. NineLives RBAC Roles

NineLives maps IdP security group GUIDs (from Microsoft Entra ID) or role claims to five least-privilege RBAC roles defined in `NineLivesRoles`:

| NineLives Role | Permissions | Recommended Entra ID Security Group |
| :--- | :--- | :--- |
| `SocViewer` | Read-only access to cases, IOC reports, and health status (default fallback role). | `SG-NineLives-SocViewer` |
| `SocAnalyst` | Create cases, run phishing URL inspection, run Cyberbro CTI enrichment, upload artifacts for static analysis. | `SG-NineLives-SocAnalyst` |
| `DetonationOperator` | All `SocAnalyst` permissions + launch, access, and burn ephemeral `m1k1o/neko` detonation chambers. | `SG-NineLives-DetonationOperator` |
| `SoarAutomation` | Scoped machine role for Microsoft Sentinel Logic Apps (`/api/v1/sentinel/incidents/ingest`). | *(Assigned via HMAC + Scoped API Key)* |
| `PlatformAdmin` | Full platform administration, audit chain verification/export, and cross-case chamber management. | `SG-NineLives-PlatformAdmin` |

---

## 2. Configuring Microsoft Entra ID (Azure AD)

### Step 1: Create the Enterprise Application
1. Sign in to the [Microsoft Entra admin center](https://entra.microsoft.com).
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
   - **Logout Url (Optional):** `https://<your-ninelives-domain>/saml/slo`

### Step 3: Configure Attributes & Group Claims
1. Edit **Attributes & Claims** in Entra ID:
   - Ensure `Unique User Identifier (Name ID)` maps to `user.userprincipalname` or `user.mail`.
   - Click **Add a group claim**:
     - Select **Groups assigned to the application** (recommended to avoid overage claims in large tenants).
     - **Source attribute:** `Group ID`.
     - Entra ID emits this claim under `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`, which is pre-configured in `Saml2__RoleAttributeNames`.
2. Go to **Users and groups** -> **Add user/group** and assign your Entra ID security groups (`SG-NineLives-PlatformAdmin`, `SG-NineLives-DetonationOperator`, `SG-NineLives-SocAnalyst`, `SG-NineLives-SocViewer`).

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
SAML2_DEFAULT_ROLE=SocViewer
```

4. Map Entra ID Security Group Object IDs to NineLives RBAC roles via environment variables (in `docker-compose.override.yml` or `.env`):

```yaml
services:
  ninelives-api:
    environment:
      Saml2__GroupToRoleMap__11111111-1111-1111-1111-111111111111: PlatformAdmin
      Saml2__GroupToRoleMap__22222222-2222-2222-2222-222222222222: DetonationOperator
      Saml2__GroupToRoleMap__33333333-3333-3333-3333-333333333333: SocAnalyst
      Saml2__GroupToRoleMap__44444444-4444-4444-4444-444444444444: SocViewer
```

---

## 3. Zero-Downtime Certificate Rotation

`Saml2Options.IdpSigningCertificatesPem` accepts a **list** of pinned X.509 certificates. To rotate an expiring Entra ID SAML signing certificate without analyst downtime:

1. In Entra ID, create the **new** SAML signing certificate (keep it inactive until deployed to NineLives).
2. Add the new Base64 PEM certificate as index `1` alongside the active certificate at index `0`:
   ```yaml
   Saml2__IdpSigningCertificatesPem__0: "${OLD_CERT_PEM}"
   Saml2__IdpSigningCertificatesPem__1: "${NEW_CERT_PEM}"
   ```
3. Restart `ninelives-api` so both certificates are trusted simultaneously.
4. Activate the new signing certificate in Entra ID and test SSO login.
5. Remove the old certificate (`__0`), shift the new certificate to `__0`, and restart `ninelives-api`.

---

## 4. Local Development Testing with `test-saml-idp`

NineLives includes a ready-to-run local SAML 2.0 Identity Provider (`kristophjunge/test-saml-idp`) in `docker-compose.dev.yml`:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

1. Extract the test IdP signing certificate from its metadata endpoint:
   ```bash
   curl -s http://localhost:8081/simplesaml/saml2/idp/metadata.php
   ```
2. Navigate to `http://localhost:8080/saml/login` — you will be redirected to `http://localhost:8081/simplesaml/saml2/idp/SSOService.php`.
3. Sign in with the built-in test credentials:
   - **`user1` / `user1pass`** -> member of `group1` -> mapped to `SocAnalyst`
   - **`user2` / `user2pass`** -> member of `group2` -> mapped to `PlatformAdmin`
4. Verify your active session and mapped RBAC roles at `http://localhost:8080/saml/status`.

> **Warning:** `docker-compose.dev.yml` sets `Security__EnableDevBootstrapAuth=true` and `Security__RequireHttpsCookies=false` strictly for local development. Never deploy `docker-compose.dev.yml` to production.

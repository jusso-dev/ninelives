# STRIDE Threat Model & Verified Security Audit

Because NineLives deliberately fetches hostile URLs, analyses untrusted malware artefacts, enriches indicators via internal CTI services, and provisions interactive remote browsers against live threat infrastructure, **every external input and every detonation session is treated as actively compromised**.

## 1. Threat Model & Data Flow Diagram

<ScreenshotFigure
  src="/diagrams/threat-model-dfd.png"
  alt="NineLives STRIDE Threat Model Data Flow Diagram"
  title="STRIDE Threat Model & Data Flow Diagram (TB-1 to TB-6 · DF-01 to DF-12)"
  caption="Click to zoom. Vector SVG source is also bundled at /diagrams/threat-model-dfd.svg."
/>

## 2. Critical Protected Assets (`A-01` – `A-08`)

| Asset ID | Asset | Security Properties | Impact if Compromised |
| :--- | :--- | :--- | :--- |
| **A-01** | Session Encryption Key (`AES-256-GCM`) | Confidentiality, Integrity | Arbitrary session & chamber token forgery across all RBAC roles. |
| **A-02** | Sentinel HMAC Webhook Secret & API Keys | Confidentiality | Unauthorised incident ingestion, chamber spam (DoS), false STIX TI indicators. |
| **A-03** | SAML 2.0 Pinned IdP Signing Certs & RBAC Map | Integrity | Identity spoofing or privilege escalation to `PlatformAdmin`. |
| **A-04** | Kasm Developer API Credentials / Legacy Docker Proxy | Confidentiality, Integrity, Availability | Unauthorised session provisioning/destruction or container lifecycle abuse. |
| **A-05** | Cyberbro CTI Engine & Upstream CTI API Keys | Confidentiality, Availability | Quota exhaustion, API key theft, or internal pivoting. |
| **A-06** | Investigation Cases & SHA-256 Audit Ledger | Integrity, Confidentiality | Evidence tampering, repudiation of analyst actions, incident leakage. |
| **A-07** | Active Ephemeral Browser Sessions (Kasm CE / Neko) | Isolation, Confidentiality | Session hijacking, screenshot theft, or lateral network pivoting. |
| **A-08** | Host / Azure VNet / Cloud IMDS (`169.254.169.254`) | Confidentiality, Integrity | Azure Managed Identity token theft or host/Tailnet compromise. |

## 3. Verified Codebase Security Audit & Remediations (`TM-01` – `TM-07`)

Seven security findings were identified during deep threat modelling, fixed in code and infrastructure, and locked down with automated regression tests (`ThreatModelRemediationTests.cs` & Playwright E2E):

| ID | Severity | Finding | Exact Remediation Implemented | Status |
| :--- | :---: | :--- | :--- | :---: |
| **TM-01** | **High** | Unauthenticated chamber reverse-proxy bypass in Caddy | Added `GET /api/v1/chambers/{chamberId}/authorize` validating RBAC sessions or short-lived AES-256-GCM chamber tokens, denying `Quarantined` workspaces (`403`), and issuing a scoped `HttpOnly; Secure` cookie; enabled mandatory Caddy `forward_auth`. | **FIXED** |
| **TM-02** | **High** | Lateral movement risk from `detonation_net` to unauthenticated `cyberbro` | Moved `cyberbro` onto dedicated `cti_egress_net` (`10.219.4.0/28`), completely removing it from `detonation_net`. Only `ninelives-api` (post-SAML/RBAC) can reach Cyberbro. | **FIXED** |
| **TM-03** | **High** | Direct container DNS exfiltration, env-var injection, Squid 6 ACL & Cyberbro caps | Set `Dns=["127.0.0.1"]` sinkhole on legacy containers, rejected control/newline chars in `targetUrl` across Kasm & Neko, hardened Squid 6 ACLs blocking `10.219.0.0/16`/RFC1918/IMDS/Tailnet, and scoped Cyberbro to minimal POSIX caps. | **FIXED** |
| **TM-04** | **High** | CSRF on `SameSite=Lax` cookie-authenticated state-changing APIs | Implemented `CsrfOriginValidationMiddleware` requiring `X-Requested-With: NineLives`, `Sec-Fetch-Site: same-origin` or a matching `Origin` on cookie-authenticated mutations (exempting SAML ACS & HMAC/API-key callers). | **FIXED** |
| **TM-05** | **Medium-High** | Sentinel HMAC webhook replay within ±5m clock skew window | Added bounded TTL-expiring single-use replay cache inside `SentinelHmacValidator` rejecting duplicate signed requests immediately (`401`). | **FIXED** |
| **TM-06** | **Medium** | Sentinel Markdown injection & unauthenticated `/metrics` exposure | Added Markdown sanitisation & IOC defanging in `SentinelSoarClient`; gated `/metrics` behind `Security:RequireAuthForMetrics` (`audit:read`). | **FIXED** |
| **TM-07** | **Medium** | Reverse-proxy client IP spoofing / loss of real analyst IP | Implemented CIDR-validated `Security:TrustedProxyCidrs` in `GetClientIp()`, trusting forwarded headers only from verified reverse-proxy CIDRs. | **FIXED** |

## 4. STRIDE Threat Matrix Summary (`T-01` – `T-14`)

| Threat ID | STRIDE | Target | Primary Mitigation |
| :--- | :--- | :--- | :--- |
| **T-01** | Spoofing | SAML 2.0 ACS | AOT `ExclusiveXmlCanonicalizer`, duplicate ID rejection, pinned X.509 cert verification (blocks XSW 1–8 & rogue certs). |
| **T-02** | Spoofing / EoP | Chamber Proxy | Mandatory Caddy `forward_auth` calling `/api/v1/chambers/{id}/authorize`; blocks `Quarantined` workspaces (`403`). |
| **T-03** | Spoofing / Repudiation | Sentinel Webhook | Constant-time HMAC-SHA256 + ±5m window + single-use replay cache (`TM-05`). |
| **T-04** | Spoofing / Repudiation | Client IP / Rate Limit | `TrustedProxyCidrs` peer validation before reading `X-Forwarded-For` / `X-Real-IP` (`TM-07`). |
| **T-05** | Tampering / EoP | Authenticated SPA | `CsrfOriginValidationMiddleware` (a header that only the console sends, or a matching `Origin`, `TM-04`). |
| **T-06** | Tampering / Info Disc. | Sentinel Comments | Markdown escaping, control-char stripping, and IOC defanging (`TM-06`). |
| **T-07** | Tampering / Repudiation | Audit Ledger | SHA-256 hash chain, checked every five minutes, and a copy in Sentinel with an alert of its own. Only the copy shows a ledger that was [replaced as a whole](/actions/audit-and-compliance#what-the-chain-proves-and-what-it-does-not). |
| **T-08** | Info Disclosure | `/metrics` | `RequireAuthForMetrics=true` enforcing `audit:read` (`TM-06`). |
| **T-09** | EoP / Info Disclosure | `detonation_net` → Cyberbro | Dedicated `cti_egress_net` (`10.219.4.0/28`), zero L3 route from chambers (`TM-02`). |
| **T-10** | Info Disclosure / EoP | Chamber Egress | `Dns=["127.0.0.1"]` sinkhole, control-char rejection, Squid 6 / Azure Firewall ACLs, `PlatformAdmin` instant quarantine (`TM-03`). |
| **T-11** | Info Disclosure (SSRF) | URL Inspection | `ISsrfGuard` pre-DNS validation + re-validation of every HTTP 3xx redirect hop. |
| **T-12** | Denial of Service | SAML XML / Chambers | `DtdProcessing.Prohibit`, `XmlResolver = null`, per-IP rate limit, `MaxConcurrentChambers`, cgroups (`2 GiB / 2 vCPU / 512 PIDs`). |
| **T-13** | Elevation of Privilege | API Container | Kasm CE requires zero Docker socket; legacy uses `docker-socket-proxy` (`EXEC=0`, `SECRETS=0`); chiseled non-root `UID 1654` with zero shell/JIT. |
| **T-14** | Info Disclosure | Secrets & Logs | Azure Key Vault Private Endpoint + Managed Identity + Logic App `secureData` + `Redactor.Sanitize()`. |

## 5. Production Azure Hardening Checklist

- [ ] **Identity (`TB-1`)**: Register Entra ID SAML 2.0 Enterprise App with MFA Conditional Access, `Saml2__AllowIdpInitiated=false`, `Saml2__RequireMappedRole=true`, and pinned X.509 signing cert.
- [ ] **Ingress & WAF (`TB-2`)**: Place Azure Front Door Premium or App Gateway WAF v2 (OWASP CRS 3.2 Prevention) in front of NineLives over Private Link; lock `TrustedProxyCidrs` to the WAF subnet.
- [ ] **Compute (`TB-3`)**: Run `NineLives.Api` non-root (`UID 1654`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, with Defender for Containers.
- [ ] **Secrets (`TB-4`)**: Store all keys and certificates in Azure Key Vault (Private Endpoint, public access disabled) accessed via Managed Identity; rotate HMAC & API keys every 90 days.
- [ ] **Detonation Isolation (`TB-5`)**: Dedicated detonation subnet (`10.219.3.0/24`) with east-west deny NSGs, UDR `0.0.0.0/0` through Azure Firewall/Squid, and gVisor / Kata Containers node pool where available.
- [ ] **SIEM & Audit (`TB-6`)**: Enable `NineLivesAudit_CL` DCR streaming and schedule the `Critical` KQL hash-chain break alert rule.

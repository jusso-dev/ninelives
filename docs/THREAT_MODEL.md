# NineLives STRIDE Threat Model & Security Audit

> **"Burn a life, not an endpoint."**

This document defines the formal **STRIDE Threat Model**, **Trust Boundaries**, **Data Flow Inventory**, **Codebase Security Audit & Remediation Log (`TM-01`–`TM-07`)**, **Residual Risk Register**, and **Production Azure Hardening Checklist** for **NineLives** (`jusso-dev/ninelives`).

---

## 1. System Scope & Security Objectives

NineLives is a **.NET 11 Native AOT** Cyber SOAR and ephemeral browser detonation platform operated by SOC analysts and automated Microsoft Sentinel playbooks. Because NineLives deliberately fetches hostile URLs, inspects untrusted phishing payloads, enriches indicators via internal CTI services, and provisions interactive remote browsers (**Kasm Workspaces Community Edition** primary backend over HTTPS/KasmVNC, or optional legacy `m1k1o/neko` Docker containers) against active threat infrastructure, **every external input and every detonation session is treated as actively compromised**.

### Core Security Objectives
1. **Zero Endpoint Blast Radius:** Analysts inspect hostile links and files exclusively inside disposable, network-isolated browser chambers streamed over WebRTC/HTTPS — never on corporate endpoints.
2. **Strict Lateral Containment:** A full browser RCE + container breakout attempt inside `detonation_net` must never reach internal CTI services (`cyberbro`), the Docker control plane (`docker-proxy`), cloud metadata (`169.254.169.254`), corporate/Tailnet hosts, or NineLives secrets.
3. **Strong Cryptographic Identity & Authorization:** All human access is gated by hardened SAML 2.0 SSO (Microsoft Entra ID or Authentik/BlakID) with pinned X.509 signing certificates, RBAC role mapping, CSRF origin validation, and mandatory per-chamber `forward_auth`.
4. **Tamper-Evident Auditability:** Every security-relevant event is appended to a SHA-256 hash-chained SQLite ledger and mirrored to Microsoft Sentinel (`NineLivesAudit_CL`) via Azure Monitor DCE/DCR for independent verification.
5. **Minimal Runtime Attack Surface:** The API runs as a ~30 MB `.NET 11 Native AOT` binary on a chiseled distroless image (`UID 1654`, `read_only: true`, `cap_drop: [ALL]`, zero shell, zero JIT).

---

## 2. Threat Model & Data Flow Diagram

![NineLives STRIDE Threat Model DFD](diagrams/threat-model-dfd.png)

*(Vector source: [threat-model-dfd.svg](diagrams/threat-model-dfd.svg))*

---

## 3. Protected Assets & Trust Boundaries

### Critical Assets
| Asset ID | Asset | Security Properties | Impact if Compromised |
| :--- | :--- | :--- | :--- |
| **A-01** | Session Encryption Key (`AES-256-GCM`) | Confidentiality, Integrity | Arbitrary session & chamber token forgery across all RBAC roles. |
| **A-02** | Sentinel HMAC Webhook Secret & API Keys | Confidentiality | Unauthorized incident ingestion, spam chamber creation (DoS), false STIX TI indicators. |
| **A-03** | SAML 2.0 Pinned IdP Signing Certs & RBAC Mapping | Integrity | Identity spoofing or privilege escalation to `PlatformAdmin`. |
| **A-04** | Kasm Developer API Credentials & Legacy Docker Proxy | Confidentiality, Availability, Integrity | Unauthorized session provisioning/destruction, quota exhaustion, or container lifecycle abuse. |
| **A-05** | Cyberbro CTI Engine & Upstream CTI API Keys | Confidentiality, Availability | Quota exhaustion, API key theft, or internal pivoting via unauthenticated Cyberbro API. |
| **A-06** | Investigation Cases & SHA-256 Audit Ledger | Integrity, Confidentiality | Evidence tampering, repudiation of analyst actions, leakage of sensitive incident artifacts. |
| **A-07** | Active Ephemeral Browser Sessions (Kasm CE / Neko) | Isolation, Confidentiality | Unauthorized analyst session hijacking, screenshot/credential theft, or lateral network pivoting. |
| **A-08** | Host / Azure VNet / Cloud IMDS (`169.254.169.254`) | Confidentiality, Integrity | Managed Identity token theft (Azure) or host/Tailnet compromise (homelab). |

### Trust Boundaries (`TB-1` – `TB-6`)
| Boundary | Zone Name | Hosting Components (Azure / Homelab) | Entry Controls |
| :--- | :--- | :--- | :--- |
| **TB-1** | **External Analysts & Identity Plane** | SOC analyst browsers, Tailscale Serve (`:8490`) / Corporate VPN, Microsoft Entra ID / BlakID Authentik SAML 2.0 IdP | Conditional Access / MFA, Tailnet ACLs, TLS 1.3 |
| **TB-2** | **Ingress & WAF Edge** | Azure Front Door / Application Gateway WAF (Azure) or Caddy 2 Reverse Proxy (Homelab) | TLS 1.3, OWASP WAF, HSTS/CSP, 36 MB body limit, `forward_auth` chamber gate, `TrustedProxyCidrs` |
| **TB-3** | **NineLives Control Plane** | Azure Container Apps / AKS or `ninelives-api` (`.NET 11 Native AOT`, chiseled non-root) | Pinned-cert SAML 2.0 SP, RBAC policies, `CsrfOriginValidationMiddleware`, `SentinelHmacValidator` replay cache, `ISsrfGuard`, rate limiting |
| **TB-4** | **Internal Privileged Control Plane** | Azure Key Vault (Private Link), Encrypted SQLite/PostgreSQL, `docker-socket-proxy` (`internal_net`), `cyberbro` on dedicated `cti_egress_net` (`10.219.4.0/28`) | `internal: true` bridge / Private Link, zero public ports, Docker API allowlist (`CONTAINERS`/`NETWORKS` only), network isolation from `detonation_net` |
| **TB-5** | **Untrusted Detonation Zone** | Ephemeral `m1k1o/neko` chambers (`detonation_net` `10.219.3.0/24`) + Azure Firewall / Hardened Squid 6 Egress Proxy | `CapDrop=ALL`, 2 GiB RAM / 2 vCPU / 512 PIDs, `Dns=["127.0.0.1"]` sinkhole, UDR `0.0.0.0/0` / `DOCKER-USER` forced egress, RFC1918/IMDS/`10.219.0.0/16` deny |
| **TB-6** | **Microsoft Sentinel SOAR & SIEM** | Microsoft Sentinel, Azure Logic Apps playbooks, Azure Monitor DCE/DCR, Log Analytics (`NineLivesAudit_CL`) | Managed Identity + Key Vault `secureData`, HMAC-SHA256 timestamped webhooks, Markdown output sanitization |

---

## 4. Data Flow Inventory (`DF-01` – `DF-12`)

| Flow ID | Source -> Destination | Crosses | Protocol / Port | Authentication & Integrity | Encryption |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DF-01** | Analyst Browser <-> Entra ID / BlakID IdP | `TB-1` | HTTPS / 443 (SAML 2.0 Redirect/POST) | Pinned X.509 XMLDSig (`xml-exc-c14n#`), `InResponseTo` & `Assertion/@ID` replay protection | TLS 1.3 |
| **DF-02** | Analyst Browser -> Caddy 2 / Front Door WAF | `TB-1` -> `TB-2` | HTTPS / 443, WebRTC UDP 52000–52199 | `__Host-ninelives_session` (AES-256-GCM) + `X-Requested-With: NineLives` | TLS 1.3 / DTLS-SRTP |
| **DF-03** | Caddy 2 / WAF -> NineLives API | `TB-2` -> `TB-3` | HTTP/HTTPS :8080 (Private Link / `frontend_net`) | Session cookie or scoped API key; `X-Real-IP` validated strictly against `TrustedProxyCidrs` | Private VNet / TLS |
| **DF-04** | Caddy 2 / WAF -> NineLives API (`forward_auth`) | `TB-2` -> `TB-3` | HTTP/HTTPS :8080 (`/api/v1/chambers/{id}/authorize`) | RBAC session or short-lived AES-256-GCM chamber token; issues scoped chamber cookie | Private VNet / TLS |
| **DF-05** | Caddy 2 / WAF -> Ephemeral Neko Chamber | `TB-2` -> `TB-5` | HTTP/WebSocket :8080 + WebRTC UDP | Allowed **only** after `DF-04` returns HTTP 200; unique ephemeral chamber password | TLS 1.3 (edge) / DTLS-SRTP |
| **DF-06** | NineLives API -> Key Vault & SQLite / PostgreSQL | `TB-3` -> `TB-4` | HTTPS / 443 (Private Link) & Local/Private DB | Azure Managed Identity / encrypted volume; SHA-256 hash chain on every audit row | TLS 1.3 / CMK at rest |
| **DF-07** | NineLives API -> Cyberbro CTI Engine | `TB-3` -> `TB-4` | HTTP :5000 (`cti_egress_net` `10.219.4.0/28`) | Network-enforced (`ninelives-api` is sole caller after SAML/RBAC enforcement) | Isolated internal bridge |
| **DF-08** | NineLives API -> Docker Socket Proxy | `TB-3` -> `TB-4` | HTTP :2375 (`internal_net`, `internal: true`) | Least-privilege API allowlist (`CONTAINERS=1`, `NETWORKS=1`, `EXEC=0`, `IMAGES=0`, `SECRETS=0`) | Isolated internal bridge |
| **DF-09** | Docker Socket Proxy -> Ephemeral Neko Chambers | `TB-4` -> `TB-5` | Local Docker Daemon Socket (`/var/run/docker.sock`) | Scoped container create/start/kill/force-remove only; pre-pulled approved images only | Host Unix socket |
| **DF-10** | Ephemeral Neko Chambers -> Squid 6 / Azure Firewall | `TB-5` | HTTP/CONNECT :3128 or UDR `0.0.0.0/0` | Mandatory `HTTP_PROXY`/`HTTPS_PROXY` + `Dns=["127.0.0.1"]` sinkhole + NSG/UDR | TLS inside CONNECT |
| **DF-11** | Squid 6 / Azure Firewall -> Untrusted Public Web | `TB-5` -> Internet | HTTP 80 / HTTPS 443 | Strict ACL allowlist (public IPs only); blocks RFC1918, IMDS, ULA, `10.219.0.0/16`, Tailnet | TLS 1.2/1.3 |
| **DF-12** | Sentinel / Logic Apps <-> NineLives API | `TB-6` <-> `TB-3` | HTTPS / 443 | Inbound: HMAC-SHA256 + ±5m timestamp + single-use replay cache. Outbound: Managed Identity / OAuth2 | TLS 1.3 |

---

## 5. STRIDE Threat Matrix (`T-01` – `T-14`)

| Threat ID | STRIDE | Target / Flow | Threat Scenario | Existing & Remediated Mitigations | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T-01** | **Spoofing** | `TB-1` -> `TB-3` (`DF-01`) | Attacker crafts XML Signature Wrapping (XSW 1–8) or injects a rogue `<KeyInfo>` cert into a SAML `Response` to impersonate `PlatformAdmin`. | AOT-native `ExclusiveXmlCanonicalizer` (`xml-exc-c14n#`), duplicate `ID` rejection, strict pinned-certificate verification (`IdpSigningCertificatesPem`), claims parsed solely from verified node. | `XmlDsigAndSamlTests` (XSW, tampered assertion, rogue key tests) |
| **T-02** | **Spoofing / EoP** | `TB-2` -> `TB-5` (`DF-04`, `DF-05`) | Unauthenticated user guesses or intercepts `/chambers/chm-*` path and connects directly to a live Neko browser chamber bypassing API auth. | **`TM-01 FIXED`**: Mandatory Caddy `forward_auth` calling `/api/v1/chambers/{chamberId}/authorize`, verifying session/token and issuing a chamber-scoped `HttpOnly; Secure` cookie. | `ChamberAuthorizationTests` + Caddy integration checks |
| **T-03** | **Spoofing / Repudiation** | `TB-6` -> `TB-3` (`DF-12`) | Attacker captures a valid Sentinel Logic App HMAC-signed webhook request and replays it repeatedly within the ±5-minute skew window to flood chambers. | **`TM-05 FIXED`**: `SentinelHmacValidator` enforces constant-time HMAC-SHA256 comparison, ±5m timestamp validation, and a bounded single-use replay cache keyed by request signature/nonce. | `SentinelHmacValidatorTests` (replay rejection & window tests) |
| **T-04** | **Spoofing / Repudiation** | `TB-2` -> `TB-3` (`DF-03`) | Attacker injects spoofed `X-Forwarded-For` / `X-Real-IP` headers to bypass per-IP rate limiting or poison audit log source IPs. | **`TM-07 FIXED`**: `GetClientIp()` only trusts proxy headers when the immediate socket peer IP matches `Security:TrustedProxyCidrs`; otherwise uses the direct TCP remote IP. | `TrustedProxyIpTests` (spoofed header & CIDR allowlist tests) |
| **T-05** | **Tampering / EoP** | `TB-1` -> `TB-3` (`DF-02`, `DF-03`) | Malicious site tricks a logged-in SOC analyst's browser (holding a `SameSite=Lax` cookie) into firing cross-site state-changing API calls (launching/burning chambers or creating cases). | **`TM-04 FIXED`**: `CsrfOriginValidationMiddleware` validates `Origin`/`Referer` against allowed host origins AND requires custom header `X-Requested-With: NineLives` on cookie-authenticated mutations. | `CsrfOriginValidationMiddlewareTests` |
| **T-06** | **Tampering / Info Disc.** | `TB-3` -> `TB-6` (`DF-12`) | Hostile phishing URL or malicious filename embeds Markdown/HTML links or control characters that render misleading clickable links inside Microsoft Sentinel Incident Comments. | **`TM-06 FIXED`**: `SentinelSoarClient` strips/escapes Markdown control tokens, defangs URLs/IOCs, and sanitizes filenames prior to comment write-back. | `SentinelSoarClientTests` (Markdown injection escaping) |
| **T-07** | **Tampering / Repudiation** | `TB-3` -> `TB-4` (`DF-06`) | Compromised host administrator modifies or deletes SQLite audit rows to cover up unauthorized chamber detonation or RBAC changes. | Every `AuditEntry` is linked via `EntryHash = SHA256(SequenceId \| ... \| PreviousHash)`. Continuous export to Microsoft Sentinel `NineLivesAudit_CL` + KQL hash-chain break alert + `GET /api/v1/audit/verify`. | `AuditHashChainTests` + Sentinel KQL rule |
| **T-08** | **Info Disclosure** | `TB-2` -> `TB-3` (`DF-03`) | Unauthenticated caller scrapes `/metrics` to enumerate active chamber counts, error patterns, or operational telemetry. | **`TM-06 FIXED`**: `Security:RequireAuthForMetrics` defaults to `true`, enforcing authenticated access (`PlatformAdmin` / scoped scrape key) on `/metrics`. | `MetricsAuthTests` |
| **T-09** | **EoP / Info Disclosure** | `TB-5` -> `TB-4` (`DF-07`) | Malware escaping Firefox inside a Neko chamber on `detonation_net` pivots laterally to unauthenticated `cyberbro:5000` to abuse CTI API keys or exfiltrate threat queries. | **`TM-02 FIXED`**: `cyberbro` is moved to dedicated `cti_egress_net` (`10.219.4.0/28`) and completely removed from `detonation_net`; NSGs/bridge isolation eliminate any L3 path from chambers. | Docker Compose network audit & container isolation tests |
| **T-10** | **Info Disclosure / EoP** | `TB-5` -> Internet / Host (`DF-10`, `DF-11`) | Malware inside a Neko chamber bypasses `HTTP_PROXY` to exfiltrate data over raw DNS, injects env-vars via crafted `targetUrl`, or reaches internal `10.219.0.0/16` / IMDS via Squid misconfiguration. | **`TM-03 FIXED`**: Chambers receive `Dns=["127.0.0.1"]` sinkhole, `targetUrl` rejects control/newline chars, Squid 6 ACL explicitly denies RFC1918 + IMDS + `10.219.0.0/16` + Tailnet, and Cyberbro runs with minimal capabilities (`SETUID/SETGID/CHOWN/DAC_OVERRIDE`). | `NekoChamberOrchestratorTests` + Squid 6 ACL verification |
| **T-11** | **Info Disclosure (SSRF)** | `TB-3` -> `TB-4` / Cloud IMDS | Analyst or Sentinel playbook submits a URL that resolves (initially or via 302 redirect / DNS rebinding) to `169.254.169.254`, `127.0.0.1`, or `10.x.x.x` during pre-flight phishing inspection. | `ISsrfGuard` enforces `http`/`https` only, resolves DNS prior to connection, denies RFC1918/loopback/IMDS/CGNAT/ULA/multicast, and re-validates every redirect hop. | `SsrfGuardTests` (IPv4/IPv6/IMDS/redirect re-validation) |
| **T-12** | **Denial of Service** | `TB-1` -> `TB-3` (`DF-01`) | Attacker sends Billion Laughs / DTD entity expansion XML to `/saml/acs` or floods `/api/v1/chambers` to exhaust host CPU/RAM/UDP ports. | XML parser sets `DtdProcessing.Prohibit`, `XmlResolver = null`, bounded character limits; per-IP rate limiting; strict `MaxConcurrentChambers` cap; per-chamber cgroups (2 GiB RAM, 2 vCPU, 512 PIDs); 36 MB proxy body limit. | `XmlDsigAndSamlTests` + `ChamberLimitTests` |
| **T-13** | **Elevation of Privilege** | `TB-3` -> Host (`DF-08`) | Compromise of `ninelives-api` attempts to break out to the Docker host via `docker exec`, mounting `/` volumes, or pulling malicious images. | Zero direct `/var/run/docker.sock` mount; `docker-socket-proxy` strictly disables `EXEC=0`, `IMAGES=0`, `VOLUMES=0`, `SECRETS=0`, `SYSTEM=0`, `SWARM=0`, `BUILD=0`; chiseled image has no shell/curl/JIT and runs as non-root `UID 1654`. | `docker-compose.yml` & Dockerfile security posture audit |
| **T-14** | **Info Disclosure** | `TB-3` / `TB-6` | Secrets (session key, HMAC secret, CTI API keys) leak into Logic App run history, container logs, or git history. | Azure Logic Apps set `secureData` (`inputs`/`outputs`) and retrieve secrets via Managed Identity from Azure Key Vault; homelab uses Agent Vault injection; `EnableDevBootstrapAuth` forced `false` in production. | ARM template static review & config validation tests |

---

## 6. Codebase Security Audit & Remediation Log (`TM-01` – `TM-07`)

During deep threat modeling and full codebase review, **7 security findings** were identified, prioritized, remediated in code/configuration, and locked down with automated regression tests.

| ID | Severity | Finding & Attack Scenario | Exact Remediation Implemented | Verification | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TM-01** | **High** | **Unauthenticated Neko Chamber Reverse-Proxy Bypass in Caddy:** Caddy routed `/chambers/<chamberId>/*` directly to `ninelives-<chamberId>:8080` with `forward_auth` commented out, allowing any reachable client knowing/guessing a chamber ID to access the Neko UI without API authorization. | Added `GET /api/v1/chambers/{chamberId}/authorize` in `NineLives.Api` validating RBAC sessions or short-lived AES-256-GCM chamber tokens and issuing a scoped chamber cookie; enabled mandatory Caddy `forward_auth` on `@chamber` routes. | Unit & integration tests verifying 401/403 without valid session/token and 200 + scoped cookie for authorized operators. | **FIXED** |
| **TM-02** | **High** | **Lateral Movement from `detonation_net` to Unauthenticated `cyberbro`:** Sharing network reachability or egress paths between untrusted `m1k1o/neko` chambers and unauthenticated `cyberbro:5000` risked compromised browsers pivoting to CTI endpoints and API keys. | Separated `cyberbro` onto a dedicated `cti_egress_net` (`10.219.4.0/28`), completely removing it from `detonation_net`. Only `ninelives-api` (after SAML/RBAC) can reach Cyberbro. | Compose network topology verification & isolation assertions confirming zero route from `detonation_net` to `cyberbro`. | **FIXED** |
| **TM-03** | **High** | **Detonation Container Direct DNS Exfiltration, Env-Var Injection, Squid 6 ACL & Cyberbro Capabilities:** Chambers could resolve external DNS directly bypassing HTTP proxy, malformed `targetUrl` values could inject control/newline chars into container env vars, Squid ACLs needed Squid 6 syntax + explicit `10.219.0.0/16` block, and Cyberbro capability drop needed exact minimal POSIX caps. | Configured `Dns=["127.0.0.1"]` sinkhole on spawned Neko containers; rejected control/newline characters in `targetUrl`; hardened `deploy/squid/squid.conf` with Squid 6-compatible ACLs explicitly blocking `10.219.0.0/16`, RFC1918, IMDS, and Tailnet; scoped Cyberbro capabilities to minimal `SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`. | `NekoChamberOrchestrator` unit tests (DNS sinkhole + control-char rejection) and Squid 6 `squid -k parse` validation. | **FIXED** |
| **TM-04** | **High** | **CSRF on `SameSite=Lax` Cookie-Authenticated State-Changing APIs:** Cookie-authenticated POST/PUT/DELETE endpoints were vulnerable to cross-site request forgery in browser contexts or top-level navigation edge cases without explicit origin and custom-header verification. | Implemented `CsrfOriginValidationMiddleware` enforcing strict `Origin`/`Referer` host matching and requiring the custom header `X-Requested-With: NineLives` on cookie-authenticated state-changing requests (exempting SAML ACS & HMAC-signed webhooks). | `CsrfOriginValidationMiddleware` tests covering missing header, mismatched Origin, valid SPA calls, and API-key/HMAC exemptions. | **FIXED** |
| **TM-05** | **Medium-High** | **Sentinel HMAC Webhook Replay Within ±5m Window:** Valid HMAC-SHA256 webhook signatures remained replayable for up to 10 minutes (±5m clock skew) if intercepted in transit or logs. | Added a bounded, TTL-expiring single-use replay cache inside `SentinelHmacValidator` rejecting duplicate signed requests within the timestamp validity window. | `SentinelHmacValidator` tests verifying first delivery succeeds and immediate replay of the identical payload/signature/timestamp fails. | **FIXED** |
| **TM-06** | **Medium** | **Sentinel Markdown Injection & Unauthenticated `/metrics` Exposure:** Untrusted filenames/URLs written into Sentinel incident comments could inject arbitrary Markdown links/formatting; Prometheus `/metrics` was reachable without authentication by default. | Added Markdown sanitization & IOC defanging in `SentinelSoarClient` before posting comments; added `Security:RequireAuthForMetrics` (default `true`) gating `/metrics` behind authentication. | `SentinelSoarClient` sanitization tests and `/metrics` 401/200 authorization tests. | **FIXED** |
| **TM-07** | **Medium** | **Reverse-Proxy Client IP Spoofing / Loss of Real Client IP:** Naively reading `X-Forwarded-For` / `X-Real-IP` allowed spoofed IPs from untrusted peers, while ignoring them lost real analyst IPs behind Caddy/WAF. | Implemented `Security:TrustedProxyCidrs` CIDR-validated proxy header extraction in `GetClientIp()`, trusting forwarded headers **only** when the direct peer IP falls within configured proxy CIDRs. | `GetClientIp` unit tests across direct peers, trusted proxy CIDRs, and untrusted spoofing attempts. | **FIXED** |

---

## 7. Residual Risk Register

| Risk ID | Description | Likelihood | Impact | Accepted Mitigation / Compensating Control |
| :--- | :--- | :--- | :--- | :--- |
| **RR-01** | **Kernel Zero-Day Container Escape from Neko Chamber:** A Linux kernel privilege-escalation exploit executed from a compromised browser could attempt container escape despite `CapDrop=ALL` and cgroups. | Low | High | Mitigate further in production by running detonation workloads on dedicated **gVisor / Kata Containers** runtime class or Azure Container Apps / AKS confidential/isolated node pools with strict AppArmor/seccomp profiles and short 15-minute TTLs. |
| **RR-02** | **Malicious Browser Traffic Over Approved Public HTTPS (443):** A detonated phishing site can still communicate with attacker C2 over public port 443 via Squid/Azure Firewall (inherent to browsing live URLs). | High | Low | Chambers contain zero corporate credentials, zero persistent volumes, and zero internal network reachability. All CONNECT destinations are JSON-logged to Sentinel for post-incident hunting. |
| **RR-03** | **Remote Streaming Transport Exposure:** Kasm Workspaces CE streams over HTTPS/WebSocket (`KasmVNC`), removing the need to open UDP media port ranges; legacy `m1k1o/neko` mode requires UDP `52000–52199/udp`. | Low–Medium | Low | Default to Kasm Workspaces CE over Tailscale/VPN HTTPS with per-session JWT `session_token` and short TTLs; when running legacy Neko mode, restrict UDP ingress strictly to corporate VPN / Tailnet CIDRs. |
| **RR-04** | **Single-Node SQLite Availability (Homelab):** Homelab deployments use local SQLite WAL storage on a single Docker volume. | Low | Medium | Continuous DCR audit export to Microsoft Sentinel preserves audit integrity off-box; enterprise Azure deployments migrate to **Azure Database for PostgreSQL Flexible Server** (Zone-Redundant, Private Link). |

---

## 8. Production Azure Hardening Checklist

Before deploying NineLives to an enterprise Microsoft Azure subscription, verify every control below:

- [ ] **Identity & SSO (`TB-1`):** Register NineLives as a Microsoft Entra ID Enterprise Application with **SAML 2.0**, Conditional Access (MFA + compliant devices), `Saml2__AllowIdpInitiated=false`, pinned X.509 signing certificate, and explicit Entra Security Group GUID mappings (`SocViewer`, `SocAnalyst`, `DetonationOperator`, `PlatformAdmin`).
- [ ] **Ingress & WAF (`TB-2`):** Place **Azure Front Door Premium** or **Application Gateway WAF v2** (OWASP CRS 3.2 in Prevention mode) in front of NineLives over **Azure Private Link**; configure `Security__TrustedProxyCidrs` strictly to the Front Door/App Gateway subnet CIDR.
- [ ] **Compute Hardening (`TB-3`):** Deploy `NineLives.Api` to **Azure Container Apps** (VNet-integrated, internal ingress) or **AKS** with read-only root filesystem, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `runAsNonRoot: true` (`UID 1654`), and **Microsoft Defender for Containers** enabled.
- [ ] **Secrets & Key Rotation (`TB-4`):** Store `Security__SessionEncryptionKeyBase64`, `Sentinel__WebhookHmacSecret`, SAML certificates, and Cyberbro CTI API keys exclusively in **Azure Key Vault** (Private Endpoint only, RBAC enabled, public network access disabled), accessed via **Managed Identity**. Rotate HMAC and API keys every 90 days.
- [ ] **Network Policies & Forced Tunneling (`TB-5`):**
  - Isolate detonation pods/containers in a dedicated subnet (`10.219.3.0/24`) with an **NSG** denying all east-west traffic to `10.219.1.0/24`, `10.219.2.0/24`, and `10.219.4.0/28`.
  - Attach a **User-Defined Route (UDR)** forcing `0.0.0.0/0` through **Azure Firewall** (or hardened Squid proxy) with explicit rules denying RFC1918, `169.254.169.254/32` (IMDS), and internal DNS zones.
  - On AKS, enforce Kubernetes `NetworkPolicy` (Calico/Cilium) + dedicated taint/toleration detonation node pool (ideally Kata Containers / Sandbox pods).
- [ ] **SIEM & SOAR Hygiene (`TB-6`):** Deploy Logic App ARM templates with **Managed Identity** + `secureData` enabled; enable the `NineLivesAudit_CL` Data Collection Rule (DCR) and schedule the Sentinel KQL hash-chain integrity alert rule (`deploy/sentinel/kql/ninelives-hunting.kql`).
- [ ] **Supply Chain & Image Hygiene:** Mirror and sign approved `NineLives.Api` and `m1k1o/neko` images inside a private **Azure Container Registry (ACR)** with Defender vulnerability scanning enabled and `docker-proxy` `IMAGES=0` preserved.

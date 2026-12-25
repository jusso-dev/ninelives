# Security Policy: NineLives Cyber SOAR

> **"Burn a life, not an endpoint."**

NineLives is built from the ground up as a **security-first** SOC detonation and SOAR platform. Because it intentionally interacts with hostile phishing infrastructure, suspicious files, and enterprise SIEM workflows, every layer assumes hostile input and enforces defence-in-depth by default.

## Security Architecture & Threat Model Mitigations

> **Full STRIDE Threat Model & DFD:** See [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md) for the complete Data Flow Diagram (`TB-1` to `TB-6`, `DF-01` to `DF-12`), STRIDE Threat Matrix (`T-01` to `T-14`), Residual Risk Register, and Production Azure Hardening Checklist.

### Verified Codebase Security Audit Remediations (`TM-01` to `TM-07`)

| Finding | Severity | Remediation Implemented | Status |
| :--- | :--- | :--- | :--- |
| **TM-01** | High | Enforced mandatory Caddy `forward_auth` against `GET /api/v1/chambers/{chamberId}/authorize` with scoped chamber cookies, closing unauthenticated reverse-proxy bypasses. | **FIXED** |
| **TM-02** | High | Isolated unauthenticated `cyberbro` onto a dedicated `cti_egress_net` (`10.219.4.0/28`), removing it from `detonation_net` to eliminate lateral movement from compromised chambers. | **FIXED** |
| **TM-03** | High | Hardened legacy Neko containers with `Dns=["127.0.0.1"]` sinkhole and `targetUrl` control-character rejection; updated Squid 6 ACLs to block `10.219.0.0/16`, RFC1918, IMDS, and Tailnet; scoped Cyberbro to minimal capabilities (`SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`). | **FIXED** |
| **TM-04** | High | Added `CsrfOriginValidationMiddleware` requiring `X-Requested-With: NineLives`, `Sec-Fetch-Site: same-origin` or a matching `Origin` on cookie-authenticated state-changing APIs. | **FIXED** |
| **TM-05** | Medium-High | Added a bounded single-use replay cache in `SentinelHmacValidator` preventing HMAC webhook replay within the +/- 5-minute timestamp skew window. | **FIXED** |
| **TM-06** | Medium | Added Markdown sanitisation and IOC defanging in `SentinelSoarClient` and gated `/metrics` behind authentication (`Security:RequireAuthForMetrics`, default `true`). | **FIXED** |
| **TM-07** | Medium | Implemented `Security:TrustedProxyCidrs` CIDR-validated proxy header extraction in `GetClientIp()`, preventing spoofed `X-Forwarded-For`/`X-Real-IP` headers while preserving real client IPs behind Caddy/WAF. | **FIXED** |

### 1. SAML 2.0 Authentication & XML Hardening (XSW / XXE / Replay)
| Threat | Mitigation in NineLives |
| :--- | :--- |
| **XXE & Billion Laughs DoS** | All SAML XML parsing strictly enforces `DtdProcessing.Prohibit` and `XmlResolver = null` with bounded XML reader limits. |
| **XML Signature Wrapping (XSW 1 to 8)** | Custom AOT-native Exclusive XML Canonicalisation (`http://www.w3.org/2001/10/xml-exc-c14n#`) and `XmlDsigVerifier` verify the exact referenced `<Assertion>` or `<Response>` element by unique `ID` attribute, reject duplicate IDs, and extract claims **only** from the cryptographically verified node. |
| **Certificate Spoofing / Key Injection** | Embedded `<KeyInfo>` certificates in SAML assertions are never trusted blindly; signatures are verified strictly against operator-pinned X.509 certificates (`Saml2__IdpSigningCertificatesPem`). |
| **Assertion Replay & CSRF** | Strict SP-initiated SSO (`Saml2__AllowIdpInitiated=false` by default), `InResponseTo` request ID tracking with bounded TTL, a cookie that ties each request to the browser that started it (`Saml2__RequireSameBrowser=true`), `Assertion/@ID` replay cache, and `NotBefore` / `NotOnOrAfter` clock-skew enforcement. |
| **Session Hijacking** | Stateless/encrypted AES-256-GCM authenticated session tokens stored in `__Host-ninelives_session` cookies (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`). |

### 2. SSRF & Internal Network Protection
| Layer | Defence |
| :--- | :--- |
| **Application Layer (`ISsrfGuard`)** | Validates URL schemes (`http`/`https` only), resolves DNS ahead of connection, and rejects RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local and cloud IMDS (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and multicast ranges. Re-validates every HTTP redirect hop to defeat DNS rebinding and open-redirect SSRF. |
| **Network Layer (`egress-proxy`)** | Hardened Squid egress proxy (`deploy/squid/squid.conf`) independently blocks all private/loopback/IMDS/internal-DNS destinations and logs every HTTP/CONNECT request as structured JSON. |
| **Service Mesh Layer (`internal_net`)** | `cyberbro` and `docker-proxy` have no host ports and sit on separate `internal: true` bridges, so neither can reach the other (`TM-17`). Cyberbro's lack of native authentication is neutralised because only `ninelives-api` (behind SAML/RBAC) can reach it. |

### 3. Container Breakout, Detonation Isolation & Admin Workspace Quarantine
| Control | Implementation |
| :--- | :--- |
| **Kasm Workspaces CE API Isolation (Primary)** | With `Kasm:Enabled=true` (default), `ninelives-api` requires **zero Docker socket access**. It calls Kasm Workspaces CE strictly over TLS-verified HTTPS (`get_images`, `request_kasm`, `get_kasm_status`, `destroy_kasm`) after `ISsrfGuard` and control-character validation, enforces concurrency quotas, and automatically destroys expired sessions via `ChamberReaperService`. |
| **Admin Workspace Quarantine Controls (`PlatformAdmin` Only)** | Administrators with `chambers:quarantine` can immediately isolate any single workspace (`POST /api/v1/chambers/{chamberId}/quarantine`) or all running workspaces from the SOC Console. Quarantining transitions the session to `Quarantined`, locks out analyst token minting (`423 Locked`) and reverse-proxy `forward_auth` (`403 Forbidden`), optionally terminates the upstream container immediately (`terminateUpstreamSession: true`), preserves concurrency quota accounting until burned, and writes a tamper-evident `chamber.quarantine` audit entry. Admins can later release (`POST /api/v1/chambers/{chamberId}/release`) or permanently burn the workspace. |
| **No Direct Docker Socket (Legacy Mode)** | When optional legacy Docker/`m1k1o/neko` mode (`Kasm:Enabled=false`) is used, `ninelives-api` never mounts `/var/run/docker.sock`. It communicates exclusively with `tecnativa/docker-socket-proxy` (started by `--profile neko`) over `docker_api_net`, which nothing else joins, with `CONTAINERS=1, POST=1, NETWORKS=1, INFO=1` and explicitly `0` for `EXEC`, `IMAGES`, `SECRETS`, `SWARM`, `SYSTEM`, `VOLUMES`, `AUTH`, and `BUILD`. |
| **Chiseled Native AOT Runtime** | `ninelives-api` compiles to a stripped `.NET 11 Native AOT` binary running on `mcr.microsoft.com/dotnet/runtime-deps:11.0-resolute-chiseled` with no shell (`/bin/sh`), no package manager, non-root `USER $APP_UID`, `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`. |
| **Ephemeral Browser Session Hardening** | Kasm CE sessions run as disposable single-use browser containers streamed via HTTPS/KasmVNC with short TTLs and forced destruction (`force: true`). Legacy Neko containers enforce 2 GiB RAM, 2 vCPU, 512 PIDs, `Dns=["127.0.0.1"]` sinkhole, Docker `pause` during quarantine, and Squid `egress-proxy` isolation. |

### 4. Tamper-Evident Audit Ledger & SIEM Continuity
- Every security-relevant action (authentication, refused permission or API key, SSRF block, URL inspection, artefact analysis, Sentinel ingest, chamber launch, admin quarantine/release, and chamber burn) is persisted to SQLite and exported as JSONL/CEF with a **SHA-256 hash chain** (`EntryHash = SHA256(SequenceId | EntryId | TimestampUtc | ... | PreviousHash)`).
- Chain integrity can be verified via the API (`GET /api/v1/audit/verify`) and continuously monitored in Microsoft Sentinel via KQL analytics over `NineLivesAudit_CL` (`deploy/sentinel/kql/ninelives-hunting.kql`).
- What anyone can repeat without end is recorded in part: the first 20 refusals of a kind in an hour, then number 100, 1,000 and so on.

### 5. Webhook & Automation Security
- Clients that can sign authenticate with **HMAC-SHA256** request signatures (`X-NineLives-Signature` + `X-NineLives-Timestamp`, accepted once). Microsoft Sentinel Logic App playbooks cannot, and use a scoped least-privilege API key (`SoarAutomation` role) retrieved from Azure Key Vault via Managed Identity (`secureData` enabled so secrets never appear in run history).
- `Security__EnableDevBootstrapAuth` defaults to `false` and is explicitly forced to `"false"` in production `docker-compose.yml`.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| Latest release and `main` | Yes |
| Older pre-release commits | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

1. Use **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability`) on `jusso-dev/ninelives`, or contact the maintainer directly.
2. Include:
   - Affected component (for example, SAML verifier, SSRF guard, Kasm/Neko orchestrator, quarantine controls, Sentinel playbook, or Docker stack).
   - Minimal reproduction steps or proof-of-concept.
   - Potential security impact and any suggested remediation.
3. Response targets:
   - **Acknowledgement:** within 48 hours.
   - **Triage & severity assessment:** within 5 business days.
   - **Fix & coordinated disclosure:** prioritised by CVSS severity, with credit given to reporters who wish to be acknowledged.

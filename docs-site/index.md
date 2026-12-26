---
layout: home

hero:
  name: NineLives Cyber SOAR
  text: Burn a life, not an endpoint.
  tagline: Exhaustive operator, analyst, administrator, and integration documentation for the .NET 11 Native AOT Cyber SOAR & Ephemeral Kasm Workspaces CE Browser Detonation Platform.
  image:
    src: /assets/ninelives-logo.png
    alt: NineLives Cyber SOAR Logo
  actions:
    - theme: brand
      text: Explore All User Actions
      link: /actions/navigation-and-workspace
    - theme: alt
      text: Roles & RBAC Matrix
      link: /roles/
    - theme: alt
      text: Screenshot Gallery (20)
      link: /screenshots/

features:
  - title: Five Least-Privilege RBAC Roles
    details: Complete guides and UI visibility matrices for SocViewer, SocAnalyst, DetonationOperator, SoarAutomation, and PlatformAdmin with Microsoft Entra ID App Role & Group GUID mappings.
    link: /roles/
    linkText: View RBAC Matrix
  - title: Ephemeral Kasm Workspaces CE Sandboxes
    details: Launch disposable Firefox, Chromium, and Tor Browser sessions over KasmVNC with short-lived AES-256-GCM tokens, automatic TTL reaping, and one-click Burn Life disposal.
    link: /actions/detonation-chambers
    linkText: Detonation Chambers Guide
  - title: PlatformAdmin Workspace Quarantine
    details: Immediately freeze single or all running browser workspaces with 423 Locked / 403 Forbidden analyst lockout, forensic hold inspection, Release, or Burn Life containment.
    link: /actions/workspace-quarantine
    linkText: Workspace Quarantine Guide
  - title: Phishing, Artefact & Cyberbro CTI Triage
    details: SSRF-guarded URL redirect & TLS inspection, 25 MiB in-memory static malware analysis (29 YARA rules + Shannon entropy), reported email triage, and an air-gapped RBAC-gated Cyberbro workbench.
    link: /actions/phishing-triage
    linkText: Triage & Analysis Workflows
  - title: Microsoft Sentinel Bidirectional SOAR
    details: Logic App playbooks with a scoped key from Key Vault, replay-protected HMAC-SHA256 webhooks for other clients, sanitised Incident Comments, STIX 2.1 Threat Intelligence upload, and Azure Monitor DCR audit streaming (NineLivesAudit_CL).
    link: /integrations/sentinel-soar
    linkText: Sentinel SOAR Integration
  - title: Tamper-Evident SHA-256 Audit Ledger
    details: Every authentication, triage, enrichment, quarantine, and burn event is cryptographically hash-chained in SQLite, verifiable via API/UI, and exportable in ArcSight/Sentinel CEF v0.
    link: /actions/audit-and-compliance
    linkText: Audit & Compliance Guide
---

## Choose Your Role Playbook

Every surface in the NineLives Enterprise Control Plane dynamically adapts to the caller's resolved RBAC permissions—and every backend endpoint enforces the exact same policy server-side. Select your role below for an exhaustive walkthrough of what you see, what actions you can perform, and which endpoints are restricted.

<div class="nl-role-cards">
  <a class="nl-role-card" href="./roles/soc-viewer">
    <span class="nl-role-pill nl-role-viewer">SocViewer</span>
    <h4>3 Permissions · Read-Only</h4>
    <p>Monitor active &amp; quarantined chambers, inspect investigation cases in the 5-tab drawer, and verify the SHA-256 audit ledger.</p>
  </a>
  <a class="nl-role-card" href="./roles/soc-analyst">
    <span class="nl-role-pill nl-role-analyst">SocAnalyst</span>
    <h4>9 Permissions · Triage &amp; CTI</h4>
    <p>Create cases, run SSRF-safe phishing inspection, enrich IoCs in Live Threat Intel (Cyberbro), scan 25 MiB artefacts, export CEF, and write back to Sentinel.</p>
  </a>
  <a class="nl-role-card" href="./roles/detonation-operator">
    <span class="nl-role-pill nl-role-operator">DetonationOperator</span>
    <h4>12 Permissions · Sandboxes</h4>
    <p>All analyst capabilities plus one-click &amp; custom Kasm CE browser launches (Firefox, Chromium, Tor), interactive KasmVNC access, and Burn Life disposal.</p>
  </a>
  <a class="nl-role-card" href="./roles/soar-automation">
    <span class="nl-role-pill nl-role-soar">SoarAutomation</span>
    <h4>11 Permissions · Headless SOAR</h4>
    <p>Automated Sentinel Logic App webhook ingestion, enrichment, and chamber lifecycle management—intentionally without interactive KasmVNC access.</p>
  </a>
  <a class="nl-role-card" href="./roles/platform-admin">
    <span class="nl-role-pill nl-role-admin">PlatformAdmin</span>
    <h4>All 16 Permissions · Governance</h4>
    <p>Exclusive single &amp; bulk Workspace Quarantine/Release containment, searchable Enterprise RBAC &amp; Entra ID Mapping Matrix, and Sentinel DCR audit shipping.</p>
  </a>
</div>

## Operations Control Plane Preview

<ScreenshotFigure
  src="/screenshots/02-control-plane-overview.png"
  alt="NineLives Operations Control Plane Overview"
  title="Operations Control Plane — Executive KPI Strip, Quick Workflows & Live Threat Intel"
  caption="Benchmarked against 10 enterprise security control planes: docked collapsible left rail, global ⌘K Command Palette, live audit chain health & active lives telemetry, KPI summary strip, Quick Workflows launcher, and embedded Cyberbro observable analyser. Click any screenshot across this site to zoom to full 2x Retina resolution."
  :roles="['PlatformAdmin']"
/>

## Quick Links Across the Documentation

| Area | What You'll Find |
| :--- | :--- |
| **[Getting Started](/getting-started/overview)** | Core concepts, deployment options (Dev Compose, Hardened Production + Kasm CE, Native AOT), and Enterprise SAML 2.0 SSO authentication. |
| **[Roles & RBAC Matrix](/roles/)** | Interactive searchable 5×19 permission matrix, Entra ID App Role & Group GUID mappings, UI surface visibility table, and dedicated role guides. |
| **[User Actions & Workflows](/actions/navigation-and-workspace)** | Step-by-step documentation for every button, form, filter, keyboard shortcut (`⌘K`, `Esc`), drawer tab, Kasm CE chamber lifecycle, and admin quarantine control. |
| **[Screenshot Gallery](/screenshots/)** | Annotated visual tour spanning every role perspective, drawer tab, popover, modal, mobile viewport, and live Kasm CE browser workspace. |
| **[Architecture & Threat Model](/architecture/overview)** | Microsoft Azure Enterprise & Homelab topologies, 6 Trust Boundaries (`TB-1`–`TB-6`), STRIDE matrix (`T-01`–`T-14`), and verified remediations (`TM-01`–`TM-07`). |
| **[REST API & Configuration](/reference/api)** | Exhaustive endpoint reference (27+ routes, status codes, payloads, `curl` examples) and complete configuration / environment variable dictionary. |

---
layout: home

hero:
  name: NineLives
  text: Triage and browser isolation for security teams
  tagline: For teams that work with Microsoft Sentinel and Defender.
  image:
    src: /assets/ninelives-mark.svg
    alt: NineLives
  actions:
    - theme: brand
      text: Get Started
      link: /getting-started/overview
    - theme: alt
      text: See the Console
      link: /screenshots/

features:
  - title: Triage
    details: Emails, files, links and incidents become cases, with a verdict and the reasons for it.
    link: /actions/phishing-triage
    linkText: Phishing triage
  - title: Isolation
    details: Pages that nobody should open on their own computer open in a disposable browser.
    link: /actions/detonation-chambers
    linkText: Detonation chambers
  - title: Microsoft Sentinel
    details: Incidents arrive on their own, and findings go back as comments and threat intelligence.
    link: /integrations/sentinel-soar
    linkText: Sentinel integration
  - title: Microsoft Defender
    details: Find who has met an indicator or got the same email, and block it on the devices that Defender manages.
    link: /integrations/defender
    linkText: Defender integration
  - title: Audit ledger
    details: Verify the hash chain offline for successful sign-ins, case changes, chamber operations and recorded exports. Some CEF pages add no entry. Repeated refusals are sampled.
    link: /actions/audit-and-compliance
    linkText: Audit and compliance
  - title: Roles
    details: Five roles, assigned with app roles or groups of Microsoft Entra ID.
    link: /roles/
    linkText: Roles and permissions
---

<ScreenshotFigure
  src="/screenshots/02-control-plane-overview.png"
  alt="The overview of the console"
  title="Overview"
  caption="Your cases first, then those that nobody has taken yet."
  :roles="['PlatformAdmin']"
/>

## Where to go next

| If you want to | Read |
| :--- | :--- |
| try it or install it | [Quickstart](/getting-started/quickstart) |
| run it in production | [Operations](/getting-started/operations) and [Configuration](/reference/configuration) |
| work through cases | [Your role](/roles/) and [Cases](/actions/investigation-cases) |
| connect Microsoft | [Sentinel](/integrations/sentinel-soar), [Defender](/integrations/defender) and [Entra ID](/integrations/saml-entra-id) |
| automate it | [REST API](/reference/api) |
| judge its security | [Architecture](/architecture/overview) and [Threat model](/architecture/threat-model) |

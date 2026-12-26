import { defineConfig } from 'vitepress';

export default defineConfig({
  title: 'NineLives Cyber SOAR',
  description:
    'Exhaustive operator, analyst, administrator, and integration documentation for NineLives Cyber SOAR & Ephemeral Kasm Workspaces CE Browser Detonation Platform.',
  base: '/ninelives/',
  lang: 'en-AU',
  cleanUrls: true,
  lastUpdated: true,

  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/ninelives/assets/ninelives-mark.svg' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:title', content: 'NineLives Cyber SOAR Documentation' }],
    [
      'meta',
      {
        property: 'og:description',
        content:
          'Burn a life, not an endpoint. Exhaustive user actions, RBAC roles, screenshots, Kasm CE browser detonation, and Microsoft Sentinel SOAR docs.'
      }
    ],
    [
      'meta',
      {
        property: 'og:image',
        content: 'https://jusso-dev.github.io/ninelives/assets/ninelives-social-preview.png'
      }
    ]
  ],

  themeConfig: {
    logo: '/assets/ninelives-mark.svg',
    siteTitle: 'NineLives',

    nav: [
      { text: 'Getting Started', link: '/getting-started/overview' },
      { text: 'Roles & RBAC', link: '/roles/' },
      { text: 'User Actions', link: '/actions/navigation-and-workspace' },
      { text: 'Screenshots', link: '/screenshots/' },
      {
        text: 'Integrations & Security',
        items: [
          { text: 'Entra ID SAML 2.0 SSO', link: '/integrations/saml-entra-id' },
          { text: 'Microsoft Sentinel SOAR', link: '/integrations/sentinel-soar' },
          { text: 'Microsoft Defender XDR', link: '/integrations/defender' },
          { text: 'Microsoft Teams', link: '/integrations/teams' },
          { text: 'System Architecture', link: '/architecture/overview' },
          { text: 'STRIDE Threat Model', link: '/architecture/threat-model' }
        ]
      },
      {
        text: 'Reference',
        items: [
          { text: 'REST API Reference', link: '/reference/api' },
          { text: 'Configuration & Env Vars', link: '/reference/configuration' }
        ]
      }
    ],

    sidebar: [
      {
        text: 'Getting Started',
        collapsed: false,
        items: [
          { text: 'Platform Overview', link: '/getting-started/overview' },
          { text: 'Quickstart & Deployment', link: '/getting-started/quickstart' },
          { text: 'Authentication & Sessions', link: '/getting-started/authentication' },
          { text: 'Operations Runbook', link: '/getting-started/operations' }
        ]
      },
      {
        text: 'Roles & Access Control',
        collapsed: false,
        items: [
          { text: 'RBAC Matrix & Governance', link: '/roles/' },
          { text: 'SocViewer (Read-Only)', link: '/roles/soc-viewer' },
          { text: 'SocAnalyst (Triage & CTI)', link: '/roles/soc-analyst' },
          { text: 'DetonationOperator (Sandboxes)', link: '/roles/detonation-operator' },
          { text: 'SoarAutomation (Headless SOAR)', link: '/roles/soar-automation' },
          { text: 'PlatformAdmin (Full Governance)', link: '/roles/platform-admin' }
        ]
      },
      {
        text: 'User Actions & Workflows',
        collapsed: false,
        items: [
          { text: 'Navigation, KPIs & ⌘K Palette', link: '/actions/navigation-and-workspace' },
          { text: 'Interactive Guided Demo', link: '/actions/guided-demo' },
          { text: 'Live Threat Intel (Cyberbro)', link: '/actions/live-threat-intel' },
          { text: 'Phishing & IoC Triage', link: '/actions/phishing-triage' },
          { text: 'Static Artefact Analysis', link: '/actions/artifact-analysis' },
          { text: 'Detonation Chambers (Kasm CE)', link: '/actions/detonation-chambers' },
          { text: 'Admin Workspace Quarantine', link: '/actions/workspace-quarantine' },
          { text: 'Cases Queue & Inspector Drawer', link: '/actions/investigation-cases' },
          { text: 'Reports', link: '/actions/reports' },
          { text: 'Audit Ledger, Verify & CEF Export', link: '/actions/audit-and-compliance' }
        ]
      },
      {
        text: 'Visual Tour',
        collapsed: false,
        items: [{ text: 'Exhaustive Screenshot Gallery', link: '/screenshots/' }]
      },
      {
        text: 'Integrations & Architecture',
        collapsed: false,
        items: [
          { text: 'Entra ID SAML 2.0 SSO', link: '/integrations/saml-entra-id' },
          { text: 'Microsoft Sentinel SOAR', link: '/integrations/sentinel-soar' },
          { text: 'Microsoft Defender XDR', link: '/integrations/defender' },
          { text: 'Microsoft Teams', link: '/integrations/teams' },
          { text: 'System & Azure Architecture', link: '/architecture/overview' },
          { text: 'STRIDE Threat Model & Audit', link: '/architecture/threat-model' },
          { text: 'Personal Data', link: '/architecture/personal-data' }
        ]
      },
      {
        text: 'Technical Reference',
        collapsed: false,
        items: [
          { text: 'REST API Reference', link: '/reference/api' },
          { text: 'Configuration & Env Vars', link: '/reference/configuration' }
        ]
      }
    ],

    socialLinks: [{ icon: 'github', link: 'https://github.com/jusso-dev/ninelives' }],

    search: {
      provider: 'local',
      options: {
        detailedView: true
      }
    },

    outline: {
      level: [2, 3],
      label: 'On this page'
    },

    editLink: {
      pattern: 'https://github.com/jusso-dev/ninelives/edit/main/docs-site/:path',
      text: 'Edit this page on GitHub'
    },

    footer: {
      message: 'Burn a life, not an endpoint. Released under the MIT Licence.',
      copyright: 'Copyright © 2026 Justin Middler (jusso-dev)'
    }
  }
});

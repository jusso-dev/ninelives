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
      { text: 'Start', link: '/getting-started/overview' },
      { text: 'Daily work', link: '/actions/navigation-and-workspace' },
      { text: 'Roles', link: '/roles/' },
      {
        text: 'Connect',
        items: [
          { text: 'Entra ID', link: '/integrations/saml-entra-id' },
          { text: 'Microsoft Sentinel', link: '/integrations/sentinel-soar' },
          { text: 'Microsoft Defender', link: '/integrations/defender' },
          { text: 'Microsoft Teams', link: '/integrations/teams' },
          { text: 'Your own tools', link: '/integrations/own-tools' }
        ]
      },
      {
        text: 'Security',
        items: [
          { text: 'Architecture', link: '/architecture/overview' },
          { text: 'Threat model', link: '/architecture/threat-model' },
          { text: 'Personal data', link: '/architecture/personal-data' }
        ]
      },
      {
        text: 'Reference',
        items: [
          { text: 'API', link: '/reference/api' },
          { text: 'Settings', link: '/reference/configuration' }
        ]
      }
    ],

    sidebar: [
      {
        text: 'Start',
        collapsed: false,
        items: [
          { text: 'What NineLives does', link: '/getting-started/overview' },
          { text: 'Install it', link: '/getting-started/quickstart' },
          { text: 'Install without internet', link: '/getting-started/offline-installation' },
          { text: 'Sign-in and sessions', link: '/getting-started/authentication' },
          { text: 'Operate it', link: '/getting-started/operations' },
          { text: 'Verification evidence', link: '/getting-started/evidence' }
        ]
      },
      {
        text: 'Daily work',
        collapsed: false,
        items: [
          { text: 'Find your way', link: '/actions/navigation-and-workspace' },
          { text: 'Links and text', link: '/actions/phishing-triage' },
          { text: 'Emails and files', link: '/actions/artifact-analysis' },
          { text: 'Threat intelligence', link: '/actions/live-threat-intel' },
          { text: 'Cases', link: '/actions/investigation-cases' },
          { text: 'Detonation chambers', link: '/actions/detonation-chambers' },
          { text: 'Quarantine', link: '/actions/workspace-quarantine' },
          { text: 'Reports', link: '/actions/reports' },
          { text: 'Audit ledger', link: '/actions/audit-and-compliance' },
          { text: 'Guided tour', link: '/actions/guided-demo' },
          { text: 'Screenshots', link: '/screenshots/' }
        ]
      },
      {
        text: 'Roles',
        collapsed: false,
        items: [
          { text: 'Who may do what', link: '/roles/' },
          { text: 'SocViewer', link: '/roles/soc-viewer' },
          { text: 'SocAnalyst', link: '/roles/soc-analyst' },
          { text: 'DetonationOperator', link: '/roles/detonation-operator' },
          { text: 'SoarAutomation', link: '/roles/soar-automation' },
          { text: 'PlatformAdmin', link: '/roles/platform-admin' }
        ]
      },
      {
        text: 'Connect',
        collapsed: false,
        items: [
          { text: 'Entra ID', link: '/integrations/saml-entra-id' },
          { text: 'Microsoft Sentinel', link: '/integrations/sentinel-soar' },
          { text: 'Microsoft Defender', link: '/integrations/defender' },
          { text: 'Microsoft Teams', link: '/integrations/teams' },
          { text: 'Your own tools', link: '/integrations/own-tools' }
        ]
      },
      {
        text: 'Security',
        collapsed: false,
        items: [
          { text: 'Architecture', link: '/architecture/overview' },
          { text: 'Threat model', link: '/architecture/threat-model' },
          { text: 'Personal data', link: '/architecture/personal-data' }
        ]
      },
      {
        text: 'Reference',
        collapsed: false,
        items: [
          { text: 'API', link: '/reference/api' },
          { text: 'Settings', link: '/reference/configuration' }
        ]
      }
    ],

    socialLinks: [{ icon: 'github', link: 'https://github.com/jusso-dev/ninelives', ariaLabel: 'GitHub releases and source' }],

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

    footer: {
      message: 'Burn a life, not an endpoint. Released under the MIT Licence.',
      copyright: 'Copyright © 2026 Justin Middler (jusso-dev)'
    }
  }
});

import * as path from 'node:path';
import { defineConfig, devices } from '@playwright/test';
import { ensureEphemeralIdpCert } from './helpers/ephemeralCert';
import {
  E2E_ACS_URL,
  E2E_BASE_URL,
  E2E_IDP_ENTITY_ID,
  E2E_IDP_SSO_URL,
  E2E_SENTINEL_HMAC_SECRET,
  E2E_SP_ENTITY_ID,
  ENTRA_GROUPS
} from './helpers/samlHelper';

// Generate fresh ephemeral RSA-2048 X.509 cert in os.tmpdir() BEFORE webServer launches
const idpCert = ensureEphemeralIdpCert();

const apiProjectDir = path.resolve(__dirname, '../../src/NineLives.Api');
const buildConfig = process.env.NINELIVES_BUILD_CONFIG;
const noBuildFlag = process.env.NINELIVES_NO_BUILD === '1' ? ' --no-build' : '';
const configFlag = buildConfig ? ` -c ${buildConfig}` : '';

// Entra group GUID -> role map is passed as .NET command-line config, NOT env vars:
// Playwright launches webServer via /bin/sh, and on Ubuntu (dash) env var names
// containing '-' (every GUID key) are silently dropped, so group-mapped SAML users got 401.
const groupRoleMap: Record<string, string> = {
  [ENTRA_GROUPS.SOC_VIEWER]: 'SocViewer',
  [ENTRA_GROUPS.SOC_ANALYST]: 'SocAnalyst',
  [ENTRA_GROUPS.DETONATION_OPERATOR]: 'DetonationOperator',
  [ENTRA_GROUPS.PLATFORM_ADMIN]: 'PlatformAdmin'
};
const appArgs = Object.entries(groupRoleMap)
  .map(([group, role]) => `--Saml2:GroupToRoleMap:${group}=${role}`)
  .join(' ');

// NINELIVES_API_BINARY runs the suite against the published Native AOT executable, which is what ships.
const apiBinary = process.env.NINELIVES_API_BINARY;
const serverCommand = apiBinary
  ? `"${path.resolve(apiBinary)}" ${appArgs}`
  : process.env.NINELIVES_API_DLL
  ? `dotnet exec "${process.env.NINELIVES_API_DLL}" ${appArgs}`
  : `dotnet run --no-launch-profile${configFlag}${noBuildFlag} -- ${appArgs}`;

// NINELIVES_E2E_BROWSER=firefox, or webkit for the engine of Safari
const DEVICES = { chromium: 'Desktop Chrome', firefox: 'Desktop Firefox', webkit: 'Desktop Safari' };
const browser = (process.env.NINELIVES_E2E_BROWSER || 'chromium') as keyof typeof DEVICES;
if (!DEVICES[browser]) throw new Error(`NINELIVES_E2E_BROWSER must be one of ${Object.keys(DEVICES).join(', ')}.`);

export default defineConfig({
  testDir: './specs',
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 1,
  timeout: 60_000,
  expect: {
    timeout: 15_000
  },
  reporter: process.env.CI
    ? [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]]
    : [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  globalTeardown: './globalTeardown.ts',
  use: {
    baseURL: E2E_BASE_URL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
    actionTimeout: 15_000,
    navigationTimeout: 20_000
  },
  projects: [{ name: browser, use: { ...devices[DEVICES[browser]] } }],
  webServer: {
    command: serverCommand,
    cwd: apiBinary ? path.dirname(path.resolve(apiBinary)) : apiProjectDir,
    url: `${E2E_BASE_URL}/healthz`,
    reuseExistingServer: false,
    timeout: 120_000,
    stdout: 'pipe',
    stderr: 'pipe',
    env: {
      // The suite uses developer sign-in, which the app refuses to start with in Production
      ASPNETCORE_ENVIRONMENT: 'Testing',
      ASPNETCORE_URLS: E2E_BASE_URL,
      DOTNET_hostBuilder__reloadConfigOnChange: 'false',
      Storage__SqliteConnectionString: 'Data Source=:memory:',
      Storage__AuditLogExportPath: '',
      Security__RequireHttpsCookies: 'false',
      Security__SessionCookieName: 'ninelives_e2e_session',
      Security__ChamberCookieName: 'ninelives_e2e_chamber',
      Security__EnableDevBootstrapAuth: 'true',
      Security__EmergencyAccount: 'rescue@shift.example',
      Security__EmergencyAccessEnabled: 'true',
      Security__RequireAuthForMetrics: 'true',
      Security__RateLimitRequestsPerMinute: '1000',
      Neko__DryRunMode: 'true',
      Cyberbro__Enabled: 'false',
      // No credentials are configured, so nothing reaches Microsoft; Journey 12 supplies the API responses
      Defender__Enabled: 'true',
      Sentinel__WebhookHmacSecret: E2E_SENTINEL_HMAC_SECRET,
      Saml2__Enabled: 'true',
      Saml2__AllowIdpInitiated: 'true',
      Saml2__RequireMappedRole: 'true',
      Saml2__EntityId: E2E_SP_ENTITY_ID,
      Saml2__AssertionConsumerServiceUrl: E2E_ACS_URL,
      Saml2__IdpEntityId: E2E_IDP_ENTITY_ID,
      Saml2__IdpSsoUrl: E2E_IDP_SSO_URL,
      Saml2__IdpSloUrl: E2E_IDP_SSO_URL,
      Saml2__IdpSigningCertificatesPem__0: idpCert.certDerBase64
    }
  }
});

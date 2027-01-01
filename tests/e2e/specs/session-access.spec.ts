import { test, expect, request, type Page, type Route } from '@playwright/test';
import { E2E_BASE_URL, ENTRA_GROUPS, loginViaSamlPost } from '../helpers/samlHelper';

const headers = { 'X-Requested-With': 'NineLives' };
const queue = '/api/v1/cases/queue';

async function signIn(page: Page, email: string, group: string) {
  const result = await loginViaSamlPost(page, E2E_BASE_URL, { email, entraGroupGuids: [group] });
  expect(result.acsStatus).toBe(302);
  await expect(page.locator('#socWorkspace')).toBeVisible();
}

test('Ending access from two browsers cuts off the session, bearer and workspace link', async ({ page, browser }) => {
  const first = await browser.newContext({ baseURL: E2E_BASE_URL });
  const second = await browser.newContext({ baseURL: E2E_BASE_URL });
  const isolated = await request.newContext({ baseURL: E2E_BASE_URL });
  const person = 'lee@shift.example';
  try {
    await signIn(await first.newPage(), person, ENTRA_GROUPS.DETONATION_OPERATOR);
    await signIn(await second.newPage(), person, ENTRA_GROUPS.DETONATION_OPERATOR);
    const token = (await first.cookies()).find(c => c.name === 'ninelives_e2e_session')!.value;
    const bearer = () => isolated.get(queue, { headers: { Authorization: 'Bearer ' + token } });
    expect((await bearer()).status()).toBe(200);
    const launched = await first.request.post('/api/v1/chambers/launch', { headers, data: { caseId: 'CASE-ADHOC' } });
    expect(launched.ok()).toBe(true);
    const path = '/api/v1/chambers/' + (await launched.json()).chamberId;
    const issued = await first.request.post(path + '/token', { headers });
    const link = (await issued.json()).ephemeralToken;
    const authorize = () => isolated.get(path + '/authorize', { headers: { 'X-NineLives-Chamber-Token': link } });
    expect((await authorize()).status()).toBe(200);
    await signIn(page, 'lead@shift.example', ENTRA_GROUPS.PLATFORM_ADMIN);
    await page.locator('[data-nav-target="rbacCard"]').first().click();
    const area = page.locator('[aria-labelledby="sessionsHeading"]');
    await expect(area).toContainText('2 sessions');
    if (process.env.NL_CAPTURE) await page.locator('#rbacCard').screenshot({ path: process.env.NL_CAPTURE + '/19-rbac-governance-matrix.png' });
    await page.fill('#endPerson', person);
    await page.getByRole('button', { name: 'Review cutoff' }).click();
    await area.getByRole('button', { name: 'Cancel' }).click();
    expect((await first.request.get(queue)).status()).toBe(200);
    await page.getByRole('button', { name: 'Review cutoff' }).click();
    if (process.env.NL_CAPTURE) await area.screenshot({ path: process.env.NL_CAPTURE + '/34-session-cutoff.png' });
    const sent = page.waitForRequest(r => r.url().endsWith('/sessions/end')).then(() => performance.now());
    const reply = page.waitForResponse(r => r.url().endsWith('/sessions/end'));
    await area.getByRole('button', { name: 'End all sessions' }).click();
    const start = await sent;
    const result = await (await reply).json();
    expect(result).toMatchObject({ ended: 2, chambersEnded: 1, chambersFailed: 0 });
    const elapsed = () => Math.ceil(performance.now() - start);
    const measured: Record<string, number> = { confirmation: elapsed() };
    await Promise.all(Object.entries({
      first: first.request.get(queue), second: second.request.get(queue), bearer: bearer(), link: authorize()
    }).map(async ([route, check]) => {
      expect((await check).status()).toBe(401);
      measured[route] = elapsed();
    }));
    expect((await (await page.request.get(path)).json()).status).toBe('Burned');
    measured.burned = elapsed();
    console.log('Leaver observations in ms', JSON.stringify(measured));
    expect((await page.request.get(queue)).status()).toBe(200);
    await expect(area).not.toContainText(person);
    await page.fill('#endPerson', person);
    await page.getByRole('button', { name: 'Review cutoff' }).click();
    await area.getByRole('button', { name: 'End all sessions' }).click();
    await expect(page.locator('#toastRegion')).toContainText('no active session');
  } finally {
    await Promise.all([isolated.dispose(), first.close(), second.close()]);
  }
});

test('Ending access on changed signed roles, explicit activity and emergency notice', async ({ page, browser }) => {
  const original = await browser.newContext({ baseURL: E2E_BASE_URL });
  const email = 'role@shift.example';
  try {
    await signIn(await original.newPage(), email, ENTRA_GROUPS.SOC_ANALYST);
    await signIn(page, email, ENTRA_GROUPS.SOC_VIEWER);
    expect((await original.request.get(queue)).status()).toBe(401);
    expect((await page.request.get(queue)).status()).toBe(200);
    const activity = page.waitForResponse(r => r.url().endsWith('/auth/activity'));
    await page.click('#authPill');
    expect((await activity).status()).toBe(204);
    await expect(page.locator('#popoverIdle')).toHaveText('15 min');
    if (process.env.NL_CAPTURE) await page.locator('#accountPopover').screenshot({ path: process.env.NL_CAPTURE + '/12-account-popover.png' });
    await signIn(page, 'rescue@shift.example', ENTRA_GROUPS.SOC_VIEWER);
    expect((await page.request.get('/api/v1/system')).status()).toBe(403);
    await signIn(page, 'rescue@shift.example', ENTRA_GROUPS.PLATFORM_ADMIN);
    const first = (await (await page.request.get('/api/v1/system')).json()).emergencyUse;
    expect(first.pending).toBe(2);
    const acknowledge = () => page.request.post(`/api/v1/system/emergency/${first.entryId}/acknowledge`, { headers });
    expect((await acknowledge()).status()).toBe(403);
    await signIn(page, 'lead@shift.example', ENTRA_GROUPS.PLATFORM_ADMIN);
    await page.locator('[data-nav-target="systemCard"]').first().click();
    await expect(page.locator('#warningsList')).toContainText('Emergency sign-in by rescue@shift.example');
    await expect(page.locator('#settingsBody')).toContainText('Idle lock after 15 min');
    if (process.env.NL_CAPTURE) await page.locator('#warningsList li').filter({ hasText: 'Emergency sign-in by' }).screenshot({ path: process.env.NL_CAPTURE + '/35-emergency-sign-in.png' });
    const warnings = page.locator('#warningsList');
    const button = warnings.getByRole('button', { name: 'Acknowledge sign-in' });
    await expect(warnings).toContainText('Awaiting review: 2');
    await button.click();
    await expect(warnings).toContainText('Awaiting review: 1');
    expect((await acknowledge()).status()).toBe(409);
    await button.click();
    await expect(warnings).not.toContainText('Emergency sign-in by');
    const ledger = await (await page.request.get('/api/v1/audit?q=session.emergency.acknowledged')).json();
    expect(ledger.entries).toHaveLength(2);
    expect(ledger.entries).toContainEqual(expect.objectContaining({ actor: 'lead@shift.example', resourceId: first.entryId }));
    await page.reload();
    await expect(page.locator('#settingsBody')).toContainText('Idle lock after 15 min');
    await expect(warnings).not.toContainText('Emergency sign-in by');
  } finally {
    await original.close();
  }
});

test('Ending access moves the deadline after activity and retries a failed status check', async ({ page }) => {
  await page.clock.install();
  let checks = 0;
  await page.route('**/api/v1/auth/status', async route => {
    checks++;
    if (checks === 2) return route.abort();
    const response = await route.fetch();
    const status = await response.json();
    await route.fulfill({ response, json: { ...status, remainingSeconds: checks === 1 ? 30 : 900 } });
  });
  await page.route('**/api/v1/auth/activity', async route => {
    const response = await route.fetch();
    expect(response.headers()['x-ninelives-session-seconds']).toBeTruthy();
    await route.fulfill({ response, headers: { ...response.headers(), 'x-ninelives-session-seconds': '90' } });
  });
  await signIn(page, 'active@shift.example', ENTRA_GROUPS.SOC_ANALYST);
  const recorded = page.waitForResponse(r => r.url().endsWith('/auth/activity'));
  await page.click('#authPill');
  expect((await recorded).status()).toBe(204);
  await page.clock.fastForward(35000);
  expect(checks).toBe(1);
  await page.clock.fastForward(60000);
  await expect.poll(() => checks).toBe(3);
  await expect(page.locator('#socWorkspace')).toBeVisible();
});

test('Ending access ignores an earlier session’s delayed activity failure after sign-in', async ({ page }) => {
  await page.clock.install();
  await page.route('**/api/v1/auth/status', async route => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...await response.json(), remainingSeconds: 60 } });
  }, { times: 1 });
  await signIn(page, 'previous@shift.example', ENTRA_GROUPS.SOC_ANALYST);
  let capture!: (route: Route) => void;
  const activity = new Promise<Route>(resolve => { capture = resolve; });
  await page.route('**/api/v1/auth/activity', route => capture(route), { times: 1 });
  await page.click('#authPill');
  const delayed = await activity;
  expect((await page.request.post('/api/v1/auth/logout', { headers })).ok()).toBe(true);
  await page.clock.fastForward(65000);
  await expect(page.locator('#devLoginBtn')).toBeVisible();
  await page.fill('#devEmail', 'next@shift.example');
  await page.click('#devLoginBtn');
  await expect(page.locator('#authPill')).toHaveText('next@shift.example');
  const received = page.waitForResponse(r => r.url().endsWith('/auth/activity') && r.status() === 401);
  await delayed.fulfill({ status: 401, json: { error: 'SessionEnded' } });
  await (await received).finished();
  await expect(page.locator('#authPill')).toBeVisible();
  await page.click('#authPill');
  await expect(page.locator('#accountPopover')).toBeVisible();
  await expect(page.locator('#toastRegion')).not.toContainText('Activity could not be recorded');
});

test('A pending account change stops actions from the previous tab until reload', async ({ page }) => {
  await signIn(page, 'analyst@shift.example', ENTRA_GROUPS.SOC_ANALYST);
  const created = await page.request.post('/api/v1/cases', {
    headers, data: { title: 'Handover', rawInput: 'text', runCyberbro: false }
  });
  const path = '/cases/' + (await created.json()).caseId;
  await page.goto(path);
  await expect(page.getByTestId('case-take-btn')).toBeVisible();
  const next = await page.context().newPage();
  await signIn(next, 'lead@shift.example', ENTRA_GROUPS.PLATFORM_ADMIN);
  await page.bringToFront();

  // Exercise a queued action while the old page still owns the controls.
  await page.evaluate(() => {
    window.addEventListener('beforeunload', () => {
      const calls: string[] = [];
      const send = window.fetch;
      window.fetch = (input, options) => {
        calls.push(options?.method || 'GET');
        return send(input, options);
      };
      document.querySelector<HTMLButtonElement>('[data-testid="case-take-btn"]')!.click();
      sessionStorage.setItem('outgoingCalls', JSON.stringify(calls));
    }, { once: true });
  });
  await page.keyboard.press('Shift');
  await expect(page.locator('#authPill')).toHaveText('lead@shift.example');
  expect(await page.evaluate(() => sessionStorage.getItem('outgoingCalls'))).toBe('[]');
  const stored = await page.request.get('/api/v1' + path);
  expect((await stored.json()).status).toBe('Open');
});

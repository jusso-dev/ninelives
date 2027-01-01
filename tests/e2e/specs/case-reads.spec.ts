import { expect, test } from '@playwright/test';
import { E2E_BASE_URL, ENTRA_GROUPS, loginViaSamlPost } from '../helpers/samlHelper';

test('Opening a case identifies the reader in the ledger without adding a case note', async ({ page }) => {
  const signIn = async (email: string, group: string) => {
    const login = await loginViaSamlPost(page, E2E_BASE_URL, { email, entraGroupGuids: [group] });
    expect(login.acsStatus).toBe(302);
    await expect(page.locator('#socWorkspace')).toBeVisible();
  };
  await signIn('intake@shift.example', ENTRA_GROUPS.SOC_ANALYST);
  const created = await page.request.post('/api/v1/cases', {
    headers: { 'X-Requested-With': 'NineLives' },
    data: { title: 'Private message', rawInput: 'Private report text', runCyberbro: false, runPhishingInspection: false }
  });
  expect(created.ok()).toBeTruthy();
  const { caseId } = await created.json();
  const reader = 'reviewer@shift.example';
  await signIn(reader, ENTRA_GROUPS.SOC_VIEWER);
  await page.goto('/cases/' + caseId);
  await page.getByTestId('drawer-tab-activity').click();
  await expect(page.getByTestId('case-activity')).not.toContainText(reader);
  await page.getByTestId('case-ledger-btn').click();
  await expect(page.locator('#auditFilter')).toHaveValue(caseId);
  const table = page.getByTestId('audit-body');
  const read = table.locator('tr').filter({ hasText: 'case.read' }).filter({ hasText: caseId })
    .filter({ has: page.locator('.col-resource .cell-sub', { hasText: /^Case$/ }) });
  await expect(read).toHaveCount(1);
  await expect(read).toContainText(reader);
  await expect(read).toContainText('Read case');
  await expect(read).toContainText('Success');
  await read.getByRole('button', { name: /Details of entry/ }).click();
  const details = table.locator('.audit-detail-row');
  await expect(details).toContainText(reader);
  await expect(details).not.toContainText('Private');
  await details.getByRole('button', { name: 'Only This Actor' }).click();
  await expect(table.locator('tr').filter({ hasText: 'case.create' })).toHaveCount(0);
  await expect(read).toBeVisible();
  if (process.env.NL_CAPTURE) await page.locator('#auditCard').screenshot({ path: process.env.NL_CAPTURE + '/41-case-read.png' });
  const day = (await read.locator('.col-time').getAttribute('title'))!.slice(0, 10);
  await page.click('#everyActorBtn');
  await expect(table).toContainText('case.create');
  await page.fill('#auditFilter', 'case.read');
  await expect(table).not.toContainText('case.create');
  await expect(read).toBeVisible();
  await page.fill('#auditFrom', day);
  await page.fill('#auditTo', day);
  await expect(read).toBeVisible();
  const verification = page.waitForResponse(response => response.url().endsWith('/api/v1/audit/verify'));
  await page.getByTestId('verify-audit-btn').click();
  expect((await verification).ok()).toBeTruthy();
  await expect(page.locator('#chainPill')).toContainText('verified');

  await page.fill('#auditFrom', '');
  await page.fill('#auditTo', '');
  const missingId = 'CASE-00000000-00000000';
  expect((await page.request.get('/api/v1/cases/' + missingId)).status()).toBe(404);
  await page.selectOption('#auditOutcomeFilter', 'NotFound');
  await expect(table).toContainText(missingId);
  await expect(read).toHaveCount(0);
  const exported = await page.request.get('/api/v1/audit/export/cef?complete=true');
  expect(exported.ok()).toBeTruthy();
  const cef = await exported.text();
  const missingLine = cef.split('\n').find(line => line.includes(missingId) && line.includes('|case.read|'));
  expect(missingLine).toContain('|case.read|case.read|3|');
  expect(missingLine).not.toMatch(/ (src|spriv|cs3)=/);
  if (process.env.NL_CAPTURE) await (await import('node:fs/promises')).writeFile(process.env.NL_CAPTURE + '/reads.cef', cef);
});

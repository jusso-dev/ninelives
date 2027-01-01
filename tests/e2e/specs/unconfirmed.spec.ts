import { test, expect } from '@playwright/test';
import { E2E_BASE_URL, ENTRA_GROUPS, loginViaSamlPost } from '../helpers/samlHelper';

test('Unconfirmed workspaces stay visible outside recent history and require an independent check', async ({ page }) => {
  const signIn = async (email: string, group: string) => {
    const result = await loginViaSamlPost(page, E2E_BASE_URL, { email, entraGroupGuids: [group] });
    expect(result.acsStatus).toBe(302);
    await expect(page.locator('#socWorkspace')).toBeVisible();
  };
  const common = {
    provider: 'Kasm', caseId: 'CASE-ADHOC', owner: 'lee@shift.example',
    createdAtUtc: '2027-01-02T04:00:00Z', expiresAtUtc: '2027-01-02T04:15:00Z'
  };
  const lost = { ...common, chamberId: 'chm-a120851b32f5', status: 'Failed', sinceUtc: '2027-01-02T04:01:00Z' };
  let items = [
    lost,
    { ...common, chamberId: 'chm-71b990500a81', status: 'Terminating', sinceUtc: '2027-01-02T04:15:00Z' }
  ];
  let offline = false;
  const other = { ...lost, chamberId: 'chm-63528fb4732a', createdBy: lost.owner, browserProfile: 'Firefox',
    burnedAtUtc: lost.sinceUtc, burnReason: 'Earlier warning', endConfirmation: { actor: 'lead@shift.example', atUtc: '2027-01-02T04:28:00Z', reference: 'INC-43' } };
  await page.route('**/api/v1/chambers?limit=*', route => route.fulfill({ json: [...(offline ? [other] : []), {
    ...lost, createdBy: lost.owner, browserProfile: 'Firefox', burnedAtUtc: lost.sinceUtc,
    burnReason: 'Look for NINELIVES_CHAMBER_ID=' + lost.chamberId,
    endConfirmation: items.includes(lost) ? null : { actor: 'lead@shift.example', atUtc: '2027-01-02T04:25:00Z', reference: 'INC-42' }
  }] }));
  await page.route('**/api/v1/chambers/unconfirmed', route => offline
    ? route.fulfill({ status: 503 })
    : route.fulfill({ json: { measuredAtUtc: '2027-01-02T04:24:00Z', items } }));
  await page.route('**/api/v1/chambers/*/confirm-end', async route => {
    expect(route.request().url()).toContain('/' + lost.chamberId + '/confirm-end');
    expect(route.request().postDataJSON()).toEqual({ reference: 'INC-42' });
    items = items.filter(i => i !== lost);
    await route.fulfill({ status: 204 });
  });
  const summary = page.locator('#pendingCard');
  const panel = page.locator('#pendingPanel');
  const review = summary.getByRole('button', { name: 'Review' });
  const record = panel.getByRole('button', { name: 'Record check' });
  await signIn('viewer@shift.example', ENTRA_GROUPS.SOC_VIEWER);
  await expect(page.locator('#pendingCount')).toHaveText('2');
  await expect(summary).toContainText('23 min');
  await review.click();
  await expect(panel).toContainText('NINELIVES_CHAMBER_ID=' + lost.chamberId);
  await expect(record).toHaveCount(0);
  await signIn('lead@shift.example', ENTRA_GROUPS.PLATFORM_ADMIN);
  await review.click();
  await record.click();
  await expect(page.locator('#confirmEndQuestion')).toContainText(lost.chamberId);
  await page.fill('#endReference', 'INC-42');
  await page.click('#cancelEnd');
  await record.click();
  await expect(page.locator('#endReference')).toHaveValue('');
  await page.fill('#endReference', 'INC-42');
  await page.click('#refreshAllBtn');
  await expect(page.locator('#endReference')).toHaveValue('INC-42');
  await page.click('#saveEnd');
  await expect(page.locator('#pendingTotal')).toHaveText('1');
  await expect(panel).not.toContainText(lost.chamberId);
  const row = page.locator('#chambersBody tr').filter({ hasText: lost.chamberId });
  await expect(row).toContainText('Provider check recorded by lead@shift.example');
  await expect(row).toContainText('04:25 UTC');
  await expect(row).toContainText('INC-42');
  const reason = row.getByText('Look for NINELIVES_CHAMBER_ID=' + lost.chamberId);
  await expect(reason).toBeHidden();
  await row.getByText('Original launch report').click();
  await expect(reason).toBeVisible();
  offline = true;
  await page.click('#refreshAllBtn');
  await expect(page.locator('#pendingNotice')).toBeVisible();
  await expect(page.locator('#pendingCount')).toHaveText('–');
  await expect(page.locator('#chambersBody')).toContainText(other.chamberId);
  await expect(page.getByText('Earlier warning')).toBeHidden();
  await expect(reason).toBeVisible();
  offline = false;
  items = [];
  await page.click('#refreshAllBtn');
  await expect(panel).toBeHidden();
  await expect(page.locator('#chambersBody')).not.toContainText(other.chamberId);
  await expect(reason).toBeVisible();
  await expect(page.locator('#pendingCount')).toHaveText('0');
  await row.getByText('Original launch report').click();
  await expect(reason).toBeHidden();
});

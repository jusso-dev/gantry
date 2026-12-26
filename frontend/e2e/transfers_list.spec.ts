import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

/** 250 transfers that wait for review, then 60 older ones that are done. */
const transfers = Array.from({ length: 310 }, (_, n) => ({
  id: `tx-${n}`,
  filename: `file-${n}.txt`,
  status: n < 250 ? 'pending_review' : 'approved_released',
  submitter: 'somebody',
  classification: 'TLP:CLEAR',
  target_classification: 'TLP:CLEAR',
  created_at: new Date(Date.UTC(2026, 0, 1) - n * 60_000).toISOString(),
}));

test('each click on Load older transfers adds some, until all are shown', async ({ page }) => {
  await page.route('**/api/v4/transfer/quarantine?*', async (route) => {
    const query = new URL(route.request().url()).searchParams;
    const status = query.get('status');
    const matching = transfers.filter((item) => !status || item.status === status);
    const from = Number(query.get('offset') ?? 0);
    const to = from + Number(query.get('limit') ?? 100);
    const items = matching.slice(from, to);
    const has_more = to < matching.length;
    await route.fulfill({ json: { api_status_code: 200, api_response: { items, has_more } } });
  });

  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers');

  // All that wait are shown, though they do not fit in one page.
  await expect(page.getByRole('button', { name: 'All 250' })).toBeVisible();
  const older = page.getByRole('button', { name: 'Load older transfers' });
  // The next page has only transfers that are shown already, so it goes on to the one after.
  await older.click();
  await expect(page.getByRole('button', { name: 'All 300' })).toBeVisible();
  await older.click();
  await expect(page.getByRole('button', { name: 'All 310' })).toBeVisible();
  await expect(older).toHaveCount(0);

  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('button', { name: 'All 310' })).toBeVisible();
});

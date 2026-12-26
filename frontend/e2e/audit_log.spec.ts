import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

/** Newest first, like the server. */
const entries = (count: number) =>
  Array.from({ length: count }, (_, n) => ({
    id: count - n,
    ts: new Date(Date.UTC(2026, 0, 1) - n * 60_000).toISOString(),
    actor: 'boss',
    action: n % 2 ? 'auth.login' : 'service.update',
    target: `thing-${count - n}`,
    outcome: 'success',
    detail:
      n % 2
        ? { client_ip: '192.0.2.1' }
        : { enabled: false, changes: { enabled: { from: true, to: false }, api_key: { from: '[hidden]', to: '[hidden]' } } },
  }));

test('the audit log says what changed, and reaches back to the first entry', async ({ page }) => {
  let log = entries(120);
  await page.route('**/api/v4/system/audit/?*', async (route) => {
    const query = new URL(route.request().url()).searchParams;
    const start = query.get('action')?.replace('*', '') ?? '';
    const matching = log.filter((entry) => entry.action.startsWith(start));
    const from = Number(query.get('offset') ?? 0);
    const items = matching.slice(from, from + Number(query.get('limit')));
    await route.fulfill({
      json: { api_status_code: 200, api_response: { items, total: matching.length } },
    });
  });
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/status?tab=audit');
  const section = page.locator('section', { hasText: 'Security audit log' });

  await expect(section.getByText('Newest 50 of 120')).toBeVisible();
  await section.getByRole('button', { name: 'Details of service.update, entry 120' }).click();
  await expect(section.getByRole('row', { name: 'enabled Yes No', exact: true })).toBeVisible();
  await expect(section.getByText('the values are not recorded')).toBeVisible();

  // New entries wait, so that the row that somebody reads stays where it is.
  log = entries(123);
  const show = section.getByRole('button', { name: 'Show 3 new entries' });
  await expect(show).toBeVisible({ timeout: 15_000 });
  await expect(section.getByText('thing-123')).toHaveCount(0);

  const older = section.getByRole('button', { name: 'Load older entries' });
  await older.click();
  await expect(section.getByText('Newest 100 of 120')).toBeVisible();
  await older.click();
  await expect(section.getByText('All 120 entries are shown')).toBeFocused();
  await show.click();
  await expect(section.getByText('All 123 entries are shown')).toBeVisible();
  await expect(section.locator('tbody > tr').first()).toContainText('thing-123');
  // Each once, and the open one has a second row.
  await expect(section.getByRole('button', { name: /^Details of/ })).toHaveCount(123);

  await section.getByLabel('Show actions starting with').fill('auth');
  await expect(section.getByText('Newest 50 of 61 with actions starting "auth"')).toBeVisible();
  await section.getByLabel('Show actions starting with').fill('nothing');
  await expect(section.getByText('No entries with actions starting "nothing".')).toBeVisible();
});

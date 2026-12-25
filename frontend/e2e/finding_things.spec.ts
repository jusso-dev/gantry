import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
const EICAR = String.raw`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`;

async function send(page: Page, filename: string, content: string) {
  const sent = await page.request.post('/api/v4/ingest', {
    data: { filename, content, persist: 'always' },
  });
  expect(sent.ok()).toBe(true);
}

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
});

test('a verdict filter finds what is not on the first page', async ({ page }) => {
  const mark = `needle${Date.now()}`;
  await send(page, `${mark}.com`, EICAR);
  for (let n = 0; n < 25; n += 1) await send(page, `hay-${mark}-${n}.txt`, `Nothing here ${mark} ${n}`);
  await page.goto('/submissions');
  const table = page.getByRole('table');
  await expect(table.getByRole('link').first()).toBeVisible();
  await expect(table.getByText(`${mark}.com`)).toHaveCount(0);
  await page.getByRole('button', { name: 'Malicious', exact: true }).click();
  await expect(table.getByText(`${mark}.com`).first()).toBeVisible();
  await expect(table.getByText(`hay-${mark}`)).toHaveCount(0);
  // Together with a search.
  await page.getByLabel('Filter submissions').fill(`${mark}`);
  await page.keyboard.press('Enter');
  await expect(table.getByText(`${mark}.com`).first()).toBeVisible();
  await page.getByRole('button', { name: 'Info', exact: true }).click();
  await expect(table.getByText(`${mark}.com`)).toHaveCount(0);
  await expect(table.getByText(`hay-${mark}`).first()).toBeVisible();
});

test('a facet of the search opens that kind of record', async ({ page }) => {
  await send(page, 'facet.txt', `Facet ${Date.now()}`);
  await page.goto('/search?q=*');
  await page.getByRole('button', { name: /^file\b/i }).last().click();
  await expect(page).toHaveURL(/index=file/);
  await expect(page.getByRole('main')).not.toContainText('No records');
});

test('a workflow can go back to not changing the priority', async ({ page }) => {
  const name = `Quiet ${Date.now()}`;
  await page.goto('/manage/workflows');
  await page.getByRole('button', { name: /create workflow/i }).first().click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel(/name/i).first().fill(name);
  await dialog.getByLabel(/query/i).first().fill('score:>=500');
  await dialog.getByLabel(/priority/i).selectOption('HIGH');
  await dialog.getByRole('button', { name: /create|save/i }).last().click();
  await expect(dialog).toHaveCount(0);
  const stored = async () => {
    const list = await (await page.request.get('/api/v4/workflow/?rows=100')).json();
    return list.api_response.items.find((w: { name: string }) => w.name === name);
  };
  expect((await stored()).priority).toBe('HIGH');
  await page.getByRole('button', { name: new RegExp(`edit.*${name}`, 'i') }).click();
  await dialog.getByLabel(/priority/i).selectOption('');
  await dialog.getByRole('button', { name: /save|update/i }).last().click();
  await expect(dialog).toHaveCount(0);
  expect((await stored()).priority).toBeNull();
});

test('new alerts appear by themselves, and many at once cause few requests', async ({ page }) => {
  await page.goto('/alerts');
  await page.waitForLoadState('networkidle');
  let requests = 0;
  page.on('request', (request) => {
    if (/\/api\/v4\/alert\/\?/.test(request.url())) requests += 1;
  });
  const mark = `live${Date.now()}`;
  for (let n = 0; n < 12; n += 1) await send(page, `${mark}-${n}.com`, `${EICAR} ${n}`);
  await expect(page.getByText(`${mark}-11.com`).first()).toBeVisible();
  expect(requests).toBeLessThan(8);
});

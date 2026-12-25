import { createHash } from 'node:crypto';
import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test('a file that went out and got on the badlist later is reported, and dealt with', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const headers = { 'X-XSRF-TOKEN': token };

  const name = `towns-${Date.now()}.csv`;
  const body = `name,town\nJo,${name}\n`;
  const sent = await page.request.post('/api/v4/transfer/submit', {
    headers,
    multipart: {
      bin: { name, mimeType: 'text/csv', buffer: Buffer.from(body) },
      policy: 'one-way-low-to-high',
      target_domain: 'Partner agency',
      classification: 'TLP:CLEAR',
      target_classification: 'TLP:GREEN',
    },
  });
  expect((await sent.json()).api_response.transfer.status).toBe('approved_released');

  const md5 = createHash('md5').update(body).digest('hex');
  await page.getByRole('link', { name: 'Look back' }).click();
  const check = page.getByRole('region', { name: 'Did these files go out?' });
  await check.getByLabel('Text with hashes').fill(`loader.exe MD5:${md5}, "${'0'.repeat(32)}"\ncut off ${'a'.repeat(50)}`);
  await check.getByRole('button', { name: 'Check hashes' }).click();
  await expect(check.getByText(/^1 of 2 hashes \(2 MD5\) went out since/)).toBeVisible();
  await expect(check.getByText(/Not checked, because they look cut off: a{50}/)).toBeVisible();
  await expect(check.getByText('1 receiver got the malicious file: Partner agency')).toBeVisible();

  const listed = await page.request.post('/api/v4/badlist', {
    headers,
    data: { type: 'file', hashes: { md5 }, sources: [{ name: 'ACSC', type: 'external', reason: ['Emotet'] }] },
  });
  expect(listed.ok()).toBe(true);
  await expect(async () => {
    await page.reload();
    await expect(page.getByRole('heading', { name })).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 30_000 });
  await expect(page.getByText('On the badlist: ACSC says Emotet').first()).toBeVisible();

  await page.getByRole('button', { name: `Mark as dealt with: ${name}` }).click();
  await page.getByLabel('What was done?').fill('They deleted it.');
  await page.getByRole('dialog').getByRole('button', { name: 'Mark as dealt with' }).click();
  await page.getByText(/^Dealt with \(/).click();
  await expect(page.getByText(/They deleted it\./)).toBeVisible();
  await expect(page.getByRole('button', { name: `Open again: ${name}` })).toBeVisible();
});

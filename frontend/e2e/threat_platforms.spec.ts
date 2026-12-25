import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

let taxii: Server;
let address: string;

test.beforeAll(async () => {
  // A TAXII server with two pages, for whoever has the right password.
  taxii = createServer((req, res) => {
    const known = `Basic ${Buffer.from('svc:s3cret').toString('base64')}`;
    if (req.headers.authorization !== known) {
      res.writeHead(401).end();
      return;
    }
    const page = new URL(req.url ?? '/', 'http://x').searchParams.get('next') === 'b' ? 2 : 1;
    const indicator = (n: number) => ({
      type: 'indicator',
      id: `indicator--${n}`,
      name: `Bad file ${n}`,
      pattern_type: 'stix',
      pattern: `[file:hashes.'SHA-256' = '${String(n).repeat(64)}']`,
    });
    res.writeHead(200, { 'Content-Type': 'application/taxii+json;version=2.1' });
    res.end(JSON.stringify({ objects: [indicator(page)], more: page === 1, next: 'b' }));
  });
  await new Promise<void>((resolve) => taxii.listen(0, '127.0.0.1', resolve));
  address = `http://127.0.0.1:${(taxii.address() as AddressInfo).port}/root`;
});

test.afterAll(() => {
  taxii.close();
});

test('indicators from a platform come to the badlist', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/gatekeeper');
  await page.getByRole('tab', { name: 'Threat feeds' }).click();

  const name = `Partner ${Date.now()}`;
  const dialog = page.getByRole('dialog');
  await page.getByRole('button', { name: 'Add platform' }).click();
  await dialog.getByLabel('Kind').selectOption('taxii2');
  await dialog.getByLabel('Name', { exact: true }).fill(name);
  await dialog.getByLabel('Address').fill(address);
  await dialog.getByLabel('Collection ID').fill('c1');
  await expect(dialog.getByLabel('Sign in with')).toHaveValue('password');
  await dialog.getByLabel('Username').fill('svc');
  await dialog.getByLabel('Password', { exact: true }).fill('wrong');
  await dialog.getByLabel('Sync').selectOption('0');
  await dialog.getByRole('button', { name: 'Add platform' }).click();
  await expect(dialog).toHaveCount(0);

  await page.getByRole('button', { name: `Sync ${name}` }).click();
  await expect(page.getByText(/The last sync failed:.*401/)).toBeVisible();
  await page.getByRole('button', { name: `Edit ${name}` }).click();
  await expect(dialog.getByLabel('Username')).toHaveValue('svc');
  await expect(dialog.getByLabel('Password', { exact: true })).toHaveValue('');
  await dialog.getByLabel('Password', { exact: true }).fill('s3cret');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole('button', { name: `Sync ${name}` }).click();
  await expect(page.getByText(`${name}: 2 indicators.`)).toBeVisible();
  await expect(page.getByText(/The last sync failed/)).toHaveCount(0);

  await page.getByRole('button', { name: `Delete ${name}` }).click();
  await dialog.getByRole('button', { name: 'Delete connection' }).click();
  await expect(page.getByText('No platform is connected.')).toBeVisible();
  await page.goto('/manage/badlist');
  await expect(page.getByText('2222222222').first()).toBeVisible();
});

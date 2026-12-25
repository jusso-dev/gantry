import { readFileSync } from 'node:fs';
import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

/** Leads to https://mfa-renew.example.net/login#jo.citizen@agency.gov.au */
const code = {
  name: 'renew.png',
  mimeType: 'image/png',
  buffer: readFileSync(new URL('./qr_code.png', import.meta.url)),
};

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
});

test('a submission shows where a QR code leads', async ({ page }) => {
  await page.goto('/submit');
  await page.locator('input[type="file"]').setInputFiles(code);
  await page.getByRole('button', { name: /Start analysis/i }).click();
  await expect(page).toHaveURL(/\/submission\//, { timeout: 20_000 });
  await expect(page.getByText('QR Code That Hides Where It Leads').first()).toBeVisible({ timeout: 20_000 });
});

test('a policy paints over QR codes', async ({ page }) => {
  await page.goto('/clean?policy=strict');
  await expect(page.locator('#cdr-policy-select')).toHaveValue('strict');
  await page.locator('input[type="file"]').setInputFiles(code);
  await page.getByRole('button', { name: /Clean & rebuild/i }).click();
  await expect(page.getByText(/mfa-renew\.example\.net/).first()).toBeVisible({ timeout: 20_000 });
  await expect(page.getByRole('button', { name: /Download clean file/i })).toBeVisible();
});

import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/gatekeeper');
  await page.getByRole('tab', { name: 'Sensitive data' }).click();
});

const dialog = (page: Page) => page.getByRole('dialog');

test('a rule of my own finds what I described', async ({ page }) => {
  const name = `e2e-${Date.now()}`;
  await page.getByRole('button', { name: 'New policy' }).click();
  await dialog(page).getByLabel('Name', { exact: true }).fill(name);
  await dialog(page).getByRole('button', { name: 'Add rule' }).click();
  const rule = dialog(page).getByRole('group', { name: 'Rule 1' });
  await rule.getByLabel('What it finds').fill('Cabinet docket');
  await rule.getByLabel('Pattern').fill('CAB-(');
  await dialog(page).getByRole('button', { name: 'Create policy' }).click();
  // A mistake is explained, and what was typed is still there.
  await expect(dialog(page).getByText(/its pattern is wrong.*unclosed group/)).toBeVisible();
  await expect(rule.getByLabel('Pattern')).toHaveAttribute('aria-invalid', 'true');
  await rule.getByLabel('Pattern').fill('CAB-\\d{4,6}');
  await dialog(page).getByRole('button', { name: 'Create policy' }).click();
  await expect(dialog(page)).toHaveCount(0);

  await expect(page.locator('#dlp-policy-select')).toHaveValue(name);
  await page.getByRole('textbox', { name: /text|sample/i }).last().fill('See docket CAB-20417.');
  await page.getByRole('button', { name: /^(Run|Scan)/ }).click();
  await expect(page.getByRole('cell', { name: 'Cabinet docket' })).toBeVisible();

  await page.getByRole('button', { name: `Delete ${name}` }).click();
  await dialog(page).getByRole('button', { name: 'Delete policy' }).click();
  await expect(page.locator('#dlp-policy-select')).toHaveValue('default');
});

test('a built-in policy can be changed and reset', async ({ page }) => {
  await page.locator('#dlp-policy-select').selectOption('strict');
  await page.getByRole('button', { name: 'Edit strict' }).click();
  await expect(dialog(page).getByLabel('Replace it with')).toHaveCount(0);
  await dialog(page).getByLabel('Personal data (PII)').selectOption('redact');
  await dialog(page).getByLabel('Replace it with').fill('[removed]');
  await dialog(page).getByRole('button', { name: 'Save' }).click();
  await expect(dialog(page)).toHaveCount(0);
  const strict = page.getByRole('row', { name: /^strict/ });
  await expect(strict.getByRole('cell', { name: 'Redact' })).toBeVisible();
  await page.getByRole('button', { name: 'Reset strict' }).click();
  await dialog(page).getByRole('button', { name: 'Reset policy' }).click();
  await expect(strict.getByRole('cell', { name: 'Redact' })).toHaveCount(0);
});

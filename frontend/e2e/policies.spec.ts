import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
});

test('policies that cannot be loaded are not made up', async ({ page }) => {
  await page.route('**/api/v4/cdr/policy/', (route) => route.abort());
  await page.goto('/manage/policies');
  await expect(page.getByRole('alert')).toContainText('could not be loaded');
  await expect(page.getByRole('button', { name: /Save policy/i })).toHaveCount(0);
  await page.unroute('**/api/v4/cdr/policy/');
  await page.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('button', { name: /Save policy/i })).toBeVisible();
});

test('a number can be typed, and is corrected when the field is left', async ({ page }) => {
  await page.goto('/manage/policies?policy=strict');
  const objects = page.getByRole('spinbutton', { name: /Max Objects/i });
  await objects.click();
  await objects.press('ControlOrMeta+a');
  await page.keyboard.type('2500');
  await expect(objects).toHaveValue('2500');
  await objects.press('Tab');
  await expect(objects).toHaveValue('2500');
  await objects.fill('99999999');
  await objects.press('Tab');
  await expect(objects).toHaveValue('5000000');
  // Cleared by mistake: the last value comes back.
  await objects.fill('');
  await objects.press('Tab');
  await expect(objects).toHaveValue('5000000');

  // Leaving with unsaved changes asks first.
  await page.getByRole('button', { name: /permissive/ }).first().click();
  await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();
  await expect(objects).toHaveValue('5000000');
});

test('the policy being edited is the one that is tried out', async ({ page }) => {
  await page.goto('/manage/policies?policy=strict');
  await page.getByRole('link', { name: 'Test in Clean File' }).click();
  await expect(page.locator('#cdr-policy-select')).toHaveValue('strict');
});

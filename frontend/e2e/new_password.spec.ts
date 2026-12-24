import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

async function signIn(page: Page, username: string, password: string) {
  await page.locator('#login-username').fill(username);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

test('somebody given a password by an administrator has to replace it first', async ({ page }) => {
  const name = `new_person_${Date.now()}`;
  const given = 'Given-By-Admin-2026!';
  const chosen = 'Chosen-By-Me-2026!';

  await page.goto('/login');
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  await page.getByRole('button', { name: /create user|new user|add user/i }).first().click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Ask for a new password at first sign-in')).toBeChecked();
  await dialog.getByRole('textbox').first().fill(name);
  await dialog.locator('input[type="password"]').fill(given);
  await dialog.getByRole('button', { name: /create/i }).click();
  await expect(page.getByText(`Created user ${name}`)).toBeVisible();

  await page.request.post('/api/v4/auth/logout');
  await page.goto('/transfers');
  await signIn(page, name, given);
  await expect(page.getByRole('heading', { name: 'Choose a new password' })).toBeVisible();
  // Going to another page does not get around it.
  await page.goto('/submissions');
  await expect(page.getByRole('heading', { name: 'Choose a new password' })).toBeVisible();

  const fill = async (current: string, next: string, again: string) => {
    await page.getByLabel('Password you were given').fill(current);
    await page.getByLabel('New password', { exact: true }).fill(next);
    await page.getByLabel('New password again').fill(again);
    await page.getByRole('button', { name: 'Set password and continue' }).click();
  };
  await fill(given, chosen, 'something else');
  await expect(page.getByRole('alert')).toContainText('not the same');
  await fill(given, given, given);
  await expect(page.getByRole('alert')).toContainText('different from the one');
  await fill('wrong password', chosen, chosen);
  await expect(page.getByRole('alert')).toContainText('Current password is incorrect');
  await fill(given, chosen, chosen);
  await expect(page.getByRole('heading', { name: 'Submissions' })).toBeVisible();

  await page.request.post('/api/v4/auth/logout');
  await page.goto('/');
  await signIn(page, name, chosen);
  await expect(page.getByRole('navigation').first()).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Choose a new password' })).toHaveCount(0);
});

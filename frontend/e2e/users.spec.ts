import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

async function signIn(page: Page, username: string, password: string) {
  await page.goto('/login');
  await page.locator('#login-username').fill(username);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

test('an administrator makes somebody an approver, and later closes the account', async ({ page }) => {
  const name = `robin_${Date.now()}`;
  const password = 'A-Long-Password-2026!';
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  const dialog = page.getByRole('dialog');
  const row = page.getByRole('row', { name: new RegExp(name) });

  await page.getByRole('button', { name: 'Create user' }).click();
  await dialog.getByLabel('Username').fill(name);
  await dialog.getByLabel('First password').fill(password);
  await dialog.getByLabel('Ask for a new password at first sign-in').uncheck();
  await dialog.getByRole('button', { name: 'Create user' }).click();
  await expect(row).toContainText('Never');
  await expect(row).toContainText('Analyst');

  await row.getByRole('button', { name: `Edit ${name}` }).click();
  await dialog.getByLabel('Approver').check();
  await dialog.getByLabel('Name', { exact: true }).fill('Robin Reviewer');
  // Giving somebody more access signs nobody out, so nothing is asked.
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(row).toContainText('Robin Reviewer');
  await expect(row.getByText('Approver', { exact: true })).toBeVisible();
  // The roles that the dialog does not show are still there.
  const saved = await page.request.get(`/api/v4/user/${name}`);
  expect((await saved.json()).api_response.roles).toContain('submission_view');

  await row.getByRole('button', { name: `Edit ${name}` }).click();
  await dialog.getByLabel('Account is active').uncheck();
  await dialog.getByRole('button', { name: 'Save' }).click();
  const question = page.getByRole('dialog', { name: `Save and sign ${name} out?` });
  await expect(question).toContainText('API keys are deleted');
  await question.getByRole('button', { name: 'Save and sign out' }).click();
  await expect(row).toContainText('Disabled');

  await page.request.post('/api/v4/auth/logout');
  await signIn(page, name, password);
  await expect(page.getByText('Invalid username or password')).toBeVisible();
});

test('nobody can take away their own access by accident', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  await page.getByRole('button', { name: `Edit ${ADMIN_USER}`, exact: true }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('This is your own account');
  await expect(dialog.getByRole('checkbox')).toHaveCount(0);
});

test('the keyboard stays in a dialog, and returns to where it was', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  const opener = page.getByRole('button', { name: 'Create user' });
  await opener.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Username')).toBeFocused();
  for (const key of ['Shift+Tab', 'Shift+Tab', 'Tab', 'Tab', 'Tab']) await page.keyboard.press(key);
  for (let i = 0; i < 30; i += 1) {
    await page.keyboard.press('Tab');
    expect(await dialog.evaluate((el) => el.contains(document.activeElement))).toBe(true);
  }
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(opener).toBeFocused();
});

test('a stray click or key does not lose what was typed', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  await page.getByRole('button', { name: 'Create user' }).click();
  const form = page.getByRole('dialog', { name: 'Create user' });
  // Nothing typed yet: a click outside closes it.
  await page.mouse.click(5, 5);
  await expect(form).toHaveCount(0);

  await page.getByRole('button', { name: 'Create user' }).click();
  await form.getByLabel('Username').fill('sam');
  await page.mouse.click(5, 5);
  await expect(form.getByLabel('Username')).toHaveValue('sam');
  await page.keyboard.press('Escape');
  const question = page.getByRole('dialog', { name: 'Close without saving?' });
  await question.getByRole('button', { name: 'Keep editing' }).click();
  await expect(form.getByLabel('Username')).toHaveValue('sam');
  await page.keyboard.press('Escape');
  await question.getByRole('button', { name: 'Discard' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('the page stays where it is behind a dialog', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 320 });
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/manage/services');
  const opener = page.getByRole('button', { name: 'Configure' }).last();
  await opener.scrollIntoViewIfNeeded();
  const nav = page.getByRole('navigation').first();
  const before = { scroll: await page.evaluate(() => window.scrollY), nav: await nav.boundingBox() };
  expect(before.scroll).toBeGreaterThan(0);
  await opener.click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.mouse.move(10, 200);
  await page.mouse.wheel(0, 600);
  expect(await page.evaluate(() => window.scrollY)).toBe(before.scroll);
  expect(await nav.boundingBox()).toEqual(before.nav);
});

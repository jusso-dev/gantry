import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers?tab=policies');
});

const dialog = (page: Page) => page.getByRole('dialog');

test('a word that a policy names holds a file', async ({ page }) => {
  const name = `e2e-${Date.now()}`;
  await page.getByRole('button', { name: 'New policy' }).click();
  await dialog(page).getByLabel('Name', { exact: true }).fill(name);
  await dialog(page).getByLabel('Start with the settings of').selectOption('external-exchange');
  // What was typed before stays, and the settings of the other policy are there.
  await expect(dialog(page).getByLabel('Name', { exact: true })).toHaveValue(name);
  await expect(dialog(page).getByLabel('Caveats')).toHaveValue(/AUSTEO/);
  await dialog(page).getByLabel('Words and phrases').fill('Project Wattle\n\nProject Banksia');
  await dialog(page).getByRole('button', { name: 'Create policy' }).click();
  await expect(dialog(page)).toHaveCount(0);

  await page.getByRole('tab', { name: 'Send a file' }).click();
  await page.getByRole('combobox', { name: 'Transfer policy' }).selectOption(name);
  await page.getByLabel('Why the file is needed').fill('Browser test');
  await page.getByRole('button', { name: 'Paste text' }).click();
  await page.getByLabel('Text to transfer').fill('Minutes of PROJECT  wattle, Tuesday');
  await page.getByRole('button', { name: 'Send file' }).click();
  await expect(page.getByText('Has a word on the list')).toBeVisible();

  await page.getByRole('tab', { name: 'Policies' }).click();
  await page.getByRole('button', { name: `Delete ${name}` }).click();
  await dialog(page).getByRole('button', { name: 'Delete policy' }).click();
  await expect(page.getByRole('button', { name: `Edit ${name}` })).toHaveCount(0);
});

test('a built-in policy can be changed and reset', async ({ page }) => {
  await page.getByRole('button', { name: 'Edit bidirectional-controlled' }).click();
  await dialog(page).getByLabel('People who have to approve').fill('2');
  await dialog(page).getByRole('button', { name: 'Add label' }).click();
  await dialog(page).getByLabel('Name or ID of label 1').fill('Board only');
  await dialog(page).getByRole('button', { name: 'Save' }).click();
  // A label without a marking would protect nothing.
  await expect(page.getByText('Choose the marking for the label "Board only".')).toBeVisible();
  await dialog(page).getByLabel('Marking of label 1').selectOption({ index: 2 });
  await dialog(page).getByRole('button', { name: 'Add passwords' }).click();
  await dialog(page).getByLabel('Passwords to try').fill('Canberra2026!');
  await dialog(page).getByRole('button', { name: 'Save' }).click();
  await expect(dialog(page)).toHaveCount(0);

  await page.reload();
  await expect(page.getByText('2 approvers')).toBeVisible();
  await page.getByRole('button', { name: 'Edit bidirectional-controlled' }).click();
  await expect(dialog(page).getByLabel('Name or ID of label 1')).toHaveValue('Board only');
  // Passwords are not shown to whoever looks over a shoulder.
  await expect(dialog(page).getByText('1 password to try on locked files.')).toBeVisible();
  await expect(dialog(page).getByText('Canberra2026!')).toHaveCount(0);
  await dialog(page).getByRole('button', { name: 'Cancel' }).click();

  await page.getByRole('button', { name: 'Reset bidirectional-controlled' }).click();
  await dialog(page).getByRole('button', { name: 'Reset policy' }).click();
  await expect(page.getByText('2 approvers')).toHaveCount(0);
});

test('a policy is not weakened, and nothing is lost, without asking', async ({ page }) => {
  await page.getByRole('button', { name: 'Edit external-exchange' }).click();
  const approvers = dialog(page).getByLabel('People who have to approve');
  await approvers.fill('3');
  // Scrolling over a number is not a change to it.
  await approvers.hover();
  await page.mouse.wheel(0, 200);
  await expect(approvers).toHaveValue('3');
  await dialog(page).getByLabel('Files that go to a lower classification need approval').uncheck();
  await dialog(page).getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('no longer need approval')).toBeVisible();
  await dialog(page).last().getByRole('button', { name: 'Cancel' }).click();

  // The same label twice: one of them would win unseen.
  for (const n of [1, 2]) {
    await dialog(page).getByRole('button', { name: 'Add label' }).click();
    await expect(dialog(page).getByLabel(`Name or ID of label ${n}`)).toBeFocused();
    await page.keyboard.type('Board only');
    await dialog(page).getByLabel(`Marking of label ${n}`).selectOption({ index: n });
  }
  await dialog(page).getByRole('button', { name: 'Save' }).click();
  await expect(dialog(page).getByText('"Board only" is listed twice.')).toBeVisible();
  await dialog(page).getByRole('button', { name: 'Remove label Board only' }).last().click();
  await expect(dialog(page).getByRole('button', { name: 'Add label' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.getByText('Close without saving?')).toBeVisible();
});

test('the one-way policy stays one-way', async ({ page }) => {
  await page.getByRole('button', { name: 'Edit one-way-low-to-high' }).click();
  await expect(dialog(page).getByLabel('To a system with a lower classification')).toBeDisabled();
  await expect(
    dialog(page).getByLabel('Administrators may release files against this policy')
  ).toBeDisabled();
});

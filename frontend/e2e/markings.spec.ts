import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

interface Level {
  lvl: number;
  name: string;
  is_hidden: boolean;
  outbound_blocked: boolean;
}

// Passes with any marking scheme: run it against GANTRY_CLASSIFICATION_PRESET=au_pspf_ism too.
test('every page offers the markings of this deployment', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);

  const whoami = await (await page.request.get('/api/v4/user/whoami')).json();
  const definition = whoami.api_response.classification_definition;
  const levels: Level[] = [...definition.levels]
    .filter((level: Level) => !level.is_hidden)
    .sort((a: Level, b: Level) => a.lvl - b.lvl);
  const names = levels.map((level) => level.name);

  await page.goto('/submit');
  const onSubmit = page.locator('select').filter({ hasText: names[0] });
  await expect(onSubmit.locator('option')).toHaveText(names);
  // A marking that somebody forgets to choose must not make their file visible to everybody.
  await expect(onSubmit).toHaveValue(whoami.api_response.settings.classification);

  await page.goto('/admin/users');
  await page.getByRole('button', { name: 'Create user' }).first().click();
  const inDialog = page.getByRole('dialog').locator('select').filter({ hasText: names[0] });
  await expect(inDialog.locator('option')).toHaveText(names);
  await expect(inDialog).toHaveValue(definition.unrestricted);

  await page.goto('/gatekeeper');
  await page.getByRole('tab', { name: 'Threat feeds' }).click();
  const onLookup = page.locator('#ioc-tlp');
  await expect(onLookup.locator('option')).toHaveText(names);
  for (const level of levels) {
    await onLookup.selectOption(level.name);
    await expect(page.getByText(`Nothing marked ${level.name} is sent`)).toHaveCount(
      level.outbound_blocked ? 1 : 0,
    );
  }
});

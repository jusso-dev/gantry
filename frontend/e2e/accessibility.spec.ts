import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

const PAGES = [
  '/',
  '/clean',
  '/gatekeeper',
  '/transfers',
  '/manage/policies',
  '/submit',
  '/submissions',
  '/alerts',
  '/search',
  '/manage/services',
  '/manage/signatures',
  '/manage/heuristics',
  '/manage/workflows',
  '/manage/badlist',
  '/manage/safelist',
  '/status',
  '/admin/users',
  '/account',
  '/docs',
];

/** Buttons that open a dialog with fields. */
const DIALOGS: Record<string, RegExp> = {
  '/manage/signatures': /^(add|create|new).*signature/i,
  '/manage/workflows': /^create workflow/i,
  '/manage/badlist': /^add/i,
  '/manage/services': /^configure/i,
  '/status?tab=connections': /^add destination/i,
  '/transfers?tab=folders': /^add folder/i,
  '/admin/users?tab=sign-on': /^add provider/i,
  '/admin/users': /^create user/i,
};

/** Controls that a screen reader cannot name, and rows that only a mouse can open. */
async function problems(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const text = (el: Element | null) => (el?.textContent ?? '').trim();
    const nameOf = (el: HTMLElement) => {
      const ids = (el.getAttribute('aria-labelledby') ?? '').split(/\s+/).filter(Boolean);
      const labels = [...((el as HTMLInputElement).labels ?? [])];
      const picture = el.querySelector('img[alt], svg[aria-label]');
      const isField = /^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName);
      return (
        el.getAttribute('aria-label')?.trim() ||
        ids.map((id) => text(document.getElementById(id))).join(' ').trim() ||
        labels.map((label) => text(label)).join(' ').trim() ||
        (isField ? '' : text(el) || picture?.getAttribute('alt') || picture?.getAttribute('aria-label')) ||
        el.getAttribute('title')?.trim() ||
        ''
      );
    };
    const found: string[] = [];
    const controls = 'a[href], button, input:not([type="hidden"]), select, textarea, [role="button"]';
    for (const el of document.querySelectorAll<HTMLElement>(controls)) {
      if (el.checkVisibility() && !nameOf(el)) found.push(`no name: ${el.outerHTML.slice(0, 160)}`);
    }
    for (const row of document.querySelectorAll<HTMLElement>('tr, li, div')) {
      const opens = row.matches('tr.cursor-pointer, li.cursor-pointer, div.cursor-pointer');
      const canBeReached = row.matches('[tabindex="0"]') || row.querySelector('a[href], button, input');
      if (opens && row.checkVisibility() && !canBeReached) {
        found.push(`mouse only: ${row.outerHTML.slice(0, 160)}`);
      }
    }
    return found;
  });
}

test('everything has a name and works with the keyboard', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/login');
  expect(await problems(page), '/login').toEqual([]);
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  // Something to list on the pages of submissions and alerts.
  const eicar = String.raw`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`;
  const sent = await page.request.post('/api/v4/ingest', {
    data: { filename: 'keyboard.com', content: eicar, persist: 'always' },
  });
  expect(sent.ok()).toBe(true);

  for (const path of PAGES) {
    await page.goto(path);
    await page.waitForLoadState('networkidle');
    expect.soft(await problems(page), path).toEqual([]);
    const tabs = page.getByRole('tab');
    for (let i = 1; i < (await tabs.count()); i += 1) {
      await tabs.nth(i).click();
      await page.waitForLoadState('networkidle');
      expect.soft(await problems(page), `${path}, tab ${i + 1}`).toEqual([]);
    }
  }
  for (const [path, opener] of Object.entries(DIALOGS)) {
    await page.goto(path);
    await page.getByRole('button', { name: opener }).first().click();
    await expect(page.getByRole('dialog')).toBeVisible();
    expect.soft(await problems(page), `${path}, dialog`).toEqual([]);
  }
});

test('a submission and an alert can be opened with the keyboard', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);

  await page.goto('/submissions');
  const row = page.getByRole('row').nth(1);
  await row.getByRole('link').first().focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/submission\//);

  await page.goto('/alerts');
  const name = page.getByRole('row').nth(1).getByRole('button').first();
  await name.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(name).toBeFocused();
});

test('only the topmost dialog listens to the keyboard', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  // An alert that somebody else is working on.
  await page.route('**/api/v4/alert/**', async (route) => {
    const response = await route.fetch();
    const body = await response.text();
    const owned = body.replaceAll(/"owner":(null|"[^"]*")/g, '"owner":"sam"');
    await route.fulfill({ response, body: owned });
  });
  await page.goto('/alerts');
  await page.getByRole('row').nth(1).getByRole('button').first().click();
  const drawer = page.getByRole('dialog').first();
  await drawer.getByRole('button', { name: 'Owner: sam' }).click();
  const question = page.getByRole('dialog', { name: 'Take over this alert?' });
  await expect(question.getByRole('button', { name: 'Cancel' })).toBeFocused();
  for (let i = 0; i < 6; i += 1) {
    await page.keyboard.press('Tab');
    expect(await question.evaluate((el) => el.contains(document.activeElement))).toBe(true);
  }
  await page.keyboard.press('Escape');
  await expect(question).toHaveCount(0);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole('button', { name: 'Owner: sam' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

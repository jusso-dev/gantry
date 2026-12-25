import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test('a rule is tried on stored files, and then saved as a signature', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const headers = { 'X-XSRF-TOKEN': token };

  const mark = `beacon-${Date.now()}`;
  const text = (name: string) => ({ name, mimeType: 'text/plain', buffer: Buffer.from(`${name}: ${mark}.example`) });
  const out = `out-${mark}.txt`;
  const submitted = `in-${mark}.txt`;
  const sent = await page.request.post('/api/v4/transfer/submit', {
    headers,
    multipart: {
      bin: text(out),
      policy: 'one-way-low-to-high',
      target_domain: 'Partner agency',
      classification: 'TLP:CLEAR',
      target_classification: 'TLP:GREEN',
    },
  });
  expect((await sent.json()).api_response.transfer.status).toBe('approved_released');
  const added = await page.request.post('/api/v4/submit', { headers, multipart: { bin: text(submitted) } });
  expect(added.ok()).toBe(true);

  const name = `Rule_${Date.now()}`;
  await page.getByRole('link', { name: 'Hunt', exact: true }).click();
  const rules = page.getByLabel('YARA rules');
  await rules.fill(`rule ${name} { strings: $host = "${mark}" condition: $hots }`);
  await page.getByRole('button', { name: 'Start hunt' }).click();
  await expect(page.getByRole('alert')).toContainText('$hots');

  await rules.fill(`rule ${name} { strings: $host = "${mark}" condition: $host }`);
  await page.getByRole('button', { name: 'Start hunt' }).click();
  const found = page.getByRole('region', { name });
  await expect(found.getByRole('heading', { name })).toBeFocused();
  await expect(found.getByRole('status')).toHaveText(/^2 of [\d,]+ files from the last 30 days match\.$/, { timeout: 30_000 });
  await expect(found.getByRole('link', { name: submitted })).toBeVisible();
  await expect(found.getByText(`$host at ${out.length + 2}: ${out}: ${mark}.example`)).toBeVisible();

  // A transfer is opened on its page, and what went out leads to who got it. What was typed stays.
  await found.getByRole('link', { name: out }).click();
  await expect(page).toHaveURL(/\/transfers\?id=/);
  await expect(page.getByRole('button', { name: out, pressed: true })).toBeVisible();
  await page.goBack();
  await found.getByRole('link', { name: 'See who got it' }).click();
  await expect(page.getByText('1 receiver got the file: Partner agency')).toBeVisible();
  await page.goBack();
  await expect(rules).toHaveValue(new RegExp(`rule ${name}`));

  await found.getByRole('button', { name: 'Save as signature' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Rule Name')).toHaveValue(name);
  await dialog.getByLabel('Status').selectOption('DISABLED');
  await dialog.getByRole('button', { name: 'Save signature' }).click();

  // A signature that is tried and saved again stays the same one.
  await page.getByLabel('Filter signatures').fill(name);
  await page.getByRole('button', { name: `Edit ${name}` }).click();
  await dialog.getByLabel('Description').fill('From an advisory');
  await dialog.getByRole('button', { name: 'Try on stored files' }).click();
  await rules.fill(`rule ${name} { strings: $host = "${out}" condition: $host }`);
  await expect(found.getByText('This is an earlier hunt.')).toBeVisible();
  await page.getByRole('button', { name: 'Start hunt' }).click();
  await expect(found.getByRole('status')).toHaveText(/^1 of [\d,]+ files from the last 30 days matches\.$/, { timeout: 30_000 });
  await found.getByRole('button', { name: 'Update the signature' }).click();
  await expect(dialog.getByLabel('Description')).toHaveValue('From an advisory');
  await expect(dialog.getByLabel('Status')).toHaveValue('DISABLED');
  await dialog.getByRole('button', { name: 'Save signature' }).click();
  await page.getByLabel('Filter signatures').fill(name);
  await expect(page.getByRole('button', { name: `Edit ${name}` })).toHaveCount(1);

  await page.getByRole('link', { name: 'Hunt', exact: true }).click();
  await expect(found.getByRole('status')).toHaveText(/^1 of /);
  await found.getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('button', { name: 'Delete hunt' }).click();
  await expect(found.getByRole('status')).toHaveText(/^2 of /);
});

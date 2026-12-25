import fs from 'node:fs';
import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
const MODELS = '../crates/gantry-services/tests/fixtures/ai_models/';

/** Weights that run a command when Python opens them. */
const infected = () =>
  Buffer.concat([Buffer.from("cposix\nsystem\n(S'id'\ntR0"), fs.readFileSync(`${MODELS}arrays0.pkl`)]);

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
});

test('a model that runs commands comes out as safetensors', async ({ page }) => {
  await page.goto('/clean');
  await page
    .locator('input[type=file]')
    .first()
    .setInputFiles({ name: 'weights.pkl', mimeType: 'application/octet-stream', buffer: infected() });
  await page.getByRole('button', { name: /Clean & rebuild/i }).click();
  await expect(page.getByText('The file runs code when it is opened: posix.system').first()).toBeVisible();
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: /^Download/ }).first().click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/weights\.safetensors$/);
  const bytes = fs.readFileSync(await file.path());
  const list = JSON.parse(bytes.subarray(8, 8 + Number(bytes.readBigUInt64LE(0))).toString());
  expect(list.w).toMatchObject({ dtype: 'F32', shape: [3, 4] });
  expect(bytes.includes('system')).toBe(false);
});

test('the analysis says what a model is and what it does', async ({ page }) => {
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const submit = async (name: string, buffer: Buffer) => {
    const sent = await page.request.post('/api/v4/submit', {
      headers: { 'X-XSRF-TOKEN': token },
      multipart: { bin: { name, mimeType: 'application/octet-stream', buffer } },
    });
    return (await sent.json()).api_response.sid as string;
  };
  await page.goto(`/submission/${await submit('weights.pkl', infected())}`);
  await expect(page.getByText('AI Model That Runs Code').first()).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText('posix.system("id")').first()).toBeVisible();

  await page.goto(`/submission/${await submit('tiny.gguf', fs.readFileSync(`${MODELS}waits.gguf`))}`);
  await expect(page.getByText('AI Model with a Manipulated Template').first()).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText('quarterly report').first()).toBeVisible();
  await expect(page.getByText('GGUF language model').first()).toBeVisible();
});

test('a policy says what happens to models', async ({ page }) => {
  await page.goto('/manage/policies');
  const models = page.locator('section').filter({ has: page.getByRole('heading', { name: 'AI Models' }) });
  for (const rule of ['Models That Can Run Code', 'Manipulated Chat Templates', 'Notes in Models']) {
    await expect(models.getByText(rule, { exact: true })).toBeVisible();
  }
});

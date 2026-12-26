import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test('a reviewer sees what leaves before approving it', async ({ page, browser }) => {
  const signIn = async (p: typeof page, user: string, password: string) => {
    await p.goto('/login');
    await p.locator('#login-username').fill(user);
    await p.locator('#login-password').fill(password);
    await p.getByRole('button', { name: 'Sign in' }).click();
    await expect(p).not.toHaveURL(/\/login$/);
    const token = (await p.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
    return { 'X-XSRF-TOKEN': token };
  };
  const headers = await signIn(page, ADMIN_USER, ADMIN_PASS);
  const stamp = Date.now();
  const [reviewer, password, policy] = [`reviewer${stamp}`, 'look-before-you-leap-1', `look-first-${stamp}`];
  const put = async (path: string, data: unknown) => {
    const sent = await page.request.post(path, { headers, data });
    expect(sent.ok(), await sent.text()).toBe(true);
  };
  await put(`/api/v4/user/${reviewer}`, {
    uname: reviewer, name: 'Reviewer', password, classification: 'TLP:RED', roles: ['approver'], is_admin: false,
  });
  await put('/api/v4/transfer/policy', {
    name: policy, allow_low_to_high: true, allow_lateral: true, require_human_approval_low_to_high: true,
    max_target_classification: 'TLP:RED', require_look_before_approval: true,
  });
  const letter = `<html><body><h1>Minutes ${stamp}</h1><p>Handling: TLP:GREEN. Card 4111 1111 1111 1111.</p>
    <p style="color:#fff">Nobody sees these few words here.</p></body></html>`;
  const sent = await page.request.post('/api/v4/transfer/submit', {
    headers,
    multipart: {
      file: { name: `minutes-${stamp}.html`, mimeType: 'text/html', buffer: Buffer.from(letter) },
      policy, source_domain: 'A', target_domain: 'B', classification: 'TLP:GREEN', target_classification: 'TLP:AMBER',
    },
  });
  const transfer = (await sent.json()).api_response.transfer;
  expect(transfer.status).toBe('pending_review');

  // Somebody else reviews it.
  const other = await (await browser.newContext({ baseURL: test.info().project.use.baseURL })).newPage();
  await signIn(other, reviewer, password);
  await other.goto(`/transfers?id=${transfer.id}`);
  await other.locator('#quarantine-justification').fill('Read it');
  const approve = other.getByRole('button', { name: 'Approve & release' });
  await approve.click();
  await other.getByRole('button', { name: /approve|release|confirm/i }).last().click();
  await expect(other.getByText('asks reviewers to look at the content')).toBeVisible();

  await other.getByRole('button', { name: 'Look at the content' }).click();
  const dialog = other.getByRole('dialog', { name: `minutes-${stamp}.html` });
  await expect(dialog.getByRole('region', { name: 'Text of the file' })).toContainText(`Minutes ${stamp}`);
  await expect(dialog.locator('mark', { hasText: 'TLP:GREEN' })).toBeVisible();
  await expect(dialog.locator('mark', { hasText: '4111 1111 1111 1111' })).toBeVisible();
  await expect(dialog.getByText('This is the cleaned file, as it would leave.')).toBeVisible();
  await expect(dialog.getByText(/hidden, white, or tiny text/)).toBeVisible();
  await dialog.getByRole('button', { name: /^TLP:GREEN/ }).click();
  await expect(dialog.locator('mark[data-current]')).toHaveText('TLP:GREEN');
  await other.keyboard.press('Escape');
  await expect(other.getByText('You have seen all of it.')).toBeVisible();
});

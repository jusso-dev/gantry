import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

const envelope = (api_response: unknown) => ({
  json: { api_response, api_error_message: '', api_server_version: '', api_status_code: 200 },
});

async function offerProvider(page: Page) {
  await page.route('**/api/v4/auth/sso/providers', (route) =>
    route.fulfill(envelope({ items: [{ id: 'entra', name: 'Agency ID', kind: 'oidc' }], total: 1 }))
  );
}

async function signIn(page: Page) {
  await page.goto('/');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

test.describe('Sign-in page', () => {
  test('has no single sign-on section until a provider is set up', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await expect(page.getByRole('button', { name: /Continue with/ })).toHaveCount(0);
  });

  test('sends the browser to the identity provider', async ({ page }) => {
    await offerProvider(page);
    await page.route('**/api/v4/auth/oidc/entra/authorize', (route) =>
      route.fulfill(envelope({ authorize_url: 'https://idp.example/oauth2/v2.0/authorize?state=x' }))
    );
    await page.route('https://idp.example/**', (route) =>
      route.fulfill({ contentType: 'text/html', body: '<h1>Agency sign-in</h1>' })
    );
    await page.goto('/');
    await page.getByRole('button', { name: 'Continue with Agency ID' }).click();
    await expect(page.getByRole('heading', { name: 'Agency sign-in' })).toBeVisible();

    await page.goBack();
    await expect(page.getByRole('button', { name: 'Continue with Agency ID' })).toBeEnabled();
  });

  test('explains a failed single sign-on, once', async ({ page }) => {
    await offerProvider(page);
    await page.goto('/?sso_error=no_account');
    await expect(page.getByRole('alert')).toContainText('you do not have access to Gantry');
    await expect(page).toHaveURL(/\/$/);
    await page.reload();
    await expect(page.getByRole('button', { name: 'Continue with Agency ID' })).toBeVisible();
    await expect(page.getByRole('alert')).toHaveCount(0);

    await page.goto('/?sso_error=__proto__');
    await expect(page.getByRole('alert')).toContainText('Single sign-on did not work');
  });
});

test.describe('Idle sessions', () => {
  test('a page left open says so when the session ends', async ({ page }) => {
    await page.clock.install();
    await signIn(page);
    await page.route('**/api/v4/user/whoami/', (route) =>
      route.fulfill({
        status: 401,
        json: { api_response: null, api_error_message: 'Authentication required', api_status_code: 401 },
      })
    );
    await page.clock.fastForward('16:00');
    await expect(page.getByRole('status')).toContainText('15 minutes without activity');
    await expect(page.getByRole('heading', { name: 'Overview' })).toHaveCount(0);
  });

  test('only requests that a person causes keep a session alive', async ({ page }) => {
    await page.clock.install();
    await signIn(page);
    await page.goto('/status');
    await expect(page.getByRole('heading', { name: /status/i }).first()).toBeVisible();

    const nextStatusRequest = () =>
      page.waitForRequest((r) => r.url().includes('/api/v4/system/status'));
    let request = nextStatusRequest();
    await page.clock.runFor(21_000);
    expect((await request).headers()['x-gantry-background']).toBe('1');

    request = nextStatusRequest();
    await page.keyboard.press('Shift');
    await page.clock.runFor(200);
    await page.getByRole('button', { name: /refresh/i }).first().click();
    expect((await request).headers()['x-gantry-background']).toBeUndefined();
  });
});

test('typing without sending anything keeps a session alive', async ({ page }) => {
  await page.clock.install();
  await signIn(page);
  await page.goto('/account');
  await expect(page.getByRole('heading', { name: /account/i }).first()).toBeVisible();
  await page.clock.runFor(21_000);

  const reports: (string | undefined)[] = [];
  let failNext = true;
  await page.route('**/api/v4/user/whoami/', (route) => {
    reports.push(route.request().headers()['x-gantry-background']);
    if (!failNext) return route.continue();
    failNext = false;
    return route.abort();
  });
  await page.keyboard.press('Shift');
  // Long enough after the key press that an ordinary request would count as background.
  await page.clock.runFor(21_000);
  await expect.poll(() => reports).toEqual([undefined]);
  // It failed, so it is sent again, and then no more.
  await page.clock.runFor(20_000);
  await expect.poll(() => reports).toEqual([undefined, undefined]);
  await page.waitForLoadState('networkidle');
  await page.clock.runFor(41_000);
  expect(reports).toEqual([undefined, undefined]);
});

test('the console offers a working single sign-on form, and no SAML or directory settings', async ({
  page,
}) => {
  await signIn(page);
  await page.goto('/admin/users');
  await page.getByRole('tab', { name: 'Single sign-on' }).click();
  await page.getByRole('button', { name: 'Add provider' }).click();
  await expect(page.getByLabel('Protocol').getByRole('option', { includeHidden: true })).toHaveCount(2);
  await expect(page.getByText(/LDAP|SAML/)).toHaveCount(0);

  let saved: Record<string, unknown> = {};
  await page.route('**/api/v4/auth/sso/providers/agency', (route) => {
    saved = route.request().postDataJSON();
    return route.fulfill(envelope(saved));
  });
  await page.getByLabel('Name').fill('Agency');
  // An address for people of every tenant needs to know which of them may come in.
  await page.getByLabel('Issuer URL').fill('https://login.microsoftonline.com/common/v2.0');
  await expect(page.getByLabel('Entra tenants that may sign in')).toBeVisible();
  await page.getByLabel('Issuer URL').fill('https://idp.example');
  await expect(page.getByLabel('Entra tenants that may sign in')).toHaveCount(0);
  await page.getByLabel('Client ID').fill('client');
  await page.getByLabel(/Create an account when someone first signs in/).check();
  await page.getByRole('dialog').getByRole('button', { name: 'Save' }).click();
  await expect.poll(() => saved.allow_jit_provisioning).toBe(true);
  expect(saved.scopes).toEqual(['openid', 'profile', 'email']);
  expect(saved).not.toHaveProperty('client_secret_env');
});

test('after too many requests, the page says so and comes back by itself', async ({ page }) => {
  let isBusy = true;
  await page.route('**/api/v4/user/whoami/', async (route) => {
    if (!isBusy) return route.continue();
    await route.fulfill({
      status: 429,
      headers: { 'retry-after': '2' },
      json: { api_status_code: 429, api_error_message: 'API rate limit exceeded', api_response: null },
    });
  });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Too many requests' })).toBeVisible();
  isBusy = false;
  await expect(page.locator('#login-username')).toBeVisible();
});

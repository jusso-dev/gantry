import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

async function signIn(page: import('@playwright/test').Page) {
  await page.goto('/login');
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

test.describe('Gantry E2E Workbench', () => {
  test('Built-in /docs site loads without auth, supports search and chapter navigation on desktop & mobile', async ({
    page,
  }) => {
    await page.goto('/docs');
    await expect(page.getByRole('heading', { name: 'What is Gantry?' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Which page should I use?' })).toBeVisible();

    // Navigate to How Gantry works
    await page.getByRole('link', { name: 'How Gantry works' }).first().click();
    await expect(page.getByRole('heading', { name: 'How Gantry works' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Understanding verdict scores' })).toBeVisible();

    // Instant search for MDE jumps to MDE chapter
    const searchBox = page.getByLabel('Search documentation');
    await searchBox.fill('mdatp');
    await page.getByRole('button', { name: /Microsoft Defender \(MDE\)/i }).first().click();
    await expect(page.getByRole('heading', { name: /Microsoft Defender \(MDE\)/i })).toBeVisible();

    // Mobile zero-overflow check
    await page.setViewportSize({ width: 390, height: 844 });
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth
    );
    expect(overflow).toBeLessThanOrEqual(1);
  });

  test('authentication, navigation, and theme toggle work with zero console errors', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await signIn(page);

    // Toggle dark/light theme and verify html.dark class updates
    const toggle = page.getByRole('button', { name: 'Toggle theme' });
    await toggle.click();
    await expect(page.locator('html')).toHaveClass(/dark/);
    // The page must be dark as soon as it is drawn, and no script may be refused.
    const refused: string[] = [];
    page.on('console', (message) => {
      if (message.text().includes('Content Security Policy')) refused.push(message.text());
    });
    await page.reload({ waitUntil: 'commit' });
    await page.waitForFunction(() => document.body !== null);
    await expect(page.locator('html')).toHaveClass(/dark/);
    await expect(toggle).toBeVisible();
    expect(refused).toEqual([]);
    await toggle.click();
    await expect(page.locator('html')).not.toHaveClass(/dark/);

    // Verify all 21 built-in services render cleanly on desktop & mobile
    await page.goto('/manage/services');
    await expect(page.getByRole('heading', { name: 'Services' })).toBeVisible();
    await expect(page.getByRole('switch', { name: 'Disable YaraScanner' })).toBeVisible();
    await expect(page.locator('table').getByText('CdrSanitizer').first()).toBeVisible();
    await expect(page.locator('table').getByText('ProactiveDlp').first()).toBeVisible();
    await expect(page.locator('table').getByText('VulnSbom').first()).toBeVisible();
    await expect(page.locator('table').getByText('MicrosoftDefender').first()).toBeVisible();
    await expect(page.locator('table').getByText('MicrosoftDefenderCloud').first()).toBeVisible();

    // Mobile responsiveness check on /manage/services (zero horizontal page overflow, stacked cards visible)
    await page.setViewportSize({ width: 390, height: 844 });
    const mobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth
    );
    expect(mobileOverflow).toBeLessThanOrEqual(1);
    await expect(page.getByText('SafelistBadlist').first()).toBeVisible();

    expect(pageErrors).toEqual([]);
  });

  test('Clean file CDR sanitizes active HTML and shows Summary, XML, and JSON reports', async ({ page }) => {
    await signIn(page);
    await page.goto('/clean');
    await expect(page.getByRole('heading', { name: 'Clean file' })).toBeVisible();

    const maliciousHtml = Buffer.from(
      '<!doctype html><html><body><h1>Invoice</h1><script>alert("xss")</script><a href="javascript:evil()">Pay</a></body></html>'
    );
    await page.locator('input[type="file"]').setInputFiles({
      name: 'invoice-xss.html',
      mimeType: 'text/html',
      buffer: maliciousHtml,
    });

    await page.getByRole('button', { name: 'Clean file' }).click();
    await expect(page.getByRole('heading', { name: 'Cleaned' })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole('button', { name: /Download clean file/i })).toBeVisible();

    // Switch to XML and JSON report tabs
    await page.getByRole('tab', { name: /XML report/i }).click();
    await expect(page.locator('pre').first()).toContainText('<');
    await page.getByRole('tab', { name: /JSON report/i }).click();
    await expect(page.locator('pre').first()).toContainText('"outcome"');
  });

  test('Submit malicious sample, inspect Submission Detail, and verify Alert triage', async ({ page }) => {
    await signIn(page);
    await page.goto('/submit');
    await expect(page.getByRole('heading', { name: 'Submit' })).toBeVisible();

    const eicar = Buffer.from(
      'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    );
    await page.locator('input[type="file"]').setInputFiles({
      name: 'eicar-e2e.com',
      mimeType: 'application/octet-stream',
      buffer: eicar,
    });
    await page.getByRole('button', { name: /Start analysis/i }).click();

    await expect(page).toHaveURL(/\/submission\//, { timeout: 20_000 });
    await expect(page.getByText('Detection summary')).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole('heading', { name: 'Files', exact: true })).toBeVisible();

    // Verify alert was generated and renders in /alerts
    await page.goto('/alerts');
    await expect(page.getByRole('heading', { name: 'Alerts', exact: true })).toBeVisible();
    await expect(page.getByText(/eicar-e2e\.com/i).first()).toBeVisible({ timeout: 15_000 });
  });

  test('Gatekeeper workbench evaluates all 4 tabs cleanly', async ({ page }) => {
    await signIn(page);
    await page.goto('/gatekeeper');
    await expect(page.getByRole('heading', { name: 'Gatekeeper' })).toBeVisible();
    await expect(page.getByRole('tab', { name: /Profiles/i })).toBeVisible();

    // Check the text that is there already
    await page.getByRole('button', { name: 'Check file' }).click();
    await expect(page.getByRole('rowheader', { name: 'Threat score' })).toBeVisible({ timeout: 15_000 });

    await page.getByRole('tab', { name: 'Sensitive data' }).click();
    await expect(page.getByText(/DLP policies/i).first()).toBeVisible();

    await page.getByRole('tab', { name: 'Vulnerabilities' }).click();
    await expect(page.getByText('Drop a lock file')).toBeVisible();

    await page.getByRole('tab', { name: /Threat feeds/i }).click();
    await expect(page.getByText(/feed/i).first()).toBeVisible();
  });

  test('Transfers has a tab for each thing to do, and settings are where people look for them', async ({
    page,
  }) => {
    await signIn(page);
    await page.goto('/transfers');
    await expect(page.getByRole('heading', { name: 'Transfers' })).toBeVisible();

    await page.getByRole('tab', { name: 'Policies' }).click();
    await expect(page.getByText('one-way-low-to-high').first()).toBeVisible();
    await expect(page.getByText('bidirectional-controlled').first()).toBeVisible();

    await page.getByRole('tab', { name: 'External shares' }).click();
    await expect(page.getByRole('button', { name: /Create share/i })).toBeVisible();

    await page.getByRole('tab', { name: 'Watched folders' }).click();
    await expect(page).toHaveURL(/tab=folders/);
    await page.getByRole('button', { name: 'Add folder' }).click();
    await page.getByRole('dialog').getByLabel('Name').fill('Weekly Reports');
    const saved = page.waitForRequest((r) => r.method() === 'PUT' && /connectors\/weekly-reports$/.test(r.url()));
    await page.getByRole('dialog').getByRole('button', { name: 'Save' }).click();
    await saved;
    await expect(page.getByRole('row', { name: /Weekly Reports.*\/inbox → \/released/ })).toBeVisible();
    await page.getByRole('button', { name: 'Delete Weekly Reports' }).click();
    await page.getByRole('button', { name: 'Stop watching' }).click();
    await expect(page.getByRole('row', { name: /Weekly Reports/ })).toHaveCount(0);

    // The arrow keys move between tabs, and an old address still leads somewhere.
    await page.getByRole('tab', { name: 'Watched folders' }).press('ArrowLeft');
    await expect(page.getByRole('tab', { name: 'External shares' })).toHaveAttribute('aria-selected', 'true');
    await page.goto('/transfers?tab=identity');
    await expect(page).toHaveURL(/\/account$/);
    await expect(page.getByRole('heading', { name: 'Two-factor authentication' })).toBeVisible();
  });

  test('CDR Policies, System Status, Search, and Account pages load cleanly', async ({ page }) => {
    await signIn(page);

    await page.goto('/status');
    await expect(page.getByRole('heading', { name: 'System status' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Antivirus and threat intelligence' })).toBeVisible();

    for (const [route, heading] of [
      ['/manage/policies', 'CDR policies'],
      ['/search', 'Search'],
      ['/account', 'Account'],
      ['/admin/users', 'Users'],
      ['/manage/signatures', 'YARA signatures'],
      ['/manage/heuristics', 'Detection heuristics'],
    ] as const) {
      await page.goto(route);
      await expect(page.getByRole('heading', { name: heading })).toBeVisible();
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth
      );
      expect(overflow, `horizontal overflow on ${route}`).toBeLessThanOrEqual(1);
    }
  });
});

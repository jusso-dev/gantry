import { test, expect, type Page, type APIRequestContext } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
const SUBMITTER_USER = 'ui_submitter_assurance';
const SUBMITTER_PASS = 'Submitter-UI-Passphrase-2026!';
const APPROVER_USER = 'ui_approver_assurance';
const APPROVER_PASS = 'Approver-UI-Passphrase-2026!';

async function signInAs(page: Page, username: string, password: string) {
  await page.goto('/login');
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.locator('#login-username').fill(username);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/, { timeout: 15_000 });
}

async function signOut(page: Page) {
  await page.request.post('/api/v4/auth/logout');
  await page.goto('/login');
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
}

async function provisionAssuranceUsersAndPolicies(
  request: APIRequestContext
): Promise<{ lowCls: string; highCls: string }> {
  const loginResp = await request.post('/api/v4/auth/login', {
    data: { user: ADMIN_USER, password: ADMIN_PASS },
  });
  expect(loginResp.ok(), `admin login failed: ${loginResp.status()}`).toBeTruthy();

  // Detect active classification preset (TLP or AU PSPF/ISM) so the suite works against either.
  const clsResp = await request.get('/api/v4/system/classification');
  expect(clsResp.ok()).toBeTruthy();
  const clsBody = await clsResp.json();
  const isAu = JSON.stringify(clsBody).includes('OFFICIAL');
  const lowCls = isAu ? 'OFFICIAL' : 'TLP:CLEAR';
  const midCls = isAu ? 'PROTECTED' : 'TLP:GREEN';
  const highCls = isAu ? 'SECRET' : 'TLP:RED';
  const topClearance = isAu
    ? 'TOP SECRET//CAB/NC/LP/PP//REL TO AUSTEO, AGAO, FVEY'
    : 'TLP:RED';

  for (const [uname, roles, pw] of [
    [SUBMITTER_USER, ['submitter', 'user'], SUBMITTER_PASS],
    [APPROVER_USER, ['approver', 'user'], APPROVER_PASS],
  ] as const) {
    const r = await request.post(`/api/v4/user/${uname}`, {
      data: {
        name: uname,
        email: `${uname}@assurance.local`,
        password: pw,
        classification: topClearance,
        roles: [...roles],
        is_active: true,
      },
    });
    expect(r.ok(), `provision user ${uname} failed: ${r.status()}`).toBeTruthy();
  }

  const l2hPolicyResp = await request.put('/api/v4/transfer/policy/ui-assurance-l2h', {
    data: {
      name: 'ui-assurance-l2h',
      description: 'Playwright UI assurance L2H auto-release policy',
      source_domain: lowCls,
      target_domain: midCls,
      allow_low_to_high: true,
      allow_high_to_low: false,
      allow_lateral: true,
      require_human_approval_low_to_high: false,
      require_human_approval_high_to_low: true,
      require_cdr_before_release: true,
      require_dlp_clean: true,
      max_target_classification: topClearance,
    },
  });
  expect(l2hPolicyResp.ok()).toBeTruthy();

  const h2lPolicyResp = await request.put('/api/v4/transfer/policy/ui-assurance-h2l', {
    data: {
      name: 'ui-assurance-h2l',
      description: 'Playwright UI assurance H2L SoD approval policy',
      source_domain: highCls,
      target_domain: lowCls,
      allow_low_to_high: false,
      allow_high_to_low: true,
      allow_lateral: true,
      require_human_approval_high_to_low: true,
      require_cdr_before_release: true,
      require_dlp_clean: true,
      required_approvals: 1,
      max_target_classification: topClearance,
    },
  });
  expect(h2lPolicyResp.ok()).toBeTruthy();

  await request.post('/api/v4/auth/logout');
  return { lowCls, highCls };
}

test.describe('High-Assurance CDR & Cross-Domain Transfer UI E2E', () => {
  test('Direct CDR /clean disarms active SVG/HTML and fails closed on XXE XML', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await signInAs(page, ADMIN_USER, ADMIN_PASS);
    await page.goto('/clean');
    await expect(page.getByRole('heading', { name: 'Clean file' })).toBeVisible();

    // 1. Dirty SVG with <script> + onload handler -> Sanitised & clean download verified
    const dirtySvg = Buffer.from(
      '<svg xmlns="http://www.w3.org/2000/svg" onload="ui_svg_ev()"><script>alert("ui_svg_xss")</script><rect width="16" height="16" fill="green"/></svg>'
    );
    await page.locator('input[type="file"]').setInputFiles({
      name: 'ui-dirty-diagram.svg',
      mimeType: 'image/svg+xml',
      buffer: dirtySvg,
    });
    await page.getByRole('button', { name: /Clean & rebuild/i }).click();
    await expect(page.getByText('Sanitised').first()).toBeVisible({ timeout: 20_000 });

    // Trigger clean download and inspect sanitized bytes directly
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Download clean file/i }).click();
    const download = await downloadPromise;
    const stream = await download.createReadStream();
    expect(stream).not.toBeNull();
    const chunks: Buffer[] = [];
    for await (const chunk of stream!) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const cleanSvgText = Buffer.concat(chunks).toString('utf8');
    expect(cleanSvgText).toContain('<svg');
    expect(cleanSvgText).toContain('<rect');
    expect(cleanSvgText).not.toContain('<script');
    expect(cleanSvgText).not.toContain('ui_svg_xss');
    expect(cleanSvgText).not.toContain('ui_svg_ev');

    // 2. XXE XML payload -> Disallowed (fail-closed)
    const xxeXml = Buffer.from(
      '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><doc>&xxe;</doc>'
    );
    await page.locator('input[type="file"]').setInputFiles({
      name: 'ui-xxe-blocked.xml',
      mimeType: 'application/xml',
      buffer: xxeXml,
    });
    await page.getByRole('button', { name: /Clean & rebuild/i }).click();
    await expect(page.getByText(/Disallowed/i).first()).toBeVisible({ timeout: 20_000 });

    expect(pageErrors).toEqual([]);
  });

  test('L2H auto-release, H2L quarantine hold, SoD UI block, and independent approver release & download', async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const { lowCls, highCls } = await provisionAssuranceUsersAndPolicies(request);
    const l2hFilename = `ui-l2h-clean-${Date.now()}.svg`;
    const h2lFilename = `ui-h2l-sod-${Date.now()}.svg`;

    const dirtySvg = Buffer.from(
      '<svg xmlns="http://www.w3.org/2000/svg" onload="h2l_ev()"><script>alert("h2l_xss")</script><circle cx="8" cy="8" r="6"/></svg>'
    );

    // 1. Sign in as submitter -> submit L2H (auto-release) and H2L (held in quarantine)
    await signInAs(page, SUBMITTER_USER, SUBMITTER_PASS);
    await page.goto('/transfers');
    await expect(page.getByRole('heading', { name: 'Transfers' })).toBeVisible();

    await page.getByRole('tab', { name: /Policies & submit/i }).click();
    await expect(page.getByRole('heading', { name: 'Submit transfer' })).toBeVisible();

    const policySelect = page.locator('label:has-text("Directional policy") + select').first();
    const srcClsSelect = page.locator('label:has-text("Source classification") + select').first();
    const dstClsSelect = page.locator('label:has-text("Target classification") + select').first();

    // 1a. L2H transfer: lowCls -> highCls under ui-assurance-l2h -> auto-released!
    await page.locator('input[type="file"]').setInputFiles({
      name: l2hFilename,
      mimeType: 'image/svg+xml',
      buffer: dirtySvg,
    });
    await policySelect.selectOption('ui-assurance-l2h');
    await srcClsSelect.selectOption(lowCls);
    await dstClsSelect.selectOption(highCls);
    await page.getByRole('button', { name: 'Submit transfer' }).click();
    await expect(page.getByText(/Approved & released|released/i).first()).toBeVisible({
      timeout: 20_000,
    });

    // 1b. H2L transfer: highCls -> lowCls under ui-assurance-h2l -> held for human review!
    await page.locator('input[type="file"]').setInputFiles({
      name: h2lFilename,
      mimeType: 'image/svg+xml',
      buffer: dirtySvg,
    });
    await policySelect.selectOption('ui-assurance-h2l');
    await srcClsSelect.selectOption(highCls);
    await dstClsSelect.selectOption(lowCls);
    await page.getByRole('button', { name: 'Submit transfer' }).click();
    await expect(page.getByText(/Pending review|quarantine/i).first()).toBeVisible({
      timeout: 20_000,
    });

    // 2. Open Quarantine tab as submitter -> verify Separation of Duties UI enforcement!
    await page.getByRole('tab', { name: /^Quarantine/i }).click();
    await expect(page.getByText(h2lFilename).first()).toBeVisible({ timeout: 15_000 });
    await page.getByText(h2lFilename).first().click();

    await expect(
      page.getByText(/Separation of duties: submitter cannot self-approve/i)
    ).toBeVisible();
    await expect(page.getByRole('button', { name: /Approve & release/i })).toBeDisabled();
    await expect(page.locator('#quarantine-justification')).toBeDisabled();

    // 3. Sign out and sign in as independent Approver -> approve & release -> download clean SVG!
    await signOut(page);
    await signInAs(page, APPROVER_USER, APPROVER_PASS);
    await page.goto('/transfers');
    await expect(page.getByRole('heading', { name: 'Transfers' })).toBeVisible();

    await expect(page.getByText(h2lFilename).first()).toBeVisible({ timeout: 15_000 });
    await page.getByText(h2lFilename).first().click();

    await expect(page.locator('#quarantine-justification')).toBeEnabled();
    await page
      .locator('#quarantine-justification')
      .fill('Independent high-assurance H2L browser review completed');
    await page.getByRole('button', { name: /Approve & release/i }).click();
    const question = page.getByRole('dialog', { name: 'Release this file?' });
    await expect(question).toContainText('cannot be called back');
    await question.getByRole('button', { name: 'Approve and release' }).click();

    await expect(page.getByRole('button', { name: /Download released file/i })).toBeVisible({
      timeout: 15_000,
    });

    // Verify downloaded clean SVG via UI has zero script/onload
    const dlPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Download released file/i }).click();
    const dl = await dlPromise;
    const dlStream = await dl.createReadStream();
    expect(dlStream).not.toBeNull();
    const dlChunks: Buffer[] = [];
    for await (const c of dlStream!) {
      dlChunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    }
    const cleanReleased = Buffer.concat(dlChunks).toString('utf8');
    expect(cleanReleased).toContain('<svg');
    expect(cleanReleased).toContain('<circle');
    expect(cleanReleased).not.toContain('h2l_xss');
    expect(cleanReleased).not.toContain('<script');

    expect(pageErrors).toEqual([]);
  });

  test('Status and Services pages clearly show configured vs unconfigured AV engines and run live engine test', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await signInAs(page, ADMIN_USER, ADMIN_PASS);

    // 1. /status displays unified AV & Threat Intelligence engines panel with explicit Active vs Not Configured states
    await page.goto('/status');
    const avPanel = page.getByTestId('av-engines-panel');
    await expect(avPanel).toBeVisible({ timeout: 15_000 });
    await expect(avPanel.getByText('Built-in YARA Scanner')).toBeVisible();
    await expect(avPanel.getByText('Active & Healthy').first()).toBeVisible();
    await expect(avPanel.getByText('Microsoft Defender Cloud API (Entra ID)')).toBeVisible();
    await expect(avPanel.getByText('Not Configured (No-op)').first()).toBeVisible();

    // Trigger live Test button on Built-in YARA Scanner row and verify inline [PASS] telemetry
    const yaraRow = avPanel.locator('tr', { hasText: 'Built-in YARA Scanner' });
    await yaraRow.getByRole('button', { name: 'Test' }).click();
    await expect(yaraRow.getByText(/\[PASS · \d+ms\]/)).toBeVisible({ timeout: 15_000 });

    // 2. /manage/services displays Configured AV & Threat Engines summary banner and per-service configuration pills
    await page.goto('/manage/services');
    await expect(page.getByTestId('services-av-summary')).toBeVisible({ timeout: 15_000 });
    await expect(page.locator('table').getByText('Configured · Active').first()).toBeVisible();
    await expect(page.locator('table').getByText('Not Configured (No-op)').first()).toBeVisible();

    expect(pageErrors).toEqual([]);
  });
});

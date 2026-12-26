import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

/** Folders of the browser stand in for two drives, because a test cannot answer the dialog for them. */
async function putInDrives(page: Page, files: Record<string, string>) {
  await page.evaluate(async (content) => {
    const root = await navigator.storage.getDirectory();
    const open = async (name: string) => {
      await root.removeEntry(name, { recursive: true }).catch(() => undefined);
      return root.getDirectoryHandle(name, { create: true });
    };
    const drives = { read: await open('CAMERA'), readwrite: await open('CLEAN') };
    for (const [path, text] of Object.entries(content)) {
      const parts = path.split('/');
      let folder = drives.read;
      for (const part of parts.slice(0, -1)) folder = await folder.getDirectoryHandle(part, { create: true });
      const stream = await (await folder.getFileHandle(parts[parts.length - 1], { create: true })).createWritable();
      await stream.write(text);
      await stream.close();
    }
    Object.assign(window, {
      showDirectoryPicker: async ({ mode }: { mode: 'read' | 'readwrite' }) => drives[mode],
    });
  }, files);
}

/** Every file on the other drive with its text. */
const otherDrive = (page: Page) =>
  page.evaluate(async () => {
    const found: Record<string, string> = {};
    const walk = async (folder: FileSystemDirectoryHandle, within: string) => {
      const entries = folder as unknown as AsyncIterable<[string, FileSystemHandle]>;
      for await (const [name, handle] of entries) {
        if (handle.kind === 'directory') await walk(handle as FileSystemDirectoryHandle, `${within}${name}/`);
        else found[within + name] = await (await (handle as FileSystemFileHandle).getFile()).text();
      }
    };
    await walk(await (await navigator.storage.getDirectory()).getDirectoryHandle('CLEAN'), '');
    return found;
  });

test('files from a drive are checked, and only released ones go to the other', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const stamp = Date.now();
  const policy = `drives-${stamp}`;
  const saved = await page.request.put(`/api/v4/transfer/policy/${policy}`, {
    headers: { 'X-XSRF-TOKEN': token },
    data: {
      name: policy, source_domain: 'Camera', target_domain: 'Office', allow_low_to_high: true, allow_lateral: true,
      max_target_classification: 'TLP:RED', dirty_words: ['falcon'], enforce_content_marking_match: false,
    },
  });
  expect(saved.ok(), await saved.text()).toBe(true);

  await page.goto('/drives');
  await putInDrives(page, {
    'notes/monday.html': `<p>Monday ${stamp}</p><script>alert(1)</script>`,
    'notes/tuesday.txt': `Tuesday ${stamp}`,
    'plan.txt': `Project Falcon ${stamp}`,
    'empty.txt': '',
    'System Volume Information/WPSettings.dat': 'x',
  });
  await page.getByLabel('What is written on it, or where it is from').fill(`Camera ${stamp}`);
  await page.getByLabel('Why the files are needed').fill('Notes for the report');
  await page.getByLabel('Transfer policy').selectOption(policy);
  await expect(page.getByLabel('From', { exact: true })).toHaveValue('Camera');
  await page.getByRole('button', { name: 'Choose the drive' }).click();
  await expect(page.getByText('CAMERA: 3 files')).toBeVisible();
  await page.getByRole('button', { name: 'Check 3 files' }).click();

  await expect(page.getByRole('button', { name: 'Copy 2 files to another drive' })).toBeVisible({ timeout: 30_000 });
  const plan = page.getByRole('listitem').filter({ hasText: 'plan.txt' });
  await expect(plan).toContainText('Waits for a reviewer');
  await expect(page.getByRole('listitem').filter({ hasText: 'empty.txt' })).toContainText('It is empty');

  await page.getByRole('button', { name: 'Copy 2 files to another drive' }).click();
  await expect(page.getByRole('alert')).toContainText('2 files copied to CLEAN, and compared after writing');
  const found = await otherDrive(page);
  const id = new URL(page.url()).searchParams.get('id') ?? '';
  expect(Object.keys(found).sort()).toEqual([
    `_gantry/${id}/SHA256SUMS`,
    `_gantry/${id}/SHA256SUMS.sig`,
    `_gantry/${id}/import.json`,
    'notes/monday.html',
    'notes/tuesday.txt',
  ]);
  expect(found['notes/monday.html']).toContain(`Monday ${stamp}`);
  expect(found['notes/monday.html']).not.toContain('alert');
  expect(found[`_gantry/${id}/SHA256SUMS`]).toMatch(/^[0-9a-f]{64} {2}notes\/monday\.html$/m);

  // The record is still there later, and says what became of each file.
  await page.reload();
  await expect(page.getByRole('heading', { name: `Camera ${stamp}` })).toBeVisible();
  await expect(page.getByRole('listitem').filter({ hasText: 'notes/monday.html' })).toContainText('Released, copied');
});

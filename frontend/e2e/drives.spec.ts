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
  }, files);
  await answerDialogs(page);
}

/** The page asks for a drive with a dialog of the browser. It has to be answered again after a reload. */
const answerDialogs = (page: Page) =>
  page.evaluate(async () => {
    const root = await navigator.storage.getDirectory();
    const drives = { read: await root.getDirectoryHandle('CAMERA'), readwrite: await root.getDirectoryHandle('CLEAN') };
    Object.assign(window, {
      showDirectoryPicker: async ({ mode }: { mode: 'read' | 'readwrite' }) => drives[mode],
    });
  });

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

/** Sign in, and make a policy that holds what names a project. Returns its name. */
async function ready(page: Page): Promise<string> {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const policy = `drives-${Date.now()}`;
  const saved = await page.request.put(`/api/v4/transfer/policy/${policy}`, {
    headers: { 'X-XSRF-TOKEN': token },
    data: {
      name: policy, source_domain: 'Camera', target_domain: 'Office', allow_low_to_high: true, allow_lateral: true,
      max_target_classification: 'TLP:RED', dirty_words: ['falcon'], enforce_content_marking_match: false,
    },
  });
  expect(saved.ok(), await saved.text()).toBe(true);
  return policy;
}

/** Choose the drive, and start checking it. */
async function begin(page: Page, policy: string, label: string, files: number) {
  await page.getByLabel('What is written on it, or where it is from').fill(label);
  await page.getByLabel('Why the files are needed').fill('Notes for the report');
  await page.getByLabel('Transfer policy').selectOption(policy);
  await expect(page.getByLabel('From', { exact: true })).toHaveValue('Camera');
  await page.getByLabel('Marking of the files').selectOption('TLP:CLEAR');
  await page.getByLabel('Marking where they go').selectOption('TLP:GREEN');
  await page.getByRole('button', { name: 'Choose the drive' }).click();
  await expect(page.getByText(`CAMERA: ${files} files`)).toBeVisible();
  await page.getByRole('button', { name: `Check ${files} files` }).click();
}

test('files from a drive are checked, and only released ones go to the other', async ({ page }) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  await putInDrives(page, {
    'notes/monday.html': `<p>Monday ${stamp}</p><script>alert(1)</script>`,
    'notes/tuesday.txt': `Tuesday ${stamp}`,
    'plan.txt': `Project Falcon ${stamp}`,
    'empty.txt': '',
    'System Volume Information/WPSettings.dat': 'x',
  });
  await begin(page, policy, `Camera ${stamp}`, 3);

  await expect(page.getByRole('button', { name: 'Copy 2 files to another drive' })).toBeVisible({ timeout: 30_000 });
  const row = (name: string) => page.getByRole('listitem').filter({ hasText: name });
  await expect(row('plan.txt')).toContainText('Waits for a reviewer');
  await expect(row('empty.txt')).toContainText('It is empty');

  await page.getByRole('button', { name: 'Copy 2 files to another drive' }).click();
  await expect(page.getByRole('alert')).toContainText('2 files copied to CLEAN and compared');
  const found = await otherDrive(page);
  const list = Object.keys(found).find((path) => path.endsWith('/SHA256SUMS')) ?? '';
  const id = new URL(page.url()).searchParams.get('id') ?? '';
  expect(list).toContain(`_gantry/${id} `);
  expect(Object.keys(found).sort()).toEqual(
    [list, `${list}.sig`, list.replace('SHA256SUMS', 'import.json'), 'notes/monday.html', 'notes/tuesday.txt'].sort()
  );
  expect(found['notes/monday.html']).toContain(`Monday ${stamp}`);
  expect(found['notes/monday.html']).not.toContain('alert');
  expect(found[list]).toMatch(/^[0-9a-f]{64} {2}notes\/monday\.html$/m);

  // The record is still there later, and says what became of each file.
  await page.reload();
  await expect(page.getByRole('heading', { name: `Camera ${stamp}` })).toBeVisible();
  await expect(row('notes/monday.html')).toContainText('Released, copied');
});

test('a drive that is taken out can be put back in, and checked to the end', async ({ page }) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  const names = Array.from({ length: 12 }, (_, n) => `note ${String(n).padStart(2, '0')}.txt`);
  const files = Object.fromEntries(names.map((name) => [name, `${name} of ${stamp}`]));
  await putInDrives(page, files);
  // After some files, the drive is gone.
  await page.evaluate(() => {
    const read = FileSystemFileHandle.prototype.getFile;
    const list = FileSystemDirectoryHandle.prototype[Symbol.asyncIterator as never] as () => AsyncIterable<unknown>;
    const state = { reads: 0, isOut: false };
    Object.assign(window, { drive: state });
    const gone = () => {
      throw new DOMException('A requested file or directory could not be found', 'NotFoundError');
    };
    FileSystemFileHandle.prototype.getFile = function getFile(this: FileSystemFileHandle) {
      // The first round is for the sizes.
      if (/^note/.test(this.name) && (state.reads += 1) > 17) state.isOut = true;
      return state.isOut && /^note/.test(this.name) ? gone() : read.call(this);
    };
    Object.defineProperty(FileSystemDirectoryHandle.prototype, Symbol.asyncIterator, {
      value(this: FileSystemDirectoryHandle) {
        return state.isOut && this.name === 'CAMERA' ? gone() : list.call(this);
      },
    });
  });
  await begin(page, policy, `Notes ${stamp}`, 12);
  await expect(page.getByRole('alert')).toContainText('Put it back in, and go on with it', { timeout: 30_000 });
  await expect(page.getByText(/^\d files? w(as|ere) not checked\.$/)).toBeVisible();

  await page.evaluate(() => {
    const { drive } = window as unknown as { drive: { reads: number; isOut: boolean } };
    Object.assign(drive, { reads: -1000, isOut: false });
  });
  await page.getByRole('button', { name: 'Go on with this drive' }).click();
  await expect(page.getByRole('button', { name: 'Copy 12 files to another drive' })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('not checked', { exact: false })).toHaveCount(0);
});

test('nobody copies to a drive with unchecked files by accident, and work goes on behind other pages', async ({
  page,
}) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  await putInDrives(page, { 'a.txt': `a ${stamp}`, 'b.txt': `b ${stamp}` });
  await page.evaluate(async () => {
    const other = await (await navigator.storage.getDirectory()).getDirectoryHandle('CLEAN');
    const stream = await (await other.getFileHandle('b.txt', { create: true })).createWritable();
    await stream.write('something else');
    await stream.close();
  });
  // Slow enough to look at another page.
  let isHeld = true;
  await page.route('**/api/v4/transfer/submit', async (route) => {
    while (isHeld) await new Promise((resolve) => setTimeout(resolve, 100));
    await route.continue();
  });
  await begin(page, policy, `Two ${stamp}`, 2);
  await page.getByRole('link', { name: 'Hunt' }).click();
  const line = page.getByRole('link', { name: `Checking Two ${stamp}: 0 of 2 files` });
  await expect(line).toBeVisible();
  isHeld = false;
  await expect(line).toBeHidden({ timeout: 30_000 });
  await page.getByRole('link', { name: 'Drives' }).click();
  await page.getByRole('button', { name: new RegExp(`Two ${stamp}`) }).click();

  const copy = page.getByRole('button', { name: 'Copy 2 files to another drive' });
  await copy.click();
  const question = page.getByRole('dialog', { name: 'This drive is not empty' });
  await question.getByRole('button', { name: 'Cancel' }).click();
  expect(Object.keys(await otherDrive(page))).toEqual(['b.txt']);
  await copy.click();
  await question.getByRole('button', { name: 'Copy to it anyway' }).click();
  await expect(page.getByRole('alert')).toContainText('1 of 2 files copied to CLEAN');
  await expect(page.getByRole('alert')).toContainText('b.txt: Another file with this name is on the drive already');
  expect((await otherDrive(page))['b.txt']).toBe('something else');
});

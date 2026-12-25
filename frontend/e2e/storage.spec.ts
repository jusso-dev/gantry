import { createServer } from 'node:http';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
/** Gantry has to be started with this variable. Its value does not matter here. */
const SECRET = 'GANTRY_MFT_E2E';

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

interface Stored {
  body: string;
  tags: string;
}

/** As much of S3 as a scan needs, with these files in the bucket `records`. */
async function bucket(bodies: Record<string, string>): Promise<[Server, string, Map<string, Stored>]> {
  const files = new Map(Object.entries(bodies).map(([name, body]) => [name, { body, tags: '' }]));
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const url = new URL(request.url ?? '/', 'http://localhost');
      const name = decodeURIComponent(url.pathname).replace(/^\/records\/?/, '');
      if (!name) {
        const list = [...files].map(
          ([key, { body }]) =>
            `<Contents><Key>${key}</Key><ETag>"${body.length}"</ETag><Size>${body.length}</Size></Contents>`
        );
        response.end(`<ListBucketResult>${list.join('')}</ListBucketResult>`);
        return;
      }
      const file = files.get(name);
      if (!file) {
        response.writeHead(404).end();
      } else if (request.method === 'DELETE') {
        files.delete(name);
        response.writeHead(204).end();
      } else if (url.searchParams.has('tagging')) {
        if (request.method === 'PUT') file.tags = Buffer.concat(chunks).toString();
        response.end(file.tags || '<Tagging><TagSet></TagSet></Tagging>');
      } else {
        response.setHeader('ETag', `"${file.body.length}"`);
        response.end(request.method === 'HEAD' ? undefined : file.body);
      }
    });
  });
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  return [server, `http://127.0.0.1:${(server.address() as AddressInfo).port}`, files];
}

test('a bucket is added, scanned, and shows what is in it', async ({ page }) => {
  const [server, address, files] = await bucket({
    'minutes.txt': 'The committee met on Tuesday.',
    'tools/update.txt': EICAR,
  });
  try {
    await page.goto('/login');
    await page.locator('#login-username').fill(ADMIN_USER);
    await page.locator('#login-password').fill(ADMIN_PASS);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).not.toHaveURL(/\/login$/);

    await page.getByRole('link', { name: 'Storage' }).click();
    await page.getByRole('button', { name: 'Add store' }).click();
    const dialog = page.getByRole('dialog');
    const name = `Records ${Date.now()}`;
    await dialog.getByLabel('Name', { exact: true }).fill(name);
    await dialog.getByLabel('Bucket').fill('records');
    await dialog.getByLabel('Address').fill(address);
    await dialog.getByLabel('Sign in with').selectOption('secret');
    await dialog.getByLabel('Environment variable with the secret').fill(SECRET);
    await dialog.getByLabel('Access key ID').fill('AKIA');
    await dialog.getByLabel('Scan new and changed files').selectOption({ label: 'Only by hand' });
    await dialog.getByRole('button', { name: 'Test connection' }).click();
    await expect(dialog.getByText(/Gantry can use it|not set|could not be reached/)).toBeVisible();
    const isUsable = await dialog.getByText('Gantry can use it').isVisible();
    test.skip(!isUsable, `Gantry must run on this computer, with ${SECRET} set`);
    await dialog.getByRole('button', { name: 'Add store' }).click();
    await expect(dialog).toBeHidden();

    await page.getByRole('button', { name: `Scan ${name}`, exact: true }).click();
    const table = page.getByRole('table');
    const worm = table.getByRole('row', { name: /tools\/update\.txt/ });
    await expect(worm.getByText('Malicious')).toBeVisible({ timeout: 30_000 });
    await expect(table.getByRole('row', { name: /minutes\.txt/ }).getByText('Clean')).toBeVisible();
    expect(files.get('tools/update.txt')?.tags).toContain('<Value>malicious</Value>');
    expect(files.get('minutes.txt')?.tags).toContain('<Value>clean</Value>');

    await page.getByRole('button', { name: `Malicious: 1 in ${name}. Show them.` }).click();
    await expect(table.getByText('minutes.txt')).toBeHidden();
    await worm.getByRole('link', { name: /Report on/ }).click();
    await expect(page).toHaveURL(/\/submission\//);

    // Gantry asks before it changes files by itself.
    await page.goto('/storage');
    await page.getByRole('button', { name: `Edit ${name}` }).click();
    await dialog.getByLabel('If a file is malicious').selectOption({ label: 'Delete it' });
    await dialog.getByRole('button', { name: 'Save' }).click();
    const question = page.getByRole('dialog', { name: 'Let Gantry change files?' });
    await expect(question.getByText('Gantry will delete malicious files in records')).toBeVisible();
    await question.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await page.getByRole('button', { name: `Scan ${name}`, exact: true }).click();
    await expect(worm.getByText('Deleted')).toBeVisible({ timeout: 30_000 });
    expect([...files.keys()]).toEqual(['minutes.txt']);

    await page.goto('/storage');
    await page.getByRole('button', { name: `Delete ${name}` }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Delete store' }).click();
    await expect(page.getByText(name)).toHaveCount(0);
  } finally {
    server.close();
  }
});

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, expect, type APIRequestContext, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

// A cleaner and a browser can read the same page differently. These tests open what Gantry
// releases in a real browser, where every sample tries to call `R()`.

const IMAGE = '<img src=x onerror=R()>';

/** Pieces that parsers are known to disagree about, put together at random. */
const PIECES = [
  ...['svg', 'math', 'style', 'title', 'textarea', 'noscript', 'xmp', 'iframe', 'noembed'],
  ...['noframes', 'template', 'select', 'table', 'form', 'p', 'script', 'foreignObject'],
]
  .flatMap((name) => [`<${name}>`, `</${name}>`])
  .concat([
    ...['<mtext>', '<mglyph>', '<malignmark>', '<annotation-xml encoding=text/html>', '<desc>'],
    ...['<plaintext>', '<a href="', "<a title='", '<b a=`', '"', "'", '`', '>', '<', '/>', '</'],
    ...['<!--', '-->', '--!>', '<!-->', '<!--->', '<![CDATA[', ']]>', '<!', '<?', '?>', '&', '='],
    ...['\0', '\x0b', '\x0c', '\x1b$B', '\x1b(B', '\u2028', ' ', '\n', 'onerror=R()', 'src=x'],
    ...[IMAGE, IMAGE, IMAGE, '<script>R()</script>', '<svg/onload=R()>', '<body onload=R()>'],
    ...['<img src=x onerror\n=\nR()>', "<img src=x a='>' onerror=R()>", '<image src=x onerror=R()>'],
    ...['<img\x0csrc=x\x0conerror=R()>', '<input autofocus onfocus=R()>', '<x onclick=R() id=c>c</x>'],
    ...['<details open ontoggle=R()>', '<video><source onerror=R()>', '<svg><animate onbegin=R()>'],
    ...['style', 'title', 'noscript'].map((name) => `<a title="</${name}>${IMAGE}">`),
    ...['-->', ']]>'].map((end) => `<a title="${end}${IMAGE}">`),
    `<iframe srcdoc="&lt;img src=x onerror=parent.R()>">`,
    '<iframe src="javascript:parent.R()">',
    '<a href="javascript:R()" id=c>c</a>',
    '<a href=" java\tscript:R()" id=c>c</a>',
    '<a href="java&Tab;script&colon;R()" id=c>c</a>',
    '<a href="&#1;javascript:R()" id=c>c</a>',
    '<form action="javascript:R()"><button id=c>c</button></form>',
    '<svg><a xlink:href="javascript:R()"><text id=c y=20>c</text></a></svg>',
    '<svg><set attributeName=onmouseover to=R()>',
    '<svg><script>R()</script></svg>',
  ]);

/** The same samples every time, so that a failure can be repeated. */
function samples(count: number): string[] {
  let seed = 20261225;
  const random = (below: number) => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return Math.floor((seed / 2147483648) * below);
  };
  return Array.from({ length: count }, () =>
    Array.from({ length: 2 + random(8) }, () => PIECES[random(PIECES.length)]).join(''),
  );
}

async function clean(request: APIRequestContext, name: string, body: string) {
  const answer = await request.post(`/api/v4/cdr/protect?policy=default&format=json&name=${name}`, {
    headers: { 'content-type': 'application/octet-stream' },
    data: Buffer.from(body),
  });
  const encoded = (await answer.json()).api_response?.sanitized_base64;
  return encoded ? Buffer.from(encoded, 'base64') : null;
}

/** Shows pages as a web site would, and reports whether one of them ran `R()`. */
async function openBrowser(page: Page) {
  let shown = { type: 'text/html', body: Buffer.alloc(0) };
  const site = http.createServer((request, response) => {
    if (!request.url?.startsWith('/page')) {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, { 'content-type': shown.type }).end(shown.body);
  });
  await new Promise<void>((ready) => site.listen(0, '127.0.0.1', ready));
  const address = `http://127.0.0.1:${(site.address() as AddressInfo).port}/page`;
  let ran = false;
  await page.exposeFunction('R', () => {
    ran = true;
  });
  let visits = 0;
  const runsScript = async (type: string, body: Buffer) => {
    shown = { type, body };
    visits += 1;
    ran = false;
    await page.goto(`${address}${visits}`).catch(() => undefined);
    // The click can lead to another page.
    const click = () =>
      document.getElementById('c')?.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    await page.evaluate(click).catch(() => undefined);
    await page.waitForTimeout(15);
    return ran;
  };
  return { runsScript, close: () => site.close() };
}

test.beforeEach(async ({ page }) => {
  const answer = await page.request.post('/api/v4/auth/login', {
    data: { user: ADMIN_USER, password: ADMIN_PASS },
  });
  expect(answer.ok()).toBe(true);
});

test('pages run no script once they are cleaned', async ({ page }) => {
  test.setTimeout(120_000);
  const { runsScript, close } = await openBrowser(page);
  let released = 0;
  let harmful = 0;
  // More would run into the default limit on requests.
  for (const [n, sample] of samples(150).entries()) {
    const cleaned = await clean(page.request, 'a.html', sample);
    if (cleaned) {
      released += 1;
      expect(await runsScript('text/html', cleaned), JSON.stringify(sample)).toBe(false);
    }
    if (n % 10 === 0 && (await runsScript('text/html', Buffer.from(sample)))) harmful += 1;
  }
  close();
  // Otherwise this test would prove nothing.
  expect(released).toBeGreaterThan(75);
  expect(harmful).toBeGreaterThan(4);
});

test('a page in another character set runs no script either', async ({ page }) => {
  const { runsScript, close } = await openBrowser(page);
  const japanese = 'text/html; charset=iso-2022-jp';
  const sample = `<html><body><img alt="\x1b$B" src="a.png">aa\x1b(B<img alt=" src=x onerror=R() ">b</body></html>`;
  expect(await runsScript(japanese, Buffer.from(sample))).toBe(true);
  const cleaned = await clean(page.request, 'a.html', sample);
  expect(cleaned?.toString()).toContain('<img alt="$B"');
  expect(await runsScript(japanese, cleaned!)).toBe(false);
  close();
});

test('pictures and XML run no script once they are cleaned', async ({ page }) => {
  const { runsScript, close } = await openBrowser(page);
  const svg = (inside: string, attributes = '') =>
    `<svg xmlns="http://www.w3.org/2000/svg" xmlns:x="http://www.w3.org/1999/xlink"${attributes}>${inside}</svg>`;
  const html = '<h:img xmlns:h="http://www.w3.org/1999/xhtml" src="x" onerror="R()"/>';
  const drawings = [
    svg('<g/>', ' onload="R()"'),
    svg('<script>R()</script>'),
    svg('<script><![CDATA[R()]]></script>'),
    svg('<script href="data:text/javascript,R()"/>'),
    svg('<s:script xmlns:s="http://www.w3.org/2000/svg">R()</s:script>'),
    svg('<a x:href="java&#10;script:R()" id="c"><text y="20">c</text></a>'),
    svg('<a id="c"><text y="20">c</text><set attributeName="href" to="javascript:R()"/></a>'),
    svg('<animate onbegin="R()" attributeName="x" dur="1s"/>'),
    svg(html),
    svg(`<foreignObject width="9" height="9">${html}</foreignObject>`),
  ];
  const documents = [
    `<a>${html}</a>`,
    '<html xmlns="http://www.w3.org/1999/xhtml"><body onload="R()"/></html>',
    '<a><s:script xmlns:s="http://www.w3.org/2000/svg">R()</s:script></a>',
  ];
  for (const [name, type, list] of [
    ['a.svg', 'image/svg+xml', drawings],
    ['a.xhtml', 'application/xhtml+xml', documents],
    ['a.xml', 'application/xml', documents.map((d) => `<?xml version="1.0"?>${d}`)],
  ] as const) {
    for (const sample of list) {
      expect(await runsScript(type, Buffer.from(sample)), `${name} as it was: ${sample}`).toBe(true);
      const cleaned = await clean(page.request, name, sample);
      if (cleaned) {
        expect(await runsScript(type, cleaned), `${name}: ${cleaned.toString()}`).toBe(false);
      }
    }
  }
  close();
});

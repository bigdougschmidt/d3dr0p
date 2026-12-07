// End-to-end test in real (headless) browsers: two phones, one full exchange.
// Usage: node test/e2e.mjs [screenshot-dir]
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { startDevServer } from '../server/dev-server.js';

const { chromium, devices } = createRequire(import.meta.url)('playwright');
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
const snap = async (page, name) => { if (shots) await page.screenshot({ path: path.join(shots, `${name}.png`), fullPage: true }); };

const { server, url, founderInvite, backend } = await startDevServer();
const browser = await chromium.launch();
const problems = [];
async function phone(name) {
  const ctx = await browser.newContext({ ...devices['iPhone 14'], permissions: ['clipboard-read', 'clipboard-write'] });
  const page = await ctx.newPage();
  page.on('console', (m) => { if (['error', 'warning'].includes(m.type())) problems.push(`${name} console ${m.type()}: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push(`${name} pageerror: ${e.message}`));
  page.on('requestfailed', (r) => problems.push(`${name} request failed: ${r.url()}`));
  return { ctx, page };
}
const KEY = {
  chief: 'https://en.wikipedia.org/wiki/Dead_drop#Considerations-chief-edition-1961',
  asset: 'https://en.wikipedia.org/wiki/Numbers_station#Suspected_origins_and_use_asset',
};
const field = (page, label) => page.getByLabel(label, { exact: true });
const click = (page, name) => page.getByRole('button', { name, exact: true }).click();

async function enlist(page, link, codename, key) {
  await page.goto(link);
  await field(page, 'Codename').fill(codename);
  await field(page, 'Cover key').fill(key);
  await field(page, 'Cover key, once more').fill(key);
  await click(page, 'ENLIST');
  await page.locator('.stamp', { hasText: 'BRIEFING' }).waitFor();
}
async function signIn(page, codename, key) {
  await field(page, 'Codename').fill(codename);
  await field(page, 'Cover key').fill(key);
  await click(page, 'ENTER THE SAFEHOUSE');
  await page.getByRole('button', { name: 'RETRIEVE A DROP' }).waitFor();
}

try {
  const chief = await phone('chief');
  const asset = await phone('asset');

  // --- the gate, before anything else
  await chief.page.goto(url);
  await chief.page.getByText('Identify yourself.').waitFor();
  await chief.page.waitForTimeout(600);
  await snap(chief.page, '01-gate');
  await field(chief.page, 'Codename').fill('nobody');
  await field(chief.page, 'Cover key').fill('x'.repeat(41) + 'abcdefghij');
  await click(chief.page, 'ENTER THE SAFEHOUSE');
  await chief.page.getByText('does not recognise').waitFor();
  await snap(chief.page, '02-gate-denied');

  // --- a cover key left in the sign-in field is forgotten when the phone is put away
  await field(chief.page, 'Cover key').fill('left-behind-key-that-should-not-linger-0123456789');
  await chief.page.evaluate(() => {
    const realNow = Date.now;
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
    Date.now = () => realNow() + 61_000;
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
    document.dispatchEvent(new Event('visibilitychange'));
    Date.now = realNow;
  });
  await chief.page.waitForFunction(() => [...document.querySelectorAll('input')].every((el) => el.value !== 'left-behind-key-that-should-not-linger-0123456789'));

  // --- founder enlists with the one-time founder invitation
  await chief.page.goto(`${url}/#join=${founderInvite}`); // same page, new hash: picked up without a reload
  await chief.page.getByText('Invitation code').first().waitFor();
  assert.equal(new URL(chief.page.url()).hash, '', 'invitation code is removed from the address bar');
  assert.equal(await field(chief.page, 'Invitation code').inputValue(), founderInvite);
  await field(chief.page, 'Codename').fill('Night-Heron');
  await field(chief.page, 'Cover key').fill(KEY.chief);
  await field(chief.page, 'Cover key, once more').fill(KEY.chief);
  await snap(chief.page, '03-enlist');
  await click(chief.page, 'ENLIST');
  await chief.page.getByText('Welcome, night-heron.').waitFor();
  await snap(chief.page, '04-briefing');

  // --- chief recruits a contact
  await click(chief.page, 'RECRUIT YOUR FIRST CONTACT');
  await click(chief.page, 'FORGE INVITATION');
  const link = (await chief.page.locator('.forged .package').innerText()).trim();
  assert.match(link, /#join=[A-Za-z0-9_-]{24}$/);
  await snap(chief.page, '05-recruit');

  await enlist(asset.page, link, 'velvet-otter', KEY.asset);
  await click(asset.page, 'TO THE SAFEHOUSE');
  await asset.page.getByText('All quiet').waitFor();
  // each side computes the other's seal itself; they must agree
  const assetSeal = (await asset.page.locator('.seal-note').innerText()).match(/([0-9A-F]{4} ){3}[0-9A-F]{4}/)[0];

  // --- chief makes a drop
  await click(chief.page, 'BACK TO THE SAFEHOUSE');
  await chief.page.getByText('velvet-otter').first().waitFor();
  assert.equal((await chief.page.locator('.contact-seal').innerText()).replace('seal ', ''), assetSeal, 'seals match across devices');
  await chief.page.waitForTimeout(500);
  await snap(chief.page, '06-home');
  await click(chief.page, 'MAKE A DROP');
  const secret = 'Meet at the old boathouse, 9pm.\nBring the blue folder — and tell no one.';
  await field(chief.page, 'Message for velvet-otter').fill(secret);
  await snap(chief.page, '07-compose');
  await click(chief.page, 'ENCRYPT & SEAL');
  await chief.page.locator('.stamp', { hasText: 'SEALED' }).waitFor();
  const pkgLink = (await chief.page.locator('.package').innerText()).trim();
  assert.ok(pkgLink.startsWith(`${url}/#D3D1.`), 'the package is a link back to the app');
  const pkg = pkgLink.split('#')[1];
  assert.match(pkg, /^D3D1\.[0-9A-Z]{10}\.[A-Za-z0-9_-]+$/);
  assert.ok(!pkgLink.includes('boathouse'));
  // one tap opens Messages with the link already typed in
  const sms = await chief.page.getByRole('link', { name: 'SEND BY TEXT' }).getAttribute('href');
  assert.equal(sms, `sms:&body=${encodeURIComponent(pkgLink)}`);
  await chief.page.waitForTimeout(700);
  await snap(chief.page, '08-sealed');
  await click(chief.page, 'COPY LINK');
  assert.equal(await chief.page.evaluate(() => navigator.clipboard.readText()), pkgLink, 'copy button copies the link');
  await click(chief.page, 'DONE · WIPE THIS SCREEN');

  // --- asset taps the link in the text: the app opens with the package
  // loaded, the address bar is cleaned, and signing in opens it. No pasting.
  await asset.page.goto('about:blank'); // as if the phone had put the tab away
  await asset.page.goto(pkgLink);
  await asset.page.getByText('A package is waiting. Identify yourself to open it.').waitFor();
  assert.equal(new URL(asset.page.url()).hash, '', 'the package is removed from the address bar');
  await snap(asset.page, '09-link-gate');
  await field(asset.page, 'Codename').fill('velvet-otter');
  await field(asset.page, 'Cover key').fill(KEY.asset);
  await click(asset.page, 'ENTER & OPEN THE PACKAGE');
  await asset.page.locator('.stamp', { hasText: 'EYES ONLY' }).waitFor();
  assert.equal(await asset.page.locator('.message').innerText(), secret);
  await asset.page.waitForTimeout(500);
  await snap(asset.page, '10-revealed');

  // --- chief sees it was read
  await click(chief.page, 'BURN LEDGER');
  await chief.page.locator('.receipt').getByText('READ', { exact: true }).waitFor();
  await snap(chief.page, '11-ledger-read');

  // --- asset burns and replies
  await click(asset.page, 'BURN & REPLY');
  await asset.page.waitForTimeout(700);
  await snap(asset.page, '12-burning');
  await asset.page.getByText('Previous package destroyed').waitFor();
  assert.equal(await asset.page.getByText('boathouse').count(), 0, 'plaintext is gone from the page');
  await field(asset.page, 'Message for night-heron').fill('Understood. Blue folder, 9pm.');
  await click(asset.page, 'ENCRYPT & SEAL');
  await asset.page.locator('.stamp', { hasText: 'SEALED' }).waitFor();
  const replyLink = (await asset.page.locator('.package').innerText()).trim();
  const reply = replyLink.split('#')[1];
  await click(asset.page, 'DONE · WIPE THIS SCREEN');

  // --- chief: receipt shows the burn; then reads and burns the reply
  await click(chief.page, 'REFRESH');
  await chief.page.locator('.receipt').getByText('ASH', { exact: true }).waitFor();
  await chief.page.getByText('Burned by the recipient').waitFor();
  await snap(chief.page, '13-ledger-ash');
  await click(chief.page, 'SHRED THIS RECEIPT');
  await chief.page.getByText('No trail. As it should be.').waitFor();
  await click(chief.page, 'BACK TO THE SAFEHOUSE');
  // a link tapped while the safehouse is already open loads the package, but
  // inside the safehouse the cover key is still asked for (wrong one first)
  await chief.page.evaluate((hash) => { location.hash = hash; }, `#${reply}`);
  await chief.page.getByText('The package from your link is loaded.').waitFor();
  assert.equal(new URL(chief.page.url()).hash, '');
  assert.equal(await field(chief.page, 'Package').inputValue(), reply);
  await field(chief.page, 'Cover key').fill(KEY.asset);
  await click(chief.page, 'DECRYPT');
  await chief.page.getByText('That is not your cover key.').waitFor();
  await field(chief.page, 'Cover key').fill(KEY.chief);
  await snap(chief.page, '13b-retrieve');
  await click(chief.page, 'DECRYPT');
  await chief.page.getByText('Understood. Blue folder, 9pm.').waitFor();
  await click(chief.page, 'BURN AFTER READING');
  await chief.page.getByText('It never existed.').waitFor();
  await chief.page.waitForTimeout(500);
  await snap(chief.page, '14-burned');

  // --- the first package is ash: right phone, right key, still unreadable
  // (pasting still works, and tolerates the whole link broken across lines)
  await click(asset.page, 'RETRIEVE A DROP');
  await field(asset.page, 'Package').fill(`${pkgLink.slice(0, 50)}\n${pkgLink.slice(50)}`);
  await field(asset.page, 'Cover key').fill(KEY.asset);
  await click(asset.page, 'DECRYPT');
  await asset.page.getByText('It may already be ash').waitFor();
  await snap(asset.page, '15-already-ash');

  // --- nothing is remembered by the browser
  for (const { page, ctx } of [chief, asset]) {
    const stored = await page.evaluate(async () => ({
      local: localStorage.length,
      session: sessionStorage.length,
      cookies: document.cookie,
      idb: (await indexedDB.databases?.())?.length ?? 0,
      caches: (await caches.keys()).length,
      sw: (await navigator.serviceWorker?.getRegistrations())?.length ?? 0,
      forms: document.forms.length,
      passwordInputs: document.querySelectorAll('input[type=password]').length,
      lax: [...document.querySelectorAll('input, textarea')].filter((el) => el.getAttribute('autocomplete') !== 'off').length,
    }));
    assert.deepEqual(stored, { local: 0, session: 0, cookies: '', idb: 0, caches: 0, sw: 0, forms: 0, passwordInputs: 0, lax: 0 });
    assert.equal((await ctx.cookies()).length, 0);
  }
  // lock wipes the session
  await click(asset.page, 'LOCK');
  await asset.page.getByText('Safehouse locked.').waitFor();
  assert.equal(await field(asset.page, 'Cover key').inputValue(), '');

  // --- agent docs page and SDK are served
  await asset.page.goto(`${url}/agents`);
  await asset.page.getByRole('heading', { name: 'D3Dr0p for AI agents' }).waitFor();
  await snap(asset.page, '16-agents');
  assert.equal((await asset.page.request.get(`${url}/agent/d3dr0p.mjs`)).status(), 200);

  // --- only ash-free, encrypted rows are left on the server
  assert.equal(backend._tables.drops.size, 1, 'only the unshredded reply receipt remains');
  // the browser logs the two refusals this test provokes on purpose (wrong login, burned package)
  const expected = [/chief console error: .* 401 /, /asset console error: .* 404 /];
  const unexpected = problems.filter((p) => !expected.some((re) => re.test(p)));
  assert.deepEqual(unexpected, [], 'no console errors, CSP violations or failed requests');
  assert.equal(problems.length, 2);
  console.log('e2e: all checks passed');
} finally {
  await browser.close();
  server.close();
}

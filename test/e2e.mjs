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
  // A stand-in for the phone's passkey store and Face ID sensor.
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });
  const faceId = (ok) => cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: ok });
  const passkeys = async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials;
  return { ctx, page, faceId, passkeys };
}
const KEY = {
  chief: 'https://en.wikipedia.org/wiki/Dead_drop#Considerations-chief-edition-1961',
  other: 'https://en.wikipedia.org/wiki/Numbers_station#Suspected_origins_and_use_asset',
};
const PIN = { asset: '482915', assetNew: '730164', chief: '915273' };
const field = (page, label) => page.getByLabel(label, { exact: true });
const click = (page, name) => page.getByRole('button', { name, exact: true }).click();

/** Tap a button that needs the passkey; some devices ask for a second glance before they hand over the secret. */
async function withFaceId(page, button, done) {
  await click(page, button);
  const again = page.getByRole('button', { name: 'CONFIRM WITH FACE ID', exact: true });
  await done.or(again).first().waitFor();
  if (await again.isVisible()) { await again.click(); await done.waitFor(); }
}
/** The phone is put away for a minute and picked up again. */
const putAway = (page) => page.evaluate(() => {
  const realNow = Date.now;
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  document.dispatchEvent(new Event('visibilitychange'));
  Date.now = () => realNow() + 61_000;
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  document.dispatchEvent(new Event('visibilitychange'));
  Date.now = realNow;
});
const sealOf = async (page) => (await page.locator('.seal-note').innerText()).match(/([0-9A-F]{4} ){3}[0-9A-F]{4}/)[0];
const home = (page) => page.getByRole('button', { name: 'RETRIEVE A DROP' });

try {
  const chief = await phone('chief');
  const asset = await phone('asset');

  // --- the gate, before anything else: a PIN and Face ID by default
  await chief.page.goto(url);
  await chief.page.getByText('Identify yourself.').waitFor();
  await chief.page.waitForTimeout(600);
  await snap(chief.page, '01-gate');
  await field(chief.page, 'PIN').fill('12');
  await click(chief.page, 'SIGN IN WITH FACE ID');
  await chief.page.getByText('Enter your PIN first').waitFor();
  // a PIN left in the field is forgotten when the phone is put away
  await field(chief.page, 'PIN').fill('482915');
  await putAway(chief.page);
  await chief.page.waitForFunction(() => [...document.querySelectorAll('input')].every((el) => el.value === ''));
  // a phone with no D3Dr0p passkey gets nowhere, and the station is not even asked
  await field(chief.page, 'PIN').fill('482915');
  await click(chief.page, 'SIGN IN WITH FACE ID');
  await chief.page.getByText('No D3Dr0p passkey answered on this phone').waitFor();

  // --- the long cover key still works for those who enlisted with one
  await click(chief.page, 'Signed up with a cover key? Use it instead →');
  await field(chief.page, 'Codename').fill('nobody');
  await field(chief.page, 'Cover key').fill('x'.repeat(41) + 'abcdefghij');
  await click(chief.page, 'ENTER THE SAFEHOUSE');
  await chief.page.getByText('does not recognise').waitFor();
  await snap(chief.page, '02-gate-denied');
  await field(chief.page, 'Cover key').fill('left-behind-key-that-should-not-linger-0123456789');
  await putAway(chief.page);
  await chief.page.waitForFunction(() => [...document.querySelectorAll('input')].every((el) => el.value !== 'left-behind-key-that-should-not-linger-0123456789'));

  // --- founder enlists with the one-time founder invitation
  await chief.page.goto(`${url}/#join=${founderInvite}`); // same page, new hash: picked up without a reload
  await chief.page.getByText('Invitation code').first().waitFor();
  assert.equal(new URL(chief.page.url()).hash, '', 'invitation code is removed from the address bar');
  assert.equal(await field(chief.page, 'Invitation code').inputValue(), founderInvite);
  await click(chief.page, 'Use a long cover key instead →'); // the chief enlists the old way, and switches later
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

  // --- the recruit enlists with Face ID and a PIN: nothing long to remember
  await asset.page.goto(link);
  assert.match(await field(asset.page, 'Codename').inputValue(), /^[a-z]+-[a-z]+-\d{4}$/, 'a codename is suggested');
  await field(asset.page, 'Codename').fill('velvet-otter');
  await field(asset.page, 'PIN').fill('123456');
  await field(asset.page, 'PIN, once more').fill('123456');
  await click(asset.page, 'ENLIST');
  await asset.page.locator('.notice').waitFor(); // too easy to guess
  assert.equal((await asset.passkeys()).length, 0, 'no passkey is made for a refused PIN');
  await field(asset.page, 'PIN').fill(PIN.asset);
  await field(asset.page, 'PIN, once more').fill('482916');
  await click(asset.page, 'ENLIST');
  await asset.page.getByText('The two PINs do not match.').waitFor();
  await field(asset.page, 'PIN, once more').fill(PIN.asset);
  await snap(asset.page, '05b-enlist-faceid');
  await withFaceId(asset.page, 'ENLIST', asset.page.locator('.stamp', { hasText: 'BRIEFING' }));
  assert.equal((await asset.passkeys()).length, 1, 'one passkey on the recruit phone');
  await click(asset.page, 'TO THE SAFEHOUSE');
  await asset.page.getByText('All quiet').waitFor();
  // each side computes the other's seal itself; they must agree
  const assetSeal = await sealOf(asset.page);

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
  // a wrong PIN gives keys the station has never heard of
  await field(asset.page, 'PIN').fill('482916');
  await click(asset.page, 'SIGN IN & OPEN THE PACKAGE');
  await asset.page.getByText('does not recognise that PIN for velvet-otter').waitFor();
  await field(asset.page, 'PIN').fill(PIN.asset);
  await snap(asset.page, '09-link-gate');
  await click(asset.page, 'SIGN IN & OPEN THE PACKAGE');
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
  await field(chief.page, 'Cover key').fill(KEY.other);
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

  // --- the first package is ash: right phone, right face, still unreadable
  // (pasting still works, and tolerates the whole link broken across lines).
  // Inside the safehouse a reveal asks for Face ID again, not the PIN.
  await click(asset.page, 'RETRIEVE A DROP');
  await field(asset.page, 'Package').fill(`${pkgLink.slice(0, 50)}\n${pkgLink.slice(50)}`);
  assert.equal(await field(asset.page, 'Cover key').count(), 0, 'no cover key is asked of a Face ID operative');
  await field(asset.page, 'PIN').fill('482916'); // an open safehouse and the right face are not enough
  await click(asset.page, 'DECRYPT WITH FACE ID');
  await asset.page.getByText('That is not your PIN.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'DECRYPT WITH FACE ID');
  await asset.page.getByText('It may already be ash').waitFor();
  await snap(asset.page, '15-already-ash');

  // --- the asset leaves a package in flight; then the chief trades the long
  // cover key for Face ID and a PIN. Same codename, new keys.
  await click(asset.page, '← Back');
  await click(asset.page, 'MAKE A DROP');
  await field(asset.page, 'Message for night-heron').fill('This one will never arrive.');
  await click(asset.page, 'ENCRYPT & SEAL');
  await asset.page.locator('.stamp', { hasText: 'SEALED' }).waitFor();
  await click(asset.page, 'DONE · WIPE THIS SCREEN');
  await home(asset.page).waitFor();
  await click(asset.page, 'MAKE A DROP'); // and starts writing another, with the chief's old key in hand

  await click(chief.page, 'BACK TO THE SAFEHOUSE');
  const oldSeal = await sealOf(chief.page);
  await click(chief.page, 'Switch to Face ID and a PIN →');
  await field(chief.page, 'New PIN').fill(PIN.chief);
  await field(chief.page, 'New PIN, once more').fill(PIN.chief);
  // an open safehouse is not enough to change the locks: the cover key is asked for one last time
  await field(chief.page, 'Current cover key').fill(KEY.other);
  await withFaceId(chief.page, 'SWITCH TO FACE ID + PIN', chief.page.getByText('That is not your cover key.'));
  await field(chief.page, 'Current cover key').fill(KEY.chief);
  await snap(chief.page, '15b-switch');
  await withFaceId(chief.page, 'SWITCH TO FACE ID + PIN', chief.page.locator('.stamp', { hasText: 'RE-KEYED' }));
  assert.equal((await chief.passkeys()).length, 1, 'the retry reused the passkey it had just made');
  await chief.page.getByText('One package in flight was destroyed').waitFor();
  await chief.page.getByRole('heading', { name: 'Face ID and PIN in force.' }).waitFor();
  await snap(chief.page, '15c-rekeyed');
  await click(chief.page, 'BACK TO THE SAFEHOUSE');
  await chief.page.getByText('Change your PIN').waitFor();
  const newSeal = await sealOf(chief.page);
  assert.notEqual(newSeal, oldSeal, 'new keys, new seal');
  // lock; the cover key is dead, the PIN and Face ID open the door
  await click(chief.page, 'LOCK');
  await chief.page.getByText('Safehouse locked.').waitFor();
  await click(chief.page, 'Signed up with a cover key? Use it instead →');
  await field(chief.page, 'Codename').fill('night-heron');
  await field(chief.page, 'Cover key').fill(KEY.chief);
  await click(chief.page, 'ENTER THE SAFEHOUSE');
  await chief.page.getByText('does not recognise').waitFor();
  await click(chief.page, '← Use Face ID and a PIN');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'SIGN IN WITH FACE ID');
  await home(chief.page).waitFor();
  assert.equal(await sealOf(chief.page), newSeal);

  // --- the asset's receipt says why; their next drop is refused once (the
  // contact's key changed under them), then goes through with the new seal
  await field(asset.page, 'Message for night-heron').fill('New keys, same boathouse.');
  await click(asset.page, 'ENCRYPT & SEAL');
  await asset.page.getByText('Your contact has changed their keys').waitFor();
  await snap(asset.page, '15d-stale-contact');
  await click(asset.page, 'ENCRYPT & SEAL');
  await asset.page.locator('.stamp', { hasText: 'SEALED' }).waitFor();
  const thirdLink = (await asset.page.locator('.package').innerText()).trim();
  await click(asset.page, 'DONE · WIPE THIS SCREEN');
  await asset.page.locator('.contact-seal', { hasText: newSeal }).waitFor();
  await click(asset.page, 'BURN LEDGER');
  await asset.page.getByText('Destroyed when one side changed their keys').waitFor();
  await click(asset.page, 'BACK TO THE SAFEHOUSE');
  await chief.page.evaluate((hash) => { location.hash = hash; }, `#${thirdLink.split('#')[1]}`);
  await chief.page.getByText('The package from your link is loaded.').waitFor();
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'DECRYPT WITH FACE ID');
  await chief.page.getByText('New keys, same boathouse.').waitFor();
  await click(chief.page, 'BURN AFTER READING');
  await chief.page.getByText('It never existed.').waitFor();

  // --- the chief commissions a handler: someone with a safehouse and contacts of their own
  await click(chief.page, 'BACK TO THE SAFEHOUSE');
  await click(chief.page, 'RECRUIT');
  await chief.page.getByRole('radio', { name: 'A new handler' }).click();
  await click(chief.page, 'FORGE INVITATION');
  const handlerLink = (await chief.page.locator('.forged .package').innerText()).trim();
  await snap(chief.page, '15e-commission');
  // the handler starts from the front door on a new phone and pastes the whole link
  const third = await phone('handler');
  await third.page.goto(url);
  await click(third.page, 'SET UP THIS PHONE');
  await third.page.getByText('No invitation?').waitFor();
  await field(third.page, 'Invitation code').fill(handlerLink);
  assert.equal(await field(third.page, 'Invitation code').inputValue(), handlerLink.split('#join=')[1]);
  await field(third.page, 'Codename').fill('grey-heron');
  await field(third.page, 'PIN').fill('571306');
  await field(third.page, 'PIN, once more').fill('571306');
  await withFaceId(third.page, 'ENLIST', third.page.locator('.stamp', { hasText: 'BRIEFING' }));
  assert.equal((await third.page.locator('.bar-role').innerText()).toLowerCase(), 'handler');
  await click(third.page, 'RECRUIT YOUR FIRST CONTACT');
  await third.page.getByText('3 of 3 places left').waitFor();
  assert.equal(await third.page.getByRole('radio', { name: 'A new handler' }).count(), 0, 'handlers recruit contacts, not handlers');
  await click(third.page, 'FORGE INVITATION');
  await third.page.getByText('2 of 3 places left').waitFor();
  assert.match((await third.page.locator('.forged .package').innerText()).trim(), /#join=[A-Za-z0-9_-]{24}$/);
  await snap(third.page, '15f-handler-recruits');
  // the chief sees the handler on the roster, not among their contacts
  await click(chief.page, 'BACK TO THE SAFEHOUSE');
  assert.equal(await chief.page.locator('.contact-name', { hasText: 'grey-heron' }).count(), 0);
  await click(chief.page, 'RECRUIT');
  await chief.page.getByText('Handlers you commissioned').waitFor();
  await chief.page.locator('.pending-row', { hasText: 'grey-heron' }).waitFor();
  await click(chief.page, 'BACK TO THE SAFEHOUSE');

  // --- the asset changes PIN: old PIN dead, new PIN works, same passkey
  await home(asset.page).waitFor();
  await click(asset.page, 'Change your PIN');
  await field(asset.page, 'New PIN').fill(PIN.assetNew);
  await field(asset.page, 'New PIN, once more').fill(PIN.assetNew);
  await field(asset.page, 'Current PIN').fill('482916');
  await click(asset.page, 'CHANGE PIN');
  await asset.page.getByText('That is not your current PIN.').waitFor();
  await field(asset.page, 'Current PIN').fill(PIN.asset);
  await click(asset.page, 'CHANGE PIN');
  await asset.page.getByText('New PIN in force.').waitFor();
  assert.equal((await asset.passkeys()).length, 1, 'a PIN change makes no new passkey');
  await click(asset.page, 'BACK TO THE SAFEHOUSE');
  await home(asset.page).waitFor();
  await click(asset.page, 'LOCK');
  await asset.page.getByText('Safehouse locked.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'SIGN IN WITH FACE ID');
  await asset.page.getByText('does not recognise that PIN for velvet-otter').waitFor();
  await field(asset.page, 'PIN').fill(PIN.assetNew);
  await click(asset.page, 'SIGN IN WITH FACE ID');
  await home(asset.page).waitFor();

  // --- an open safehouse allows three wrong PINs, then locks; the next guess is the station's to count
  await click(asset.page, 'RETRIEVE A DROP');
  await field(asset.page, 'Package').fill(thirdLink);
  for (const guess of ['482916', '482917']) {
    await field(asset.page, 'PIN').fill(guess);
    await click(asset.page, 'DECRYPT WITH FACE ID');
    await asset.page.getByText('That is not your PIN.').waitFor();
    await field(asset.page, 'PIN').fill('');
  }
  await field(asset.page, 'PIN').fill('482918');
  await click(asset.page, 'DECRYPT WITH FACE ID');
  await asset.page.getByText('Safehouse locked after three wrong tries.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.assetNew);
  await click(asset.page, 'SIGN IN WITH FACE ID');
  await home(asset.page).waitFor();

  // --- someone else's face opens nothing, and the station is never asked
  // (last passkey step of the test: the emulated sensor stays refused afterwards)
  await click(asset.page, 'RETRIEVE A DROP');
  await field(asset.page, 'Package').fill(thirdLink);
  await field(asset.page, 'PIN').fill(PIN.assetNew);
  await asset.faceId(false);
  await click(asset.page, 'DECRYPT WITH FACE ID');
  await asset.page.getByText('Face ID was cancelled or timed out').waitFor();
  await click(asset.page, '← Back');
  await home(asset.page).waitFor();

  // --- nothing is remembered by the browser
  for (const { page, ctx } of [chief, asset, third]) {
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
  assert.equal(await field(asset.page, 'PIN').inputValue(), '');

  // --- agent docs page and SDK are served
  await asset.page.goto(`${url}/agents`);
  await asset.page.getByRole('heading', { name: 'D3Dr0p for AI agents' }).waitFor();
  await snap(asset.page, '16-agents');
  assert.equal((await asset.page.request.get(`${url}/agent/d3dr0p.mjs`)).status(), 200);

  // --- only ash-free, encrypted rows are left on the server
  assert.equal(backend._tables.drops.size, 3, 'only unshredded receipts remain: the reply, the destroyed drop, the last drop');
  // the browser logs the refusals this test provokes on purpose: two wrong
  // logins on each phone, one burned package, one drop sealed for a stale key
  const expected = [/(chief|asset) console error: .* 401 /, /asset console error: .* 40[49] /];
  const unexpected = problems.filter((p) => !expected.some((re) => re.test(p)));
  assert.deepEqual(unexpected, [], 'no console errors, CSP violations or failed requests');
  assert.equal(problems.length, 6);
  console.log('e2e: all checks passed');
} finally {
  await browser.close();
  server.close();
}

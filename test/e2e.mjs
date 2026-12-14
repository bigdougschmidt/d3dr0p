// End-to-end test in real (headless) browsers: four phones, full exchanges between them.
// Usage: node test/e2e.mjs [screenshot-dir]
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { startDevServer } from '../server/dev-server.js';
import { createVault } from '../server/vault.js';
import { randomToken } from '../core/crypto.js';

const { chromium, devices } = createRequire(import.meta.url)('playwright');
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
const snap = async (page, name) => { if (shots) await page.screenshot({ path: path.join(shots, `${name}.png`), fullPage: true }); };

const masterSecret = randomToken(32);
const vault = createVault(masterSecret);
const { server, url, founderInvite, backend } = await startDevServer({ masterSecret });
const browser = await chromium.launch();
const problems = [];
const pages = []; // [name, page] of every phone, for a look at each when a check fails
async function phone(name) {
  const ctx = await browser.newContext({ ...devices['iPhone 14'], permissions: ['clipboard-read', 'clipboard-write'] });
  // (an iPhone has a share sheet; the test browser has none, so stand one in that remembers what it was given)
  await ctx.addInitScript(() => { navigator.share = async (data) => { window.__shared = data; }; });
  const page = await ctx.newPage();
  pages.push([name, page]);
  page.on('console', (m) => { if (['error', 'warning'].includes(m.type())) problems.push(`${name} console ${m.type()}: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push(`${name} pageerror: ${e.message}`));
  page.on('requestfailed', (r) => problems.push(`${name} request failed: ${r.url()}`));
  // every call to the station is a wrapped one: the relay sees no route, name or body
  page.on('request', (r) => {
    const { pathname } = new URL(r.url());
    if (!pathname.startsWith('/api/')) return;
    if (r.method() === 'GET' && pathname === '/api/v1/health') return;
    if (r.method() === 'POST' && pathname === '/api/v1/sealed' && r.headers()['content-type'] === 'application/octet-stream') return;
    problems.push(`${name} sent an unwrapped request: ${r.method()} ${pathname}`);
  });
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
  /** The passkeys are deleted from the phone, by accident or on purpose. */
  const losePasskeys = () => cdp.send('WebAuthn.clearCredentials', { authenticatorId });
  return { ctx, page, faceId, passkeys, losePasskeys };
}
const KEY = {
  chief: 'https://en.wikipedia.org/wiki/Dead_drop#Considerations-chief-edition-1961',
  other: 'https://en.wikipedia.org/wiki/Numbers_station#Suspected_origins_and_use_asset',
};
const PIN = { asset: '482915', assetNew: 'otter7301X', chief: '915273', organizer: '571306', finch: 'Finch4815' };
const field = (page, label) => page.getByLabel(label, { exact: true });
/** The sign-in screen folds its other ways in under "Options": open it before tapping one of them. */
const GATE_OPTIONS = ['New here? Set up with your invitation', 'Sign in with a passphrase instead', 'Lost your passkey? Use a recovery code'];
const click = async (page, name) => {
  if (GATE_OPTIONS.includes(name)) {
    const folded = page.locator('details.options:not([open]) > summary');
    await page.locator('details.options').waitFor();
    if (await folded.count()) await folded.click();
  }
  await page.getByRole('button', { name, exact: true }).click();
};

/** Tap a button that needs the passkey; some devices ask for a second glance before they hand over the secret. */
async function withFaceId(page, button, done) {
  await click(page, button);
  const again = page.getByRole('button', { name: 'Confirm with Face ID', exact: true });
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
const CODE = /^([0-9A-F]{4} ){3}[0-9A-F]{4}$/;
const home = (page) => page.getByRole('heading', { name: 'Messages', exact: true });
/** The menu under the username: open it and choose an item. */
const accountMenu = (page) => page.getByRole('navigation', { name: 'Account' });
const menu = async (page, item) => {
  await page.getByRole('button', { name: /^Account options for / }).click();
  await accountMenu(page).getByRole('button', { name: item, exact: true }).click();
};
/** Security codes have a screen of their own, under the username menu; read yours and come back. */
const codeOf = async (page) => {
  await menu(page, 'Security codes');
  const code = (await page.locator('.code-mine').textContent()).trim();
  assert.match(code, CODE);
  await click(page, 'Back');
  await home(page).waitFor();
  return code;
};
/** Home screen: the row for a message waiting to be read, by who sent it. Tapping it opens the message. */
const waitingFrom = (page, name) => page.getByRole('button', { name: new RegExp(`^Read the message from ${name}, sent today, \\d`) });
/** A link the way a message used to travel, before messages waited in the app. */
const oldLink = `#D3D1.ABCDEFGHJK.${'A'.repeat(140)}`;
/** Home screen: tap a contact to start a message to them. */
const writeTo = (page, name) => page.getByRole('button', { name: new RegExp(`New message.*${name}|${name}.*New message`) }).click();
/** The link in the box on screen (a message link comes with a line of text in front of it). */
const linkShown = async (page) => (await page.locator('.linkbox').innerText()).trim().match(/https?:\/\/\S+$/)[0];

try {
  const chief = await phone('chief');
  const asset = await phone('asset');

  // --- the gate, before anything else: a PIN and Face ID by default
  await chief.page.goto(url);
  await chief.page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
  await snap(chief.page, '01-gate');
  // from any other way in, the logo leads back to the main sign-in screen
  for (const option of ['Sign in with a passphrase instead', 'Lost your passkey? Use a recovery code', 'New here? Set up with your invitation']) {
    await click(chief.page, option);
    await chief.page.getByRole('button', { name: 'Sign in with Face ID', exact: true }).waitFor({ state: 'detached' });
    await chief.page.getByRole('button', { name: 'D3Dr0p: back to the sign-in screen' }).click();
    await chief.page.getByRole('button', { name: 'Sign in with Face ID', exact: true }).waitFor();
  }
  await field(chief.page, 'PIN').fill('12');
  await click(chief.page, 'Sign in with Face ID');
  await chief.page.getByText('Enter your PIN (6 to 12 letters or digits).').waitFor();
  // a PIN left in the field is forgotten when the phone is put away
  await field(chief.page, 'PIN').fill('482915');
  await putAway(chief.page);
  await chief.page.waitForFunction(() => [...document.querySelectorAll('input')].every((el) => el.value === ''));
  // a phone with no D3Dr0p passkey gets nowhere, and the station is not even asked
  await field(chief.page, 'PIN').fill('482915');
  await click(chief.page, 'Sign in with Face ID');
  await chief.page.getByText('Sign-in did not finish.').waitFor();
  await chief.page.getByText('An account lives on the device it was set up on.').waitFor();
  await snap(chief.page, '01b-gate-not-set-up');

  // --- a passphrase still works for those who signed up with one
  await click(chief.page, 'Sign in with a passphrase instead');
  await field(chief.page, 'Username').fill('nobody');
  await field(chief.page, 'Passphrase').fill('x'.repeat(41) + 'abcdefghij');
  await click(chief.page, 'Sign in');
  await chief.page.getByText('do not match an account').waitFor();
  await snap(chief.page, '02-gate-denied');
  await field(chief.page, 'Passphrase').fill('left-behind-key-that-should-not-linger-0123456789');
  await putAway(chief.page);
  await chief.page.waitForFunction(() => [...document.querySelectorAll('input')].every((el) => el.value !== 'left-behind-key-that-should-not-linger-0123456789'));

  // --- founder enlists with the one-time founder invitation
  await chief.page.goto(`${url}/#join=${founderInvite}`); // same page, new hash: picked up without a reload
  await chief.page.getByText('Your invitation is ready.').waitFor();
  assert.equal(new URL(chief.page.url()).hash, '', 'invitation code is removed from the address bar');
  assert.equal(await field(chief.page, 'Invitation').count(), 0, 'an invitation that came in the link is not asked for again');
  // before the account is made, the screen says it will live on this device
  await chief.page.getByText('This account will live on this device.').waitFor();
  await chief.page.getByText('You cannot add another phone, tablet, or computer later').waitFor();
  await click(chief.page, 'Use a passphrase instead'); // the chief signs up the old way, and switches later
  await field(chief.page, 'Suggested Username').fill('Night-Heron');
  await field(chief.page, 'Passphrase').fill(KEY.chief);
  await field(chief.page, 'Repeat passphrase').fill(KEY.chief);
  await snap(chief.page, '03-enlist');
  await click(chief.page, 'Create account');
  await chief.page.getByRole('heading', { name: 'Welcome' }).waitFor();
  assert.equal(await chief.page.locator('.bar-name').innerText(), 'night-heron');
  await snap(chief.page, '04-welcome');

  // --- chief invites a contact
  await click(chief.page, 'Invite someone');
  await chief.page.getByRole('radio', { name: /^Human/ }).getByText('Someone new can bring in three new people of their own.').waitFor();
  await chief.page.getByRole('radio', { name: /^AI agent/ }).waitFor();
  // a hint for the inviter alone, to remember later who this username belongs to
  const description = field(chief.page, 'Description (not required)');
  assert.match(await description.getAttribute('placeholder'), /^A hint for you alone, shown next to their username once they join, so you remember who is who\. Don't use real names for absolute secrecy\.$/);
  assert.equal(await chief.page.getByText('A hint for you alone').count(), 0, 'it is inside the field, not under it');
  await description.fill('gym buddy');
  assert.equal(await description.inputValue(), 'gym buddy');
  await click(chief.page, 'Create invitation');
  await chief.page.locator('.person', { hasText: 'Human: gym buddy' }).waitFor();
  await chief.page.locator('.person', { hasText: 'expires in 24 hours' }).waitFor();
  const link = await linkShown(chief.page);
  assert.match(link, /#join=[A-Za-z0-9_-]{46}$/);
  // one tap makes one invitation: the form steps aside while the link is on screen
  assert.equal(await chief.page.getByRole('button', { name: 'Create invitation', exact: true }).count(), 0);
  assert.equal(await chief.page.getByRole('radio').count(), 0);
  assert.equal(await field(chief.page, 'Description (not required)').count(), 0);
  await snap(chief.page, '05a-invitation-made');
  // (a double tap: the second tap lands on the form that has just come back, and must do nothing)
  await chief.page.getByRole('button', { name: 'Create another invitation' }).dblclick();
  await chief.page.getByRole('button', { name: 'Create invitation', exact: true }).waitFor();
  await chief.page.waitForTimeout(900);
  assert.equal(await chief.page.locator('.linkbox').count(), 0, 'the link is shown only once');
  assert.equal(await chief.page.locator('.person').count(), 1, 'asking for the form again makes nothing new');
  assert.equal(await chief.page.getByRole('radio', { name: /^Human/ }).getAttribute('aria-checked'), 'true', 'and does not change who the invitation is for');
  await snap(chief.page, '05-recruit');

  // --- the recruit enlists with Face ID and a PIN: nothing long to remember
  await asset.page.goto(link);
  // an invitation link asks one thing first, and suggests no username before the answer
  await asset.page.getByRole('heading', { name: 'You have an invitation' }).waitFor();
  await asset.page.getByText('This invitation works once and expires in 24 hours.').waitFor();
  assert.equal(new URL(asset.page.url()).hash, '');
  assert.equal(await asset.page.getByRole('textbox').count(), 0, 'nothing to fill in yet');
  assert.equal(await asset.page.getByRole('button', { name: /I already have an account/ }).count(), 1);
  await snap(asset.page, '05b-invitation');
  await asset.page.getByRole('button', { name: /I’m new here/ }).click();
  await asset.page.getByRole('heading', { name: 'Create your account' }).waitFor();
  await asset.page.getByText('You will be connected with the person who invited you (the invitation expires in 24 hours). Choose a username.').waitFor();
  assert.match(await field(asset.page, 'Suggested Username').inputValue(), /^[a-z]+-[a-z]+-\d{4}$/, 'a username is suggested');
  await field(asset.page, 'Suggested Username').fill('velvet-otter');
  await field(asset.page, 'PIN').fill('123456');
  await field(asset.page, 'Repeat PIN').fill('123456');
  await click(asset.page, 'Create account');
  await asset.page.locator('.notice').waitFor(); // too easy to guess
  assert.equal((await asset.passkeys()).length, 0, 'no passkey is made for a refused PIN');
  await field(asset.page, 'PIN').fill(PIN.asset);
  await field(asset.page, 'Repeat PIN').fill('482916');
  await click(asset.page, 'Create account');
  await asset.page.getByText('The two PINs do not match.').waitFor();
  await field(asset.page, 'Repeat PIN').fill(PIN.asset);
  await snap(asset.page, '05b-enlist-faceid');
  await withFaceId(asset.page, 'Create account', home(asset.page));
  assert.equal((await asset.passkeys()).length, 1, 'one passkey on the new phone');
  await asset.page.getByRole('heading', { name: 'Messages' }).waitFor();
  // each side computes the other's security code itself; they must agree
  const assetCode = await codeOf(asset.page);
  await menu(asset.page, 'Security codes');
  await asset.page.getByRole('heading', { name: 'Security codes', exact: true }).waitFor();
  await asset.page.locator('.code-mine').waitFor();
  await snap(asset.page, '05c-security-codes');
  await click(asset.page, 'Back');
  await home(asset.page).waitFor();
  // the menu under the username holds the account's pages, in this order, and Delete account sits below a separator
  await asset.page.getByRole('button', { name: /^Account options for / }).click();
  assert.deepEqual(await accountMenu(asset.page).getByRole('button').allInnerTexts(),
    ['Invite', 'Manage contacts', 'Change PIN', 'Recovery code', 'Security codes', 'Pro Tips', 'Delete account']);
  assert.equal(await accountMenu(asset.page).locator('hr').count(), 1);
  await snap(asset.page, '05d-account-menu');
  await asset.page.keyboard.press('Escape');
  await accountMenu(asset.page).waitFor({ state: 'detached' });
  // nothing of the account's pages is left on the Messages screen, nor the reading rules
  for (const gone of ['Manage contacts', 'Change PIN', 'Security codes']) assert.equal(await asset.page.getByRole('button', { name: gone, exact: true }).count(), 0, gone);
  assert.equal(await asset.page.getByText('you have 10 minutes to read it').count(), 0);
  // Pro Tips: twelve tips at most, and Back returns to Messages
  await menu(asset.page, 'Pro Tips');
  await asset.page.getByRole('heading', { name: 'Pro Tips', exact: true }).waitFor();
  assert.equal(await asset.page.locator('.points li').count(), 12);
  await asset.page.getByText('Save a recovery code if you want a way back.').waitFor();
  await asset.page.getByText('you have 10 minutes to read it').waitFor();
  await asset.page.getByText('asks for Face ID before it opens').waitFor();
  await snap(asset.page, '05e-pro-tips');
  await click(asset.page, 'Back');
  await home(asset.page).waitFor();

  // --- chief writes a message
  await click(chief.page, 'Back');
  await chief.page.getByRole('button', { name: 'New message to velvet-otter' }).waitFor();
  await menu(chief.page, 'Security codes');
  assert.equal((await chief.page.locator('.code-theirs').textContent()).trim(), assetCode, 'security codes match across devices');
  await click(chief.page, 'Back');
  await snap(chief.page, '06-home');
  await writeTo(chief.page, 'velvet-otter');
  const secret = 'Meet at the old boathouse, 9pm.\nBring the blue folder — and tell no one.';
  await field(chief.page, 'Your message').fill(secret);
  await chief.page.getByText('To dictate, tap the microphone on your keyboard.').waitFor();
  await snap(chief.page, '07-compose');
  await click(chief.page, 'Send message');
  await chief.page.getByRole('heading', { name: 'Message sent' }).waitFor();
  // What goes by text is only the word that a message is there: who and when,
  // and a link that is the app itself, the same every time, carrying nothing.
  const notice = (await chief.page.locator('.linkbox').innerText()).trim();
  assert.match(notice, /^You have a new drop from night-heron on [A-Z][a-z]{2} \d{1,2}, \d{1,2}:\d{2}\s?[AP]M:\n/);
  assert.ok(notice.endsWith(`\n${url}`));
  assert.ok(!notice.includes('D3D1.') && !notice.includes('boathouse') && !notice.includes('#'));
  // one tap opens Messages with all of it already typed in
  const sms = await chief.page.getByRole('link', { name: 'Text', exact: true }).getAttribute('href');
  assert.equal(sms, `sms:&body=${encodeURIComponent(notice)}`);
  // the screen is a confirmation: two small ways to tell them, what they will be told, and Done
  assert.deepEqual(await chief.page.locator('.screen .btn').allInnerTexts(), ['Text', 'Share', 'Done']);
  await click(chief.page, 'Share');
  assert.deepEqual(await chief.page.evaluate(() => window.__shared), { text: notice }, 'sharing hands over the same words, and nothing else');
  await snap(chief.page, '08-sent');
  await click(chief.page, 'Done');
  await home(chief.page).waitFor();

  // --- asset taps the link in the text: it is just the app. Sign in, and the
  // message is there on the list, saying who it is from and when.
  await asset.page.goto('about:blank'); // as if the phone had put the tab away
  await asset.page.goto(notice.split('\n')[1]);
  await asset.page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
  // a wrong PIN gives keys the server has never heard of
  await field(asset.page, 'PIN').fill('482916');
  await click(asset.page, 'Sign in with Face ID');
  await asset.page.getByText('Wrong PIN for velvet-otter, or that account was deleted.').waitFor();
  await snap(asset.page, '09-gate-wrong-pin');
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'Sign in with Face ID');
  // the message is listed under the name of whoever sent it, with a red dot by that name
  await asset.page.locator('.solo.contact-new', { hasText: 'night-heron' }).getByText('1 new message for you').waitFor();
  assert.equal(await asset.page.locator('.waiting').count(), 1);
  await waitingFrom(asset.page, 'night-heron').getByText('Deletes itself if unread in 24 hours').waitFor();
  assert.equal(await asset.page.getByRole('heading', { name: 'Waiting for you' }).count(), 0, 'one list, not two');
  assert.equal(await asset.page.getByText('boathouse').count(), 0, 'the list says who and when, never what');
  await snap(asset.page, '09b-home-waiting');
  // being signed in is not enough to read: each message asks for Face ID first (the emulated face is the right one here)
  assert.equal(await asset.page.getByText('Each message asks for').count(), 0, 'that rule is on the Pro Tips page, not here');
  await waitingFrom(asset.page, 'night-heron').click();
  await asset.page.locator('.from', { hasText: 'night-heron' }).waitFor();
  assert.equal(await asset.page.locator('.message').innerText(), secret);
  await asset.page.getByText(/^Sent today, \d/).waitFor(); // when it was sent, not when it was read
  await snap(asset.page, '10-revealed');

  // --- chief sees it was read, on the home screen: there is no list of sent messages to look through
  assert.equal(await chief.page.getByRole('button', { name: 'Sent messages' }).count(), 0);
  await putAway(chief.page); // (picking the phone up again refreshes the screen)
  await chief.page.getByText(/^Your last message: read today, \d/).waitFor();
  // the contact has a picture, and the inviter's hint sits next to the username; the contact never sees that hint
  await chief.page.locator('.solo', { hasText: 'velvet-otter' }).getByText('gym buddy').waitFor();
  assert.equal(await chief.page.locator('.solo svg.avatar').count(), 1);
  assert.equal(await chief.page.locator('.bar-name svg.avatar').count(), 1);
  assert.equal(await asset.page.getByText('gym buddy').count(), 0);
  await snap(chief.page, '11-sent-read');

  // --- asset replies, which deletes what was just read
  await click(asset.page, 'Reply');
  await asset.page.getByText('The message you just read has been deleted.').waitFor();
  assert.equal(await asset.page.getByText('boathouse').count(), 0, 'plaintext is gone from the page');
  await field(asset.page, 'Your message').fill('Understood. Blue folder, 9pm.');
  await click(asset.page, 'Send message');
  await asset.page.getByRole('heading', { name: 'Message sent' }).waitFor();
  // the confirmation does not need a tap: it goes back to the Messages screen by itself after a minute
  await asset.page.getByText('This screen closes by itself after 1 minute.').waitFor();
  const sentAt = Date.now();
  await home(asset.page).waitFor({ timeout: 70_000 });
  assert.ok(Date.now() - sentAt > 55_000, 'not before its time');
  // the message that was read and deleted is not on the list any more
  assert.equal(await asset.page.locator('.waiting').count(), 0);

  // --- chief reads and deletes the reply
  // (a link from before messages waited in the app opens nothing, and is taken out of the address bar)
  await chief.page.evaluate((hash) => { location.hash = hash; }, oldLink);
  await chief.page.waitForFunction(() => location.hash === '');
  await home(chief.page).waitFor();
  await putAway(chief.page); // (picking the phone up again refreshes the screen)
  await waitingFrom(chief.page, 'velvet-otter').waitFor();
  // (the chief still signs in with a passphrase: there is no passkey to glance at, and the sign-in stands)
  // (so the Pro Tips page does not say it either)
  await menu(chief.page, 'Pro Tips');
  await chief.page.getByText('Once you open one you have 10 minutes to read it.').waitFor();
  assert.equal(await chief.page.getByText('Each message asks for').count(), 0);
  await click(chief.page, 'Back');
  await waitingFrom(chief.page, 'velvet-otter').waitFor();
  await snap(chief.page, '13b-waiting');
  await waitingFrom(chief.page, 'velvet-otter').click();
  await chief.page.getByText('Understood. Blue folder, 9pm.').waitFor();
  await click(chief.page, 'Delete');
  await chief.page.getByRole('heading', { name: 'Message deleted' }).waitFor();
  await snap(chief.page, '14-deleted');

  // --- the asset leaves a message waiting; then the chief trades the long
  // passphrase for Face ID and a PIN. Same username, new keys.
  await writeTo(asset.page, 'night-heron');
  await field(asset.page, 'Your message').fill('This one will never arrive.');
  await click(asset.page, 'Send message');
  await asset.page.getByRole('heading', { name: 'Message sent' }).waitFor();
  await click(asset.page, 'Done');
  await home(asset.page).waitFor();
  await asset.page.getByText('Your last message: not read yet').waitFor();
  await writeTo(asset.page, 'night-heron'); // and starts writing another, with the chief's old key in hand

  await click(chief.page, 'Done');
  await waitingFrom(chief.page, 'velvet-otter').waitFor(); // it is on the chief's list, unread
  const oldCode = await codeOf(chief.page);
  await menu(chief.page, 'Switch to Face ID and a PIN');
  await field(chief.page, 'New PIN').fill(PIN.chief);
  await field(chief.page, 'Repeat new PIN').fill(PIN.chief);
  // being signed in is not enough to change the keys: the passphrase is asked for one last time
  await field(chief.page, 'Current passphrase').fill(KEY.other);
  await withFaceId(chief.page, 'Switch', chief.page.getByText('That is not your passphrase.'));
  await field(chief.page, 'Current passphrase').fill(KEY.chief);
  await snap(chief.page, '15b-switch');
  await withFaceId(chief.page, 'Switch', chief.page.getByRole('heading', { name: 'Sign-in changed' }));
  assert.equal((await chief.passkeys()).length, 1, 'the retry reused the passkey it had just made');
  await chief.page.getByText('One unread message was deleted').waitFor();
  await snap(chief.page, '15c-switched');
  await click(chief.page, 'Done');
  await home(chief.page).waitFor();
  assert.equal(await chief.page.locator('.waiting').count(), 0, 'the message sealed for the old keys is gone from the list');
  const newCode = await codeOf(chief.page);
  assert.notEqual(newCode, oldCode, 'new keys, new security code');
  // sign out; the passphrase is dead, the PIN and Face ID sign in
  await click(chief.page, 'Sign out');
  await chief.page.getByRole('heading', { name: 'You are signed out' }).waitFor();
  await click(chief.page, 'Sign in');
  await click(chief.page, 'Sign in with a passphrase instead');
  await field(chief.page, 'Username').fill('night-heron');
  await field(chief.page, 'Passphrase').fill(KEY.chief);
  await click(chief.page, 'Sign in');
  await chief.page.getByText('do not match an account').waitFor();
  await click(chief.page, 'Back to sign in with Face ID');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Sign in with Face ID');
  await home(chief.page).waitFor();
  assert.equal(await codeOf(chief.page), newCode);

  // --- the asset's receipt says why; their next drop is refused once (the
  // contact's key changed under them), then goes through with the new seal
  await field(asset.page, 'Your message').fill('New keys, same boathouse.');
  await click(asset.page, 'Send message');
  await asset.page.getByText('Your contact has a new PIN or a new phone').waitFor();
  await snap(asset.page, '15d-stale-contact');
  // with no list of sent messages, the home screen is where the sender learns the earlier one never arrived
  await click(asset.page, 'Cancel');
  await asset.page.getByText('Your last message was deleted unread, because one of you changed PIN or phone.').waitFor();
  await writeTo(asset.page, 'night-heron');
  await field(asset.page, 'Your message').fill('New keys, same boathouse.');
  await click(asset.page, 'Send message');
  await asset.page.getByRole('heading', { name: 'Message sent' }).waitFor();
  await click(asset.page, 'Done');
  await menu(asset.page, 'Security codes');
  await asset.page.locator('.code-theirs', { hasText: newCode }).waitFor({ state: 'attached' });
  await click(asset.page, 'Back');
  await putAway(chief.page);
  await waitingFrom(chief.page, 'velvet-otter').click();
  await chief.page.getByText('New keys, same boathouse.').waitFor();
  await click(chief.page, 'Delete');
  await chief.page.getByRole('heading', { name: 'Message deleted' }).waitFor();

  // --- the chief invites an organizer: someone with an account and contacts of their own
  await click(chief.page, 'Done');
  await menu(chief.page, 'Invite');
  await chief.page.getByRole('radio', { name: /^Host/ }).click();
  await click(chief.page, 'Create invitation');
  const handlerLink = await linkShown(chief.page);
  await snap(chief.page, '15e-invite-organizer');
  // the organizer starts from the sign-in screen on a new phone and pastes the whole link
  const third = await phone('handler');
  // This phone's passkey is made the way the app made them before the server
  // checked PINs: without the mark at the end of its account id.
  await third.page.addInitScript(() => {
    const create = navigator.credentials.create.bind(navigator.credentials);
    navigator.credentials.create = (options) => {
      options.publicKey.user.id = options.publicKey.user.id.slice(0, -1);
      return create(options);
    };
  });
  await third.page.goto(url);
  await click(third.page, 'New here? Set up with your invitation');
  await third.page.getByText('Paste the invitation link you were sent').waitFor();
  await field(third.page, 'Invitation').fill(handlerLink);
  assert.equal(await field(third.page, 'Invitation').inputValue(), handlerLink.split('#join=')[1]);
  await field(third.page, 'Suggested Username').fill('grey-heron');
  await field(third.page, 'PIN').fill(PIN.organizer);
  await field(third.page, 'Repeat PIN').fill(PIN.organizer);
  await withFaceId(third.page, 'Create account', third.page.getByRole('heading', { name: 'Welcome' }));
  await click(third.page, 'Invite someone');
  await third.page.getByText('3 of 3 places left for new people or AI agents.').waitFor();
  assert.equal(await third.page.getByRole('radio', { name: /^Host/ }).count(), 0, 'hosts invite contacts, not hosts');
  await click(third.page, 'Create invitation');
  await third.page.getByText('You can bring in 2 more new people or AI agents').waitFor();
  assert.match(await linkShown(third.page), /#join=[A-Za-z0-9_-]{46}$/);
  await snap(third.page, '15f-organizer-invites');
  // the chief sees the organizer on the contacts screen, apart from their contacts, and nobody can be thrown out from the invite screen
  assert.equal(await chief.page.getByRole('button', { name: /Remove/ }).count(), 0);
  await click(chief.page, 'Back');
  assert.equal(await chief.page.getByRole('button', { name: /grey-heron/ }).count(), 0);
  await menu(chief.page, 'Manage contacts');
  await chief.page.getByRole('heading', { name: 'Hosts you appointed' }).waitFor();
  await chief.page.locator('.person', { hasText: 'grey-heron' }).waitFor();
  await snap(chief.page, '15g-contacts-admin');
  await click(chief.page, 'Back');

  // --- a wrong PIN is told apart from a right one. (Until 2026-12-09 an
  // account from before the server checked PINs was moved over at this
  // point; that older way of making keys is gone from the app.)
  // a passkey from before the app marked them has a recovery code like any other
  await menu(third.page, 'Recovery code');
  await field(third.page, 'PIN').fill(PIN.organizer);
  await click(third.page, 'Show my recovery code');
  await third.page.getByRole('heading', { name: 'Your recovery code', exact: true }).waitFor();
  assert.equal(await third.page.locator('.recovery span').count(), 13);
  await click(third.page, 'Done');
  await click(third.page, 'Sign out');
  await third.page.getByRole('heading', { name: 'You are signed out' }).waitFor();
  await click(third.page, 'Sign in');
  await field(third.page, 'PIN').fill('571307');
  await click(third.page, 'Sign in with Face ID');
  await third.page.getByText('Wrong PIN for grey-heron, or that account was deleted.').waitFor();
  await field(third.page, 'PIN').fill(PIN.organizer);
  await click(third.page, 'Sign in with Face ID');
  await third.page.getByRole('button', { name: 'Invite someone' }).waitFor();
  assert.equal(await third.page.getByText('Update PIN protection').count(), 0);

  // --- a contact invites someone of their own, and then has two people to tell apart
  await menu(asset.page, 'Invite');
  await asset.page.getByText('3 of 3 places left for new people or AI agents.').waitFor();
  assert.equal(await asset.page.getByRole('radio', { name: /^Host/ }).count(), 0, 'only the admin invites hosts');
  assert.equal(await asset.page.locator('.person').count(), 0, 'the person who invited you is not yours to remove');
  await click(asset.page, 'Create invitation');
  const finchLink = await linkShown(asset.page);
  await snap(asset.page, '15g-contact-invites');
  const fourth = await phone('finch');
  await fourth.page.goto(finchLink);
  await fourth.page.getByRole('button', { name: /I’m new here/ }).click();
  await field(fourth.page, 'Suggested Username').fill('amber-finch');
  await field(fourth.page, 'PIN').fill('Finch-4815'); // letters are fine, other characters are not
  await field(fourth.page, 'Repeat PIN').fill('Finch-4815');
  await click(fourth.page, 'Create account');
  await fourth.page.getByText('A PIN is letters and digits only.').waitFor();
  assert.equal((await fourth.passkeys()).length, 0, 'no passkey is made for a PIN that is refused');
  await field(fourth.page, 'PIN').fill(PIN.finch);
  await field(fourth.page, 'Repeat PIN').fill(PIN.finch);
  await withFaceId(fourth.page, 'Create account', home(fourth.page));
  // the new person and the admin each write to the same contact
  const send = async (page, to, text) => {
    await writeTo(page, to);
    await field(page, 'Your message').fill(text);
    await click(page, 'Send message');
    await page.getByRole('heading', { name: 'Message sent' }).waitFor();
    await click(page, 'Done');
    await home(page).waitFor();
  };
  await send(fourth.page, 'velvet-otter', 'Hello from the finch.');
  await send(chief.page, 'velvet-otter', 'And one from the heron.');
  await send(chief.page, 'velvet-otter', 'Never mind this one.');
  await send(chief.page, 'velvet-otter', 'Garbled on the way.');
  await send(chief.page, 'velvet-otter', 'Not wanted.');
  assert.equal(await chief.page.getByRole('button', { name: /amber-finch/ }).count(), 0, 'a contact of your contact is not your contact');

  // the home screen is one list: each contact, whoever wrote last first, and under
  // each name the messages from them that wait to be read, in the order they were sent
  await click(asset.page, 'Back');
  await asset.page.locator('.contact-new').first().waitFor();
  const heronCard = asset.page.locator('.contact', { hasText: 'night-heron' });
  const finchCard = asset.page.locator('.contact', { hasText: 'amber-finch' });
  const sentTimes = async (card) => Promise.all((await card.locator('.waiting-open').all()).map((b) => b.getAttribute('aria-label')));
  assert.equal(await asset.page.getByRole('heading', { name: /Waiting for you|Manage Contacts/ }).count(), 0);
  assert.deepEqual(await asset.page.locator('.contact .contact-name').allInnerTexts(), ['night-heron', 'amber-finch']);
  assert.equal(await heronCard.locator('.waiting').count(), 4);
  assert.equal(await finchCard.locator('.waiting').count(), 1);
  for (const label of [...await sentTimes(heronCard), ...await sentTimes(finchCard)]) assert.match(label, /^Read the message from (night-heron|amber-finch), sent today, \d/);
  assert.equal(await asset.page.locator('.contact').count(), 2);
  assert.equal(await asset.page.locator('.contact-new').count(), 2);
  await finchCard.getByText('1 new message for you').waitFor();
  await heronCard.getByText('4 new messages for you').waitFor();
  await heronCard.getByText(/^Your last message: read today, \d/).waitFor();
  await snap(asset.page, '15h-home-waiting-list');
  // favorites: no star, no labels. A star puts the contact at the top, under a small label, and the rest under another
  const labels = () => asset.page.locator('.list-label').evaluateAll((els) => els.map((e) => e.textContent)); // (shown in capitals by the style sheet)
  const names = () => asset.page.locator('.contact .contact-name').allInnerTexts();
  assert.deepEqual(await labels(), []);
  assert.equal(await asset.page.getByRole('button', { name: /^Make .* a favorite$/ }).count(), 2);
  await asset.page.getByRole('button', { name: 'Make amber-finch a favorite', exact: true }).click();
  await asset.page.getByRole('button', { name: 'Remove amber-finch from favorites', exact: true }).waitFor();
  assert.equal(await asset.page.getByRole('button', { name: 'Remove amber-finch from favorites', exact: true }).getAttribute('aria-pressed'), 'true');
  assert.deepEqual(await labels(), ['Favorites', 'Everyone else']);
  assert.deepEqual(await asset.page.locator('.list-label').allInnerTexts(), ['FAVORITES', 'EVERYONE ELSE'], 'as the owner asked: capitals');
  assert.deepEqual(await names(), ['amber-finch', 'night-heron']);
  assert.equal(await asset.page.locator('.contact').count(), 2);
  await snap(asset.page, '15h2-favorites');
  // the star is on the contacts screen too, and can be taken off there
  await menu(asset.page, 'Manage contacts');
  await asset.page.getByText('Someone missing from this list? They deleted their account, or deleted their connection with you.').waitFor();
  await asset.page.getByRole('heading', { name: 'Manage Contacts' }).waitFor();
  assert.equal(await asset.page.getByRole('button', { name: 'Remove amber-finch from favorites', exact: true }).getAttribute('aria-pressed'), 'true');
  assert.equal(await asset.page.getByRole('button', { name: 'Make night-heron a favorite', exact: true }).getAttribute('aria-pressed'), 'false');
  await snap(asset.page, '15h3-contacts-stars');
  await asset.page.getByRole('button', { name: 'Remove amber-finch from favorites', exact: true }).click();
  await asset.page.getByRole('button', { name: 'Make amber-finch a favorite', exact: true }).waitFor();
  await click(asset.page, 'Back');
  await asset.page.locator('.contact').first().waitFor();
  await asset.page.locator('.list-label').first().waitFor({ state: 'detached' }); // (the list catches up with what was saved)
  assert.deepEqual(await labels(), [], 'no favorites, no labels');
  await heronCard.getByText(/^Your last message: read today, \d/).waitFor(); // (the list has loaded again; the next steps change messages behind its back)
  assert.deepEqual(await names(), ['night-heron', 'amber-finch']);
  // a message that went away after the list was drawn (here: deleted behind the
  // app's back, as when its sender takes it back): tapping it says so, and the list catches up
  const waitingRows = () => [...backend._tables.drops.values()]
    .map((row) => ({ row, bind: `box|${row.box}` }))
    .map((r) => ({ ...r, drop: vault.open('drop', r.row.id_ix, r.row.sealed, r.bind) }))
    .filter((r) => r.drop.body && !r.drop.burned_at)
    .sort((a, b) => a.drop.created_at.localeCompare(b.drop.created_at));
  const rewrite = (r, record) => { r.row.sealed = vault.seal('drop', r.row.id_ix, record, r.bind, 6400); };
  const [, , neverMind, garbled] = waitingRows();
  assert.ok(neverMind.row.sealed.length > 5000, 'the encrypted message is stored, sealed, in a row of fixed size');
  rewrite(neverMind, { ...neverMind.drop, fragment: null, body: null, burned_at: new Date().toISOString(), burn_method: 'recalled_by_sender' });
  await heronCard.locator('.waiting-open').nth(1).click();
  await asset.page.locator('.notice', { hasText: 'can no longer be opened' }).waitFor();
  await heronCard.locator('.waiting').nth(3).waitFor({ state: 'detached' });
  await heronCard.getByText('3 new messages for you').waitFor();
  await snap(asset.page, '15i-gone');
  // a message that reaches the phone damaged (here: changed where it is stored) will never open:
  // the app says so in plain words, deletes it, and does not leave it on the list to fail again
  rewrite(garbled, { ...garbled.drop, body: `${garbled.drop.body.slice(0, -4)}${garbled.drop.body.endsWith('AAAA') ? 'BBBB' : 'AAAA'}` });
  await heronCard.locator('.waiting-open').nth(1).click();
  await asset.page.locator('.notice', { hasText: 'The message would not open. It was damaged on the way, or it was not sent to this account. It has been deleted: ask night-heron to send it again.' }).waitFor();
  await heronCard.locator('.waiting').nth(2).waitFor({ state: 'detached' });
  assert.equal(waitingRows().length, 3);
  assert.equal(await heronCard.locator('.waiting').count(), 2);
  assert.equal(await finchCard.locator('.waiting').count(), 1);
  // a message can be deleted without reading it: a quiet link on its row, which asks once more first
  const unwanted = heronCard.locator('.waiting').nth(1);
  const deleteLink = (row) => row.getByRole('button', { name: /^Delete the message from night-heron, sent today, \d/ });
  assert.equal(await asset.page.getByRole('button', { name: /^Delete the message from/ }).count(), 3, 'every waiting message has its own');
  await deleteLink(unwanted).click();
  await unwanted.getByText('Delete this message without reading it? It cannot be brought back.').waitFor();
  assert.equal(waitingRows().length, 3, 'nothing is deleted by the first tap');
  await snap(asset.page, '15i2-delete-ask');
  await unwanted.getByRole('button', { name: 'Keep it' }).click();
  await deleteLink(unwanted).click();
  await unwanted.getByRole('button', { name: 'Yes, delete' }).click();
  await heronCard.locator('.waiting').nth(1).waitFor({ state: 'detached' });
  await heronCard.getByText('1 new message for you').waitFor();
  assert.equal(waitingRows().length, 2);
  const notWanted = [...backend._tables.drops.values()]
    .map((row) => vault.open('drop', row.id_ix, row.sealed, `box|${row.box}`))
    .filter((d) => d.burn_method === 'burned_by_recipient' && !d.opened_at);
  assert.equal(notWanted.length, 1, 'destroyed on the server, unopened');
  assert.equal(notWanted[0].body, null);
  assert.equal(notWanted[0].fragment, null);
  assert.equal(await asset.page.getByText('Not wanted.').count(), 0, 'and never shown');
  // whoever sent it is told that it went unread
  await putAway(chief.page);
  await chief.page.getByText('Your last message was deleted without being read.').waitFor();
  // tapping a message opens that one, and says who it is from
  await waitingFrom(asset.page, 'amber-finch').click();
  await asset.page.getByText('Hello from the finch.').waitFor();
  await asset.page.locator('.from', { hasText: 'amber-finch' }).waitFor();
  // the reply goes to whoever wrote, not to the other contact
  await click(asset.page, 'Reply');
  await asset.page.getByText('To amber-finch.').waitFor();
  await field(asset.page, 'Your message').fill('Finch, got it.');
  await click(asset.page, 'Send message');
  await asset.page.getByRole('heading', { name: 'Message sent' }).waitFor();
  await click(asset.page, 'Done');
  // one message is still waiting, and the list says whose
  await asset.page.locator('.contact-new').waitFor();
  assert.equal(await heronCard.locator('.waiting').count(), 1);
  assert.equal(await finchCard.locator('.waiting').count(), 0);
  assert.equal(await asset.page.locator('.contact-new').count(), 1);
  await asset.page.locator('.contact-new', { hasText: 'night-heron' }).waitFor();
  await asset.page.locator('.contact', { hasText: 'amber-finch' }).getByText('Your last message: not read yet').waitFor();
  await snap(asset.page, '15j-home-one-waiting');
  // the sender sees the same thing from the other side
  await fourth.page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); // as when the phone is picked up again
  await waitingFrom(fourth.page, 'velvet-otter').waitFor();
  await waitingFrom(asset.page, 'night-heron').click();
  await asset.page.getByText('And one from the heron.').waitFor();
  await click(asset.page, 'Delete');
  await asset.page.getByRole('heading', { name: 'Message deleted' }).waitFor();
  await click(asset.page, 'Done');
  await asset.page.locator('.contact').first().waitFor();
  assert.equal(await asset.page.locator('.contact-new').count(), 0);
  assert.equal(await asset.page.locator('.waiting').count(), 0);
  assert.equal(await asset.page.locator('.info').count(), 0);
  // --- deleting a connection: either of the two can, from "Manage contacts". Both accounts stay.
  await menu(asset.page, 'Manage contacts');
  await asset.page.getByRole('heading', { name: 'Manage Contacts' }).waitFor();
  assert.equal(await asset.page.locator('.person').count(), 2);
  await asset.page.locator('.person', { hasText: 'amber-finch' }).getByText('Invited by you').waitFor();
  await asset.page.getByRole('button', { name: 'Delete connection: amber-finch' }).click();
  await asset.page.getByText('Delete your connection with amber-finch? You come off each other').waitFor();
  await snap(asset.page, '15k-delete-connection');
  await click(asset.page, 'Keep');
  assert.equal(await asset.page.locator('.person').count(), 2, 'nothing is deleted by the first tap');
  await asset.page.getByRole('button', { name: 'Delete connection: amber-finch' }).click();
  await click(asset.page, 'Yes, delete');
  await asset.page.getByText('Your connection with amber-finch is deleted.').waitFor();
  assert.equal(await asset.page.locator('.person').count(), 1);
  await click(asset.page, 'Back');
  await asset.page.getByRole('button', { name: 'New message to night-heron' }).waitFor();
  assert.equal(await asset.page.locator('.contact').count(), 0, 'back to one contact, and the single button');
  // the other one still has an account: no contacts for now, and what was waiting between the two is gone
  await putAway(fourth.page); // (picking the phone up again refreshes the screen)
  await fourth.page.getByRole('heading', { name: 'Welcome' }).waitFor();
  assert.equal(await fourth.page.locator('.waiting').count(), 0);

  // --- an invitation opened while signed in goes straight to the question, and connects nobody until it is answered.
  // Declining uses it up, and the one who made it sees that on the Invite screen.
  await menu(asset.page, 'Invite');
  await click(asset.page, 'Create invitation');
  const thirdLink = await linkShown(asset.page);
  // what goes by text: when it was made, what it is, and the link on a line of its own
  const inviteSms = decodeURIComponent((await asset.page.getByRole('link', { name: 'Send by text' }).getAttribute('href')).replace(/^sms:[&?]body=/, ''));
  assert.match(inviteSms, /^(Sun|Mon|Tues|Wednes|Thurs|Fri|Satur)day, [A-Z][a-z]+ \d{1,2}, \d{4} at \d{1,2}:\d{2}\s[AP]M -- You have been invited to connect with someone anonymously on D3Dr0p\. Invitation expires in 24 hours\.\n/);
  assert.equal(inviteSms.split('\n')[1], thirdLink);
  await click(asset.page, 'Back');
  await fourth.page.goto(thirdLink);
  await fourth.page.getByRole('heading', { name: 'Connect with velvet-otter?' }).waitFor();
  await fourth.page.getByText('This invitation was made by').waitFor();
  await fourth.page.getByText('Declining uses this invitation up.').waitFor();
  assert.equal(new URL(fourth.page.url()).hash, '', 'the invitation is taken out of the address bar');
  await snap(fourth.page, '15l-connect');
  await click(fourth.page, 'Decline');
  await fourth.page.getByRole('heading', { name: 'Not connected' }).waitFor();
  await fourth.page.getByText('The invitation is used up and the link no longer works.').waitFor();
  await click(fourth.page, 'Go to Messages');
  await fourth.page.getByRole('heading', { name: 'Welcome' }).waitFor();
  await menu(asset.page, 'Invite');
  await asset.page.getByText('Declined.').waitFor();
  await asset.page.getByText('2 of 3 places left for new people or AI agents.').waitFor();
  assert.equal(await asset.page.locator('.person').count(), 1);
  await snap(asset.page, '15l2-declined');
  await click(asset.page, 'Remove');
  await asset.page.locator('.person').waitFor({ state: 'detached' });
  await click(asset.page, 'Back');
  await asset.page.getByRole('button', { name: 'New message to night-heron' }).waitFor();
  assert.equal(await asset.page.locator('.contact').count(), 0);
  // (the link is dead for everyone)
  await fourth.page.goto(thirdLink);
  await fourth.page.getByText('This invitation was already used, was declined or cancelled, or has expired.').waitFor();
  await click(fourth.page, 'Back to Messages');

  // --- connecting again: one sends the other an invitation; the one who has an account signs in with it
  await menu(asset.page, 'Invite');
  await asset.page.getByText('2 of 3 places left for new people or AI agents.').waitFor();
  await click(asset.page, 'Create invitation');
  const againLink = await linkShown(asset.page);
  await click(asset.page, 'Back');
  await click(fourth.page, 'Sign out');
  await fourth.page.goto(againLink);
  await fourth.page.getByRole('heading', { name: 'You have an invitation' }).waitFor();
  await fourth.page.getByRole('button', { name: /I already have an account/ }).click();
  await fourth.page.getByText('Sign in as usual. Nothing is connected until you say so on the next screen.').waitFor();
  await field(fourth.page, 'PIN').fill(PIN.finch);
  await click(fourth.page, 'Sign in with Face ID');
  await fourth.page.getByRole('heading', { name: 'Connect with velvet-otter?' }).waitFor();
  assert.equal((await fourth.passkeys()).length, 1, 'no second account, no second passkey');
  await click(fourth.page, 'Connect');
  await fourth.page.getByText('You are now connected with velvet-otter.').waitFor();
  await fourth.page.getByRole('button', { name: 'New message to velvet-otter' }).waitFor();
  await putAway(asset.page);
  await asset.page.locator('.contact', { hasText: 'amber-finch' }).waitFor();
  assert.equal(await asset.page.locator('.contact').count(), 2);

  // --- deleting the account: under the username, asked for twice. Gone from everyone's list, nobody else touched, and no way back.
  await fourth.page.getByRole('button', { name: 'Account options for amber-finch' }).click();
  await snap(fourth.page, '15m-account-menu');
  await click(fourth.page, 'Delete account');
  await fourth.page.getByRole('heading', { name: 'Delete account' }).waitFor();
  await fourth.page.getByText('There is no undo and no way to reactivate.').waitFor();
  await fourth.page.getByText('What the app cannot remove.').waitFor();
  await snap(fourth.page, '15n-delete');
  // (a double tap on the first button must not delete: the question appears somewhere else and ignores the second tap)
  await fourth.page.getByRole('button', { name: 'Delete my account' }).dblclick();
  await fourth.page.getByRole('button', { name: 'Yes, delete' }).waitFor();
  await fourth.page.waitForTimeout(700);
  await fourth.page.getByRole('heading', { name: 'Delete account' }).waitFor();
  await click(fourth.page, 'Keep my account');
  await click(fourth.page, 'Delete my account');
  await fourth.page.waitForTimeout(700);
  await click(fourth.page, 'Yes, delete');
  await fourth.page.getByRole('heading', { name: 'Your account is deleted' }).waitFor();
  await fourth.page.getByText('amber-finch no longer exists.').waitFor();
  assert.equal(await fourth.page.getByRole('button', { name: /Account options/ }).count(), 0, 'signed out at once');
  assert.equal(await fourth.page.getByRole('button', { name: 'Burn this screen', exact: true }).count(), 1);
  assert.equal(await fourth.page.getByRole('button', { name: /Reactivate/ }).count(), 0);
  await snap(fourth.page, '15o-deleted');
  await asset.page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); // as when the phone is picked up again
  // (that look also empties the mailboxes the two shared, so the list takes a moment longer to settle)
  await asset.page.waitForFunction(() => document.querySelectorAll('.contact').length === 0);
  await asset.page.getByRole('button', { name: 'New message to night-heron' }).waitFor();
  assert.equal(await asset.page.locator('.contact').count(), 0, 'gone from the list of the one it was connected with');
  // the passkey is still on the device, and opens nothing
  await fourth.page.goto(url);
  await field(fourth.page, 'PIN').fill(PIN.finch);
  await click(fourth.page, 'Sign in with Face ID');
  await fourth.page.getByText('Wrong PIN for amber-finch, or that account was deleted.').waitFor();
  await fourth.ctx.close();

  // --- the asset changes PIN: old PIN dead, new PIN works, same passkey
  await home(asset.page).waitFor();
  await menu(asset.page, 'Change PIN');
  await field(asset.page, 'New PIN').fill(PIN.assetNew);
  await field(asset.page, 'Repeat new PIN').fill(PIN.assetNew);
  await field(asset.page, 'Current PIN').fill('482916');
  await click(asset.page, 'Change PIN');
  await asset.page.getByText('That is not your current PIN.').waitFor();
  await field(asset.page, 'Current PIN').fill(PIN.asset);
  await click(asset.page, 'Change PIN');
  await asset.page.getByRole('heading', { name: 'PIN changed' }).waitFor();
  assert.equal((await asset.passkeys()).length, 1, 'a PIN change makes no new passkey');
  await click(asset.page, 'Done');
  await home(asset.page).waitFor();
  await click(asset.page, 'Sign out');
  await asset.page.getByRole('heading', { name: 'You are signed out' }).waitFor();
  await click(asset.page, 'Sign in');
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'Sign in with Face ID');
  await asset.page.getByText('Wrong PIN for velvet-otter, or that account was deleted.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.assetNew);
  await click(asset.page, 'Sign in with Face ID');
  await home(asset.page).waitFor();

  // --- once signed in, three wrong PINs sign you out; the next guess is the server's to count
  await menu(asset.page, 'Change PIN');
  await field(asset.page, 'New PIN').fill('Zebra9911q');
  await field(asset.page, 'Repeat new PIN').fill('Zebra9911q');
  for (const guess of ['482916', '482917']) {
    await field(asset.page, 'Current PIN').fill(guess);
    await click(asset.page, 'Change PIN');
    await asset.page.getByText('That is not your current PIN.').waitFor();
    await field(asset.page, 'Current PIN').fill('');
  }
  await field(asset.page, 'Current PIN').fill('482918');
  await click(asset.page, 'Change PIN');
  await asset.page.getByText('Signed out after three wrong tries.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.assetNew);
  await click(asset.page, 'Sign in with Face ID');
  await home(asset.page).waitFor();

  // --- the recovery code: off unless asked for, shown after a glance, and the way back in when the passkey is gone
  const RECOVERY = /^([A-Z2-7]{4} ){12}[A-Z2-7]{4}$/;
  const recoveryShown = async (page) => {
    await page.getByRole('heading', { name: 'Your recovery code', exact: true }).waitFor();
    const code = (await page.locator('.recovery span').allTextContents()).join(' ');
    assert.match(code, RECOVERY);
    return code;
  };
  await home(chief.page).waitFor();
  // the only admin is reminded on Messages; nobody else is
  await chief.page.getByText('You are the only admin. If this passkey is lost, nobody can ever invite a Host again.').waitFor();
  assert.equal(await asset.page.getByText('You are the only admin.').count(), 0);
  await snap(chief.page, '15p-admin-reminder');
  await click(chief.page, 'Save a recovery code');
  await chief.page.getByRole('heading', { name: 'Recovery code', exact: true }).waitFor();
  await chief.page.getByText('The risk you take on.').waitFor();
  await snap(chief.page, '15q-recovery-intro');
  assert.equal(await chief.page.locator('.recovery').count(), 0, 'no code on the screen until it is asked for');
  // a glance is not enough: the PIN is asked for too
  await field(chief.page, 'PIN').fill('915274');
  await click(chief.page, 'Show my recovery code');
  await chief.page.getByText('That is not your PIN.').waitFor();
  assert.equal(await chief.page.locator('.recovery').count(), 0);
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Show my recovery code');
  const code1 = await recoveryShown(chief.page);
  await snap(chief.page, '15r-recovery-shown');
  await click(chief.page, 'Copy');
  await chief.page.getByRole('button', { name: 'Copied', exact: true }).waitFor();
  assert.equal(await chief.page.evaluate(() => navigator.clipboard.readText()), code1);
  await chief.page.evaluate(() => navigator.clipboard.writeText(''));
  // put away, the code leaves the screen; asked for again, it is the same code
  await putAway(chief.page);
  await chief.page.getByRole('heading', { name: 'Recovery code', exact: true }).waitFor();
  assert.equal(await chief.page.locator('.recovery').count(), 0);
  assert.equal((await chief.page.content()).includes(code1.slice(0, 9)), false);
  assert.equal(await field(chief.page, 'PIN').inputValue(), '', 'the PIN is asked for again');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Show my recovery code');
  assert.equal(await recoveryShown(chief.page), code1);
  await click(chief.page, 'Done');
  // a code somebody may have seen: a new passkey on this device ends it. The PIN is asked for first.
  await chief.page.getByText('Think someone has seen your code?').click();
  await chief.page.getByRole('button', { name: 'Make a new passkey', exact: true }).click();
  await field(chief.page, 'PIN').fill('915274');
  await click(chief.page, 'Continue');
  await chief.page.getByText('That is not your PIN.').waitFor();
  assert.equal((await chief.passkeys()).length, 1, 'no passkey is made for a wrong PIN');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Continue');
  await chief.page.getByText('PIN checked.').waitFor();
  await withFaceId(chief.page, 'Make the new passkey', chief.page.getByRole('heading', { name: 'New passkey made' }));
  await snap(chief.page, '15s-recovery-renewed');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Show my new recovery code');
  const code2 = await recoveryShown(chief.page);
  assert.notEqual(code2, code1, 'a new passkey has a new code');
  await click(chief.page, 'Done');
  await click(chief.page, 'Back');
  await home(chief.page).waitFor();
  // the reminder was not dismissed, so it is still there; dismissed, it stays away until the next sign-in
  await click(chief.page, 'I have saved it');
  assert.equal(await chief.page.getByText('You are the only admin.').count(), 0);
  await click(chief.page, 'Sign out');
  await chief.page.getByRole('heading', { name: 'You are signed out' }).waitFor();
  await click(chief.page, 'Sign in');
  // the passkeys are deleted from the phone: the code, the username and the PIN are the way back
  await chief.losePasskeys();
  await click(chief.page, 'Lost your passkey? Use a recovery code');
  await chief.page.getByRole('heading', { name: 'Recover your account' }).waitFor();
  await snap(chief.page, '15t-recover');
  await field(chief.page, 'Username').fill('Night-Heron');
  await field(chief.page, 'Recovery code').fill('not a code');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Continue');
  await chief.page.getByText('A recovery code has 52 letters and digits.').waitFor();
  // the code of the passkey that was replaced opens nothing, and neither does the right code with a wrong PIN
  await field(chief.page, 'Recovery code').fill(code1);
  await click(chief.page, 'Continue');
  await chief.page.getByText('That did not work. Check the username, the recovery code and the PIN.').waitFor();
  await field(chief.page, 'Recovery code').fill(code2);
  await field(chief.page, 'PIN').fill('915274');
  await click(chief.page, 'Continue');
  await chief.page.getByText('That did not work. Check the username, the recovery code and the PIN.').waitFor();
  // typed in small letters with dashes, it is the same code
  await field(chief.page, 'Recovery code').fill(code2.toLowerCase().replace(/ /g, '-'));
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Continue');
  await chief.page.getByRole('heading', { name: 'Make a new passkey' }).waitFor();
  await snap(chief.page, '15u-recover-new-passkey');
  // nobody is in yet, and cancelling changes nothing
  assert.equal(await chief.page.getByRole('button', { name: /^Account options for / }).count(), 0);
  await click(chief.page, 'Cancel: change nothing');
  await chief.page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
  assert.equal((await chief.passkeys()).length, 0);
  await click(chief.page, 'Lost your passkey? Use a recovery code');
  await field(chief.page, 'Username').fill('night-heron');
  await field(chief.page, 'Recovery code').fill(code2);
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Continue');
  await withFaceId(chief.page, 'Make a new passkey', chief.page.getByRole('heading', { name: 'You are back in' }));
  assert.equal((await chief.passkeys()).length, 1, 'one new passkey on the phone');
  await snap(chief.page, '15v-recovered');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Save a new recovery code');
  const code3 = await recoveryShown(chief.page);
  assert.notEqual(code3, code2, 'the code that was used is finished');
  await click(chief.page, 'Done');
  await click(chief.page, 'Back');
  await home(chief.page).waitFor();
  await chief.page.getByRole('button', { name: 'New message to velvet-otter' }).waitFor(); // the contact list came along
  await click(chief.page, 'I have saved it');
  // the new passkey and the same PIN sign in; the used code does not
  await click(chief.page, 'Sign out');
  await click(chief.page, 'Sign in');
  await click(chief.page, 'Lost your passkey? Use a recovery code');
  await field(chief.page, 'Username').fill('night-heron');
  await field(chief.page, 'Recovery code').fill(code2);
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Continue');
  await chief.page.getByText('That did not work.').waitFor();
  await click(chief.page, 'Back to sign in');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Sign in with Face ID');
  await home(chief.page).waitFor();
  await click(chief.page, 'I have saved it');

  // --- someone else's face opens nothing, and the server is never asked
  // (last passkey step of the test: the emulated sensor stays refused afterwards)
  // (the reader changed PIN a while ago; the chief has signed in since, with new keys of their own, and has the reader's new key)
  await writeTo(chief.page, 'velvet-otter');
  await field(chief.page, 'Your message').fill('For the right face only.');
  await click(chief.page, 'Send message');
  await chief.page.getByRole('heading', { name: 'Message sent' }).waitFor();
  await click(chief.page, 'Done');
  await putAway(asset.page);
  await waitingFrom(asset.page, 'night-heron').waitFor();
  await asset.faceId(false);
  await waitingFrom(asset.page, 'night-heron').click();
  await asset.page.getByText('Face ID was cancelled or timed out').waitFor();
  assert.equal(await asset.page.locator('.waiting').count(), 1, 'the message is still waiting');
  assert.equal(await asset.page.getByText('For the right face only.').count(), 0);
  const unread = [...backend._tables.drops.values()]
    .map((row) => vault.open('drop', row.id_ix, row.sealed, `box|${row.box}`))
    .filter((d) => !d.burned_at);
  assert.equal(unread.length, 1);
  assert.equal(unread[0].opened_at, null, 'nothing was opened');
  await snap(asset.page, '15l-wrong-face');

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
  // signing out wipes the session
  await click(asset.page, 'Sign out');
  await asset.page.getByRole('heading', { name: 'You are signed out' }).waitFor();
  // the screen says plainly that history cannot be erased, every time, and points to a private window
  await asset.page.getByText('Websites cannot erase history.').waitFor();
  await asset.page.getByText('open D3Dr0p in a private window').waitFor();
  await asset.page.getByText('Open private window steps').click();
  await asset.page.getByText('New Incognito tab').waitFor();
  await snap(asset.page, '18-signed-out');
  assert.equal(await asset.page.getByRole('button', { name: 'Burn this screen', exact: true }).count(), 1);
  assert.equal(await asset.page.getByRole('button', { name: 'Sign in', exact: true }).count(), 1);
  assert.equal(await asset.page.getByRole('button', { name: 'Sign in again' }).count(), 0);
  // Burn: the empty page replaces the app in this tab; no request goes anywhere
  const burnRequests = [];
  asset.page.on('request', (r) => burnRequests.push(r.url()));
  await click(asset.page, 'Burn this screen');
  await asset.page.waitForURL('about:blank');
  assert.deepEqual(burnRequests.filter((u) => !u.startsWith('about:') && !u.startsWith('data:')), [], 'Burn requests nothing');
  await asset.page.goto(url);
  await asset.page.getByRole('button', { name: 'Sign in with Face ID' }).waitFor();
  // (that was a fresh start: the sign-in screen, not the signed-out screen)
  assert.equal(await asset.page.getByText('You are signed out').count(), 0);
  assert.equal(await field(asset.page, 'PIN').inputValue(), '');

  // --- a link from before messages waited in the app says so, and is taken out of the address bar
  await asset.page.goto(`${url}/${oldLink}`);
  await asset.page.getByText('That link is from an earlier version of D3Dr0p').waitFor();
  assert.equal(new URL(asset.page.url()).hash, '');
  await asset.page.getByRole('button', { name: 'Sign in with Face ID' }).waitFor();

  // --- an invitation link that was already used (say, one the browser remembered) says so at once
  await asset.page.goto(link);
  await asset.page.getByRole('heading', { name: 'This invitation can no longer be used' }).waitFor();
  assert.equal(new URL(asset.page.url()).hash, '');
  assert.equal(await asset.page.locator('input').count(), 0, 'no form to fill in for an invitation that is gone');
  await snap(asset.page, '17-invitation-used');
  await click(asset.page, 'Sign in');
  await asset.page.getByRole('button', { name: 'Sign in with Face ID' }).waitFor();

  // --- agent docs page and SDK are served
  await asset.page.goto(`${url}/agents`);
  await asset.page.getByRole('heading', { name: 'D3Dr0p for AI agents' }).waitFor();
  await snap(asset.page, '16-agents');
  assert.equal((await asset.page.request.get(`${url}/agent/d3dr0p.mjs`)).status(), 200);
  // the page is for the person and for the agent, and says nothing of the owner's own test agent
  for (const part of ['For the person: set an agent up', 'For the agent: instructions to paste into its prompt', 'Errors and what to do', 'As a tool, and about MCP']) {
    await asset.page.getByRole('heading', { name: part }).waitFor();
  }
  assert.equal(/perry/i.test(await asset.page.content()), false);
  assert.notEqual((await asset.page.request.get(`${url}/agent/perry.mjs`)).status(), 200);
  await asset.page.goto(`${url}/fingerprints`);
  assert.equal(/perry/i.test(await asset.page.content()), false);

  // --- only ash-free, encrypted rows are left on the server
  // One message is still waiting (the wrong face did not open it). The rest
  // are records of how messages ended, which go a day after deletion. A
  // device remembers one replaced mailbox per contact: the record of the
  // message the chief's key change destroyed (shown to its sender above)
  // went when the sender's own PIN change replaced the next mailbox.
  const left = [...backend._tables.drops.values()].map((row) => vault.open('drop', row.id_ix, row.sealed, `box|${row.box}`));
  assert.equal(left.filter((d) => !d.burned_at).length, 1, 'one message still waiting');
  // (the chief's two key changes for the recovery code closed the mailboxes the earlier records were in)
  assert.ok(left.length >= 1 && left.length <= 9, `${left.length} records left`);
  for (const row of backend._tables.drops.values()) {
    const left = vault.open('drop', row.id_ix, row.sealed, `box|${row.box}`);
    if (left.burned_at) assert.deepEqual([left.body, left.fragment], [null, null], 'nothing of a message outlives it');
    else assert.match(left.body, /^D3D2\.[A-Z0-9]{10}\.[A-Za-z0-9_-]{2198,4843}$/);
  }
  assert.equal(new Set([...backend._tables.drops.values()].map((row) => row.sealed.length)).size, 1);
  // a message's row says which mailbox it is in (a keyed index) and nothing about either account; every contact list is one sealed block of one size
  for (const row of backend._tables.drops.values()) assert.deepEqual(Object.keys(row).sort(), ['box', 'id_ix', 'rev', 'sealed']);
  assert.ok(backend._tables.books.size >= 3);
  assert.equal(new Set([...backend._tables.books.values()].map((row) => row.sealed.length)).size, 1);
  // refusals this test provokes on purpose (wrong sign-ins, a stale key, a
  // message that was gone) come back inside wrapped answers, so the browser
  // logs nothing for them
  assert.deepEqual(problems, [], 'no console errors, CSP violations or failed requests');
  console.log('e2e: all checks passed');
} catch (e) {
  for (const [name, page] of pages) await snap(page, `failed-${name}`).catch(() => {});
  throw e;
} finally {
  await browser.close();
  server.close();
}

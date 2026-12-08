// End-to-end test in real (headless) browsers: four phones, full exchanges between them.
// Usage: node test/e2e.mjs [screenshot-dir]
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { startDevServer } from '../server/dev-server.js';
import { createVault } from '../server/vault.js';
import { deriveIdentityFromPasskey, publicIdentity, randomToken, PASSKEY_PRF_INPUT } from '../core/crypto.js';

const { chromium, devices } = createRequire(import.meta.url)('playwright');
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
const snap = async (page, name) => { if (shots) await page.screenshot({ path: path.join(shots, `${name}.png`), fullPage: true }); };

const masterSecret = randomToken(32);
const vault = createVault(masterSecret);
const { server, url, founderInvite, backend } = await startDevServer({ masterSecret });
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
const PIN = { asset: '482915', assetNew: 'otter7301X', chief: '915273', organizer: '571306', organizerNew: 'Heron571x', finch: 'Finch4815' };
const field = (page, label) => page.getByLabel(label, { exact: true });
const click = (page, name) => page.getByRole('button', { name, exact: true }).click();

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
/** Security codes sit in a closed "Security codes" section on the home screen; read them without opening it. */
const codeOf = async (page) => { const code = (await page.locator('.code-mine').textContent()).trim(); assert.match(code, CODE); return code; };
const home = (page) => page.getByRole('heading', { name: 'Messages', exact: true });
const pasteLink = 'Open a message by pasting its link';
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
  await click(chief.page, 'Use a passphrase instead'); // the chief signs up the old way, and switches later
  await field(chief.page, 'Username').fill('Night-Heron');
  await field(chief.page, 'Passphrase').fill(KEY.chief);
  await field(chief.page, 'Repeat passphrase').fill(KEY.chief);
  await snap(chief.page, '03-enlist');
  await click(chief.page, 'Create account');
  await chief.page.getByRole('heading', { name: 'Welcome' }).waitFor();
  assert.equal(await chief.page.locator('.bar-name').innerText(), 'night-heron');
  await snap(chief.page, '04-welcome');

  // --- chief invites a contact
  await click(chief.page, 'Invite someone');
  await chief.page.getByRole('radio', { name: /^Human contact/ }).getByText('They get three free invitations of their own.').waitFor();
  await chief.page.getByRole('radio', { name: /^AI agent/ }).waitFor();
  // a hint for the inviter alone, to remember later who this username belongs to
  await field(chief.page, 'Who is this for? (optional)').fill('gym buddy');
  await click(chief.page, 'Create invitation');
  await chief.page.locator('.person', { hasText: 'Human contact: gym buddy' }).waitFor();
  await chief.page.locator('.person', { hasText: 'expires in 24 hours' }).waitFor();
  const link = await linkShown(chief.page);
  assert.match(link, /#join=[A-Za-z0-9_-]{24}$/);
  // one tap makes one invitation: the form steps aside while the link is on screen
  assert.equal(await chief.page.getByRole('button', { name: 'Create invitation', exact: true }).count(), 0);
  assert.equal(await chief.page.getByRole('radio').count(), 0);
  assert.equal(await field(chief.page, 'Who is this for? (optional)').count(), 0);
  await snap(chief.page, '05a-invitation-made');
  // (a double tap: the second tap lands on the form that has just come back, and must do nothing)
  await chief.page.getByRole('button', { name: 'Create another invitation' }).dblclick();
  await chief.page.getByRole('button', { name: 'Create invitation', exact: true }).waitFor();
  await chief.page.waitForTimeout(900);
  assert.equal(await chief.page.locator('.linkbox').count(), 0, 'the link is shown only once');
  assert.equal(await chief.page.locator('.person').count(), 1, 'asking for the form again makes nothing new');
  assert.equal(await chief.page.getByRole('radio', { name: /^Human contact/ }).getAttribute('aria-checked'), 'true', 'and does not change who the invitation is for');
  await snap(chief.page, '05-recruit');

  // --- the recruit enlists with Face ID and a PIN: nothing long to remember
  await asset.page.goto(link);
  await asset.page.getByText('Your invitation is ready (it expires in 24 hours). Choose a username.').waitFor();
  assert.equal(new URL(asset.page.url()).hash, '');
  assert.match(await field(asset.page, 'Username').inputValue(), /^[a-z]+-[a-z]+-\d{4}$/, 'a username is suggested');
  await field(asset.page, 'Username').fill('velvet-otter');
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
  await asset.page.getByText('Security codes').click(); // the section opens and shows them
  await asset.page.locator('.code-mine').waitFor();
  await snap(asset.page, '05c-security-codes');

  // --- chief writes a message
  await click(chief.page, 'Back');
  await chief.page.getByRole('button', { name: 'New message to velvet-otter' }).waitFor();
  assert.equal((await chief.page.locator('.code-theirs').textContent()).trim(), assetCode, 'security codes match across devices');
  await snap(chief.page, '06-home');
  await writeTo(chief.page, 'velvet-otter');
  const secret = 'Meet at the old boathouse, 9pm.\nBring the blue folder — and tell no one.';
  await field(chief.page, 'Your message').fill(secret);
  await chief.page.getByText('To dictate, tap the microphone on your keyboard.').waitFor();
  await snap(chief.page, '07-compose');
  await click(chief.page, 'Encrypt message');
  await chief.page.getByRole('heading', { name: 'Ready to send' }).waitFor();
  const pkgLink = await linkShown(chief.page);
  assert.ok(pkgLink.startsWith(`${url}/#D3D1.`), 'the package is a link back to the app');
  const pkg = pkgLink.split('#')[1];
  assert.match(pkg, /^D3D1\.[0-9A-Z]{10}\.[A-Za-z0-9_-]+$/);
  assert.ok(!pkgLink.includes('boathouse'));
  // the link goes out with a line saying who it is from and when, so a thread full of links stays readable
  const pkgText = (await chief.page.locator('.linkbox').innerText()).trim();
  assert.match(pkgText, /^You have a new drop from night-heron on [A-Z][a-z]{2} \d{1,2}, \d{1,2}:\d{2}\s?[AP]M:\n/);
  assert.ok(pkgText.endsWith(pkgLink));
  // one tap opens Messages with all of it already typed in
  const sms = await chief.page.getByRole('link', { name: 'Send by text' }).getAttribute('href');
  assert.equal(sms, `sms:&body=${encodeURIComponent(pkgText)}`);
  await snap(chief.page, '08-sealed');
  await click(chief.page, 'Copy');
  assert.equal(await chief.page.evaluate(() => navigator.clipboard.readText()), pkgText, 'copy button copies the line and the link');
  await click(chief.page, 'Done');

  // --- asset taps the link in the text: the app opens with the package
  // loaded, the address bar is cleaned, and signing in opens it. No pasting.
  await asset.page.goto('about:blank'); // as if the phone had put the tab away
  await asset.page.goto(pkgLink);
  await asset.page.getByRole('heading', { name: 'You have a message' }).waitFor();
  assert.equal(new URL(asset.page.url()).hash, '', 'the message is removed from the address bar');
  // a wrong PIN gives keys the server has never heard of
  await field(asset.page, 'PIN').fill('482916');
  await click(asset.page, 'Sign in with Face ID');
  await asset.page.getByText('Wrong PIN for velvet-otter.').waitFor();
  await snap(asset.page, '09-link-gate-wrong-pin');
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'Sign in with Face ID');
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
  await click(asset.page, 'Encrypt message');
  await asset.page.getByRole('heading', { name: 'Ready to send' }).waitFor();
  const replyLink = await linkShown(asset.page);
  const reply = replyLink.split('#')[1];
  await click(asset.page, 'Done');

  // --- chief reads and deletes the reply
  // a link that was cut short in the text thread: the app says so and gives the link field back
  await chief.page.evaluate((hash) => { location.hash = hash; }, `#${reply.slice(0, 16 + 64)}`);
  await chief.page.getByText('to open the message from your link').waitFor();
  await field(chief.page, 'Passphrase').fill(KEY.chief);
  await click(chief.page, 'Open message');
  await chief.page.getByText('That link is incomplete.').waitFor();
  await field(chief.page, 'Message link').waitFor();
  // a link tapped while already signed in loads the message, but the
  // passphrase is still asked for (wrong one first)
  await chief.page.evaluate((hash) => { location.hash = hash; }, `#${reply}`);
  await chief.page.getByText('to open the message from your link').waitFor();
  assert.equal(new URL(chief.page.url()).hash, '');
  assert.equal(await field(chief.page, 'Message link').count(), 0, 'a message that came by link needs no pasting');
  await chief.page.getByRole('button', { name: 'Paste a different link' }).waitFor(); // and there is always a way out
  await field(chief.page, 'Passphrase').fill(KEY.other);
  await click(chief.page, 'Open message');
  await chief.page.getByText('That is not your passphrase.').waitFor();
  await field(chief.page, 'Passphrase').fill(KEY.chief);
  await snap(chief.page, '13b-retrieve');
  await click(chief.page, 'Open message');
  await chief.page.getByText('Understood. Blue folder, 9pm.').waitFor();
  await click(chief.page, 'Delete');
  await chief.page.getByRole('heading', { name: 'Message deleted' }).waitFor();
  await snap(chief.page, '14-deleted');

  // --- the first package is ash: right phone, right face, still unreadable
  // (pasting still works, and tolerates the whole link broken across lines).
  // Inside the safehouse a reveal asks for Face ID again, not the PIN.
  await click(asset.page, pasteLink);
  await field(asset.page, 'Message link').fill(`${pkgLink.slice(0, 50)}\n${pkgLink.slice(50)}`);
  await asset.page.locator('.info', { hasText: 'or it has already been deleted' }).waitFor(); // said at once, before any PIN
  assert.equal(await field(asset.page, 'Passphrase').count(), 0, 'no passphrase is asked of a Face ID account');
  await field(asset.page, 'PIN').fill('482916'); // being signed in with the right face is not enough
  await click(asset.page, 'Open with Face ID');
  await asset.page.getByText('That is not your PIN.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'Open with Face ID');
  await asset.page.locator('.notice', { hasText: 'This message can no longer be opened: deleted by the reader' }).waitFor();
  await snap(asset.page, '15-already-deleted');

  // --- the asset leaves a package in flight; then the chief trades the long
  // cover key for Face ID and a PIN. Same codename, new keys.
  await click(asset.page, 'Back');
  await writeTo(asset.page, 'night-heron');
  await field(asset.page, 'Your message').fill('This one will never arrive.');
  await click(asset.page, 'Encrypt message');
  await asset.page.getByRole('heading', { name: 'Ready to send' }).waitFor();
  await click(asset.page, 'Done');
  await home(asset.page).waitFor();
  await asset.page.getByText('Your last message: not read yet').waitFor();
  await writeTo(asset.page, 'night-heron'); // and starts writing another, with the chief's old key in hand

  await click(chief.page, 'Done');
  const oldCode = await codeOf(chief.page);
  await click(chief.page, 'Switch to Face ID and a PIN');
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
  await chief.page.getByText('Change PIN').waitFor();
  const newCode = await codeOf(chief.page);
  assert.notEqual(newCode, oldCode, 'new keys, new security code');
  // sign out; the passphrase is dead, the PIN and Face ID sign in
  await click(chief.page, 'Sign out');
  await chief.page.getByText('Signed out.').waitFor();
  await click(chief.page, 'Sign in with a passphrase instead');
  await field(chief.page, 'Username').fill('night-heron');
  await field(chief.page, 'Passphrase').fill(KEY.chief);
  await click(chief.page, 'Sign in');
  await chief.page.getByText('do not match an account').waitFor();
  await click(chief.page, 'Sign in with Face ID instead');
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Sign in with Face ID');
  await home(chief.page).waitFor();
  assert.equal(await codeOf(chief.page), newCode);

  // --- the asset's receipt says why; their next drop is refused once (the
  // contact's key changed under them), then goes through with the new seal
  await field(asset.page, 'Your message').fill('New keys, same boathouse.');
  await click(asset.page, 'Encrypt message');
  await asset.page.getByText('Your contact has a new PIN or a new phone').waitFor();
  await snap(asset.page, '15d-stale-contact');
  // with no list of sent messages, the home screen is where the sender learns the earlier one never arrived
  await click(asset.page, 'Cancel');
  await asset.page.getByText('Your last message was deleted unread, because one of you changed PIN or phone.').waitFor();
  await writeTo(asset.page, 'night-heron');
  await field(asset.page, 'Your message').fill('New keys, same boathouse.');
  await click(asset.page, 'Encrypt message');
  await asset.page.getByRole('heading', { name: 'Ready to send' }).waitFor();
  const thirdLink = await linkShown(asset.page);
  await click(asset.page, 'Done');
  await asset.page.locator('.code-theirs', { hasText: newCode }).waitFor({ state: 'attached' });
  await chief.page.evaluate((hash) => { location.hash = hash; }, `#${thirdLink.split('#')[1]}`);
  await chief.page.getByText('to open the message from your link').waitFor();
  await field(chief.page, 'PIN').fill(PIN.chief);
  await click(chief.page, 'Open with Face ID');
  await chief.page.getByText('New keys, same boathouse.').waitFor();
  await click(chief.page, 'Delete');
  await chief.page.getByRole('heading', { name: 'Message deleted' }).waitFor();

  // --- the chief invites an organizer: someone with an account and contacts of their own
  await click(chief.page, 'Done');
  await click(chief.page, 'Invite');
  await chief.page.getByRole('radio', { name: /^Organizer/ }).click();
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
  await field(third.page, 'Username').fill('grey-heron');
  await field(third.page, 'PIN').fill(PIN.organizer);
  await field(third.page, 'Repeat PIN').fill(PIN.organizer);
  await withFaceId(third.page, 'Create account', third.page.getByRole('heading', { name: 'Welcome' }));
  await click(third.page, 'Invite someone');
  await third.page.getByText('You can invite 3 more people').waitFor();
  assert.equal(await third.page.getByRole('radio', { name: /^Organizer/ }).count(), 0, 'organizers invite contacts, not organizers');
  await click(third.page, 'Create invitation');
  await third.page.getByText('You can invite 2 more people').waitFor();
  assert.match(await linkShown(third.page), /#join=[A-Za-z0-9_-]{24}$/);
  await snap(third.page, '15f-organizer-invites');
  // the chief sees the organizer on the invite screen, not among their contacts
  await click(chief.page, 'Back');
  assert.equal(await chief.page.getByRole('button', { name: /grey-heron/ }).count(), 0);
  await click(chief.page, 'Invite');
  await chief.page.getByRole('heading', { name: 'Organizers' }).waitFor();
  await chief.page.locator('.person', { hasText: 'grey-heron' }).waitFor();
  await click(chief.page, 'Back');

  // --- an account from before the server checked PINs: its keys came from the
  // passkey and a digits-only PIN alone. (Put back into that state here, the
  // way the database held it.) It still signs in, and is asked to update once.
  const oldSecret = new Uint8Array(await third.page.evaluate(async (input) => {
    const got = await navigator.credentials.get({ publicKey: {
      rpId: location.hostname, challenge: crypto.getRandomValues(new Uint8Array(32)), userVerification: 'required',
      extensions: { prf: { eval: { first: new Uint8Array(input) } } },
    } });
    return [...new Uint8Array(got.getClientExtensionResults().prf.results.first)];
  }, [...PASSKEY_PRF_INPUT]));
  const oldKeys = publicIdentity(await deriveIdentityFromPasskey('grey-heron', oldSecret, PIN.organizer));
  const heronRow = [...backend._tables.operatives.values()].find((row) => vault.open('operative', row.id, row.sealed).codename === 'grey-heron');
  const { pin: mark, ...heron } = vault.open('operative', heronRow.id, heronRow.sealed);
  assert.match(mark, /^[A-Za-z0-9_-]{38}$/, 'an account set up now is marked as server-checked');
  heronRow.sealed = vault.seal('operative', heronRow.id, { ...heron, ...oldKeys });
  await click(third.page, 'Sign out');
  await third.page.getByText('Signed out.').waitFor();
  await field(third.page, 'PIN').fill('571307');
  await click(third.page, 'Sign in with Face ID');
  await third.page.getByText('Wrong PIN for grey-heron.').waitFor();
  await field(third.page, 'PIN').fill(PIN.organizer);
  await click(third.page, 'Sign in with Face ID');
  await third.page.getByText('the server can now count every try at your PIN').waitFor();
  await snap(third.page, '15f2-update-notice');
  await click(third.page, 'Update PIN protection');
  await third.page.getByRole('heading', { name: 'Update PIN protection' }).waitFor();
  await third.page.getByText('Choose a new PIN with at least one letter.').waitFor();
  // a passkey from before keeps to PINs with a letter: digits alone are refused before Face ID is even asked
  await field(third.page, 'Current PIN').fill(PIN.organizer);
  await field(third.page, 'New PIN').fill('730184');
  await field(third.page, 'Repeat new PIN').fill('730184');
  await click(third.page, 'Update');
  await third.page.getByText('Your new PIN needs at least one letter.').waitFor();
  await field(third.page, 'New PIN').fill(PIN.organizerNew);
  await field(third.page, 'Repeat new PIN').fill(PIN.organizerNew);
  await snap(third.page, '15f3-update-pin');
  await withFaceId(third.page, 'Update', third.page.getByRole('heading', { name: 'PIN protection updated' }));
  await click(third.page, 'Done');
  await third.page.getByRole('button', { name: 'Invite someone' }).waitFor();
  assert.equal(await third.page.getByText('the server can now count every try').count(), 0, 'asked once, not again');
  assert.ok(vault.open('operative', heronRow.id, backend._tables.operatives.get(heronRow.id).sealed).pin);
  // the old PIN is dead; the new one, with letters, signs in
  await click(third.page, 'Sign out');
  await field(third.page, 'PIN').fill(PIN.organizer);
  await click(third.page, 'Sign in with Face ID');
  await third.page.getByText('Wrong PIN for grey-heron.').waitFor();
  await field(third.page, 'PIN').fill(PIN.organizerNew);
  await click(third.page, 'Sign in with Face ID');
  await third.page.getByRole('button', { name: 'Invite someone' }).waitFor();
  assert.equal(await third.page.getByText('the server can now count every try').count(), 0);

  // --- a contact invites someone of their own, and then has two people to tell apart
  await click(asset.page, 'Invite');
  await asset.page.getByText('You can invite 3 more people').waitFor();
  assert.equal(await asset.page.getByRole('radio', { name: /^Organizer/ }).count(), 0, 'only the admin invites organizers');
  assert.equal(await asset.page.locator('.person').count(), 0, 'the person who invited you is not yours to remove');
  await click(asset.page, 'Create invitation');
  const finchLink = await linkShown(asset.page);
  await snap(asset.page, '15g-contact-invites');
  const fourth = await phone('finch');
  await fourth.page.goto(finchLink);
  await fourth.page.getByText('Your invitation is ready (it expires in 24 hours).').waitFor();
  await field(fourth.page, 'Username').fill('amber-finch');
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
    await click(page, 'Encrypt message');
    await page.getByRole('heading', { name: 'Ready to send' }).waitFor();
    const link = await linkShown(page);
    await click(page, 'Done');
    await home(page).waitFor();
    return link;
  };
  const finchMsg = await send(fourth.page, 'velvet-otter', 'Hello from the finch.');
  const heronMsg = await send(chief.page, 'velvet-otter', 'And one from the heron.');
  assert.equal(await chief.page.getByRole('button', { name: /amber-finch/ }).count(), 0, 'a contact of your contact is not your contact');

  // the home screen lists both contacts and says who has written
  await click(asset.page, 'Back');
  await asset.page.getByRole('heading', { name: 'Your contacts' }).waitFor();
  await asset.page.locator('.info', { hasText: 'You have 2 new messages, from amber-finch and night-heron.' }).waitFor();
  assert.equal(await asset.page.locator('.contact').count(), 2);
  assert.equal(await asset.page.locator('.contact-new').count(), 2);
  await asset.page.locator('.contact', { hasText: 'amber-finch' }).getByText(/^New message for you, sent today, \d/).waitFor();
  await asset.page.locator('.contact', { hasText: 'night-heron' }).getByText(/^Your last message: read today, \d/).waitFor();
  await snap(asset.page, '15h-home-two-contacts');
  // tapping the link from a text says who it is from before anything is opened
  await asset.page.evaluate((hash) => { location.hash = hash; }, `#${finchMsg.split('#')[1]}`);
  await asset.page.getByText('to open the message from your link').waitFor();
  await asset.page.locator('.from', { hasText: 'amber-finch' }).getByText(/^Sent today, \d/).waitFor();
  await snap(asset.page, '15i-open-shows-sender');
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'Open with Face ID');
  await asset.page.getByText('Hello from the finch.').waitFor();
  await asset.page.locator('.from', { hasText: 'amber-finch' }).waitFor();
  // the reply goes to whoever wrote, not to the other contact
  await click(asset.page, 'Reply');
  await asset.page.getByText('To amber-finch.').waitFor();
  await field(asset.page, 'Your message').fill('Finch, got it.');
  await click(asset.page, 'Encrypt message');
  await asset.page.getByRole('heading', { name: 'Ready to send' }).waitFor();
  await click(asset.page, 'Done');
  // one message is still waiting, and the list says whose
  await asset.page.locator('.info', { hasText: 'night-heron sent you a message today' }).waitFor();
  assert.equal(await asset.page.locator('.contact-new').count(), 1);
  await asset.page.locator('.contact-new', { hasText: 'night-heron' }).waitFor();
  await asset.page.locator('.contact', { hasText: 'amber-finch' }).getByText('Your last message: not read yet').waitFor();
  await snap(asset.page, '15j-home-one-waiting');
  // the sender sees the same thing from the other side
  await fourth.page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); // as when the phone is picked up again
  await fourth.page.locator('.info', { hasText: 'velvet-otter sent you a message today' }).waitFor();
  // a pasted link names its sender too
  await click(asset.page, pasteLink);
  await field(asset.page, 'Message link').fill(heronMsg);
  await asset.page.locator('.from', { hasText: 'night-heron' }).waitFor();
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'Open with Face ID');
  await asset.page.getByText('And one from the heron.').waitFor();
  await click(asset.page, 'Delete');
  await asset.page.getByRole('heading', { name: 'Message deleted' }).waitFor();
  await click(asset.page, 'Done');
  await asset.page.getByRole('heading', { name: 'Your contacts' }).waitFor();
  assert.equal(await asset.page.locator('.contact-new').count(), 0);
  assert.equal(await asset.page.locator('.info').count(), 0);
  // each account removes only the people it invited
  await fourth.ctx.close();
  await click(asset.page, 'Invite');
  await asset.page.getByRole('heading', { name: 'People you invited' }).waitFor();
  assert.equal(await asset.page.locator('.person').count(), 1);
  await asset.page.locator('.person', { hasText: 'amber-finch' }).getByRole('button', { name: 'Remove' }).click();
  await snap(asset.page, '15k-remove');
  await click(asset.page, 'Tap again to remove');
  await asset.page.getByText('amber-finch was removed.').waitFor();
  await asset.page.getByText('You can invite 3 more people').waitFor();
  await click(asset.page, 'Back');
  await asset.page.getByRole('button', { name: 'New message to night-heron' }).waitFor();
  assert.equal(await asset.page.locator('.contact').count(), 0, 'back to one contact, and the single button');

  // --- the asset changes PIN: old PIN dead, new PIN works, same passkey
  await home(asset.page).waitFor();
  await click(asset.page, 'Change PIN');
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
  await asset.page.getByText('Signed out.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.asset);
  await click(asset.page, 'Sign in with Face ID');
  await asset.page.getByText('Wrong PIN for velvet-otter.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.assetNew);
  await click(asset.page, 'Sign in with Face ID');
  await home(asset.page).waitFor();

  // --- once signed in, three wrong PINs sign you out; the next guess is the server's to count
  await click(asset.page, pasteLink);
  await field(asset.page, 'Message link').fill(thirdLink);
  await asset.page.locator('.info', { hasText: 'or it has already been deleted' }).waitFor();
  for (const guess of ['482916', '482917']) {
    await field(asset.page, 'PIN').fill(guess);
    await click(asset.page, 'Open with Face ID');
    await asset.page.getByText('That is not your PIN.').waitFor();
    await field(asset.page, 'PIN').fill('');
  }
  await field(asset.page, 'PIN').fill('482918');
  await click(asset.page, 'Open with Face ID');
  await asset.page.getByText('Signed out after three wrong tries.').waitFor();
  await field(asset.page, 'PIN').fill(PIN.assetNew);
  await click(asset.page, 'Sign in with Face ID');
  await home(asset.page).waitFor();

  // --- someone else's face opens nothing, and the server is never asked
  // (last passkey step of the test: the emulated sensor stays refused afterwards)
  await click(asset.page, pasteLink);
  await field(asset.page, 'Message link').fill(thirdLink);
  await asset.page.locator('.info', { hasText: 'or it has already been deleted' }).waitFor();
  await field(asset.page, 'PIN').fill(PIN.assetNew);
  await asset.faceId(false);
  await click(asset.page, 'Open with Face ID');
  await asset.page.getByText('Face ID was cancelled or timed out').waitFor();
  await click(asset.page, 'Back');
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
  // signing out wipes the session
  await click(asset.page, 'Sign out');
  await asset.page.getByText('Signed out.').waitFor();
  assert.equal(await field(asset.page, 'PIN').inputValue(), '');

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

  // --- only ash-free, encrypted rows are left on the server
  assert.equal(backend._tables.drops.size, 5, 'only receipts remain (they go a day after deletion): the first message, the reply, the destroyed drop, and two messages read and deleted; the removed contact took theirs along');
  // the browser logs the refusals this test provokes on purpose: two wrong
  // logins on each of three phones, one burned package, one drop sealed for a
  // stale key, and three pasted links to messages that are already gone
  const expected = [/(chief|asset|handler) console error: .* 401 /, /asset console error: .* 4(03|04|09|10) /];
  const unexpected = problems.filter((p) => !expected.some((re) => re.test(p)));
  assert.deepEqual(unexpected, [], 'no console errors, CSP violations or failed requests');
  assert.equal(problems.length, 12);
  console.log('e2e: all checks passed');
} finally {
  await browser.close();
  server.close();
}

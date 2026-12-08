// D3Dr0p web app. One page, no storage: keys live in memory only and are
// wiped on lock, on idle and when the tab has been away too long.
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { ApiError, createClient } from '../core/client.js';
import {
  deriveIdentity, deriveIdentityFromPasskey, wipeIdentity, passphraseProblem, pinProblem, normalizePassphrase,
  normalizePin, normalizeCodename, parseEnvelope, utf8, MIN_PASSPHRASE, MIN_PIN, MAX_PIN, CODENAME_RE, MAX_MESSAGE_BYTES,
} from '../core/crypto.js';
import { OTHER_IOS_BROWSER, UNLOCK, createPasskey, forgetPasskey, passkeysAvailable, usePasskey } from './passkey.js';
import { Btn, CopyButton, Field, Logo, Notice, PasteButton, Rows, TextButton } from './kit.jsx';
import { explain, goneReason, suggestCodename, until, when } from './words.js';
import { Avatar } from './avatar.jsx';

const api = createClient();
const IDLE_LOCK_MS = 5 * 60 * 1000;
const AWAY_LOCK_MS = 2 * 60 * 1000;
const FORGET_IDLE_MS = 2 * 60 * 1000; // a typed but unused PIN or passphrase is cleared after this
const FORGET_AWAY_MS = 60 * 1000;
const BURN_WINDOW_MS = 10 * 60 * 1000;
const MAX_CHARS = 1000;
const PUBLIC_VIEWS = ['gate', 'enlist'];
/** "Face ID" on an iPhone; elsewhere "your passkey" reads badly after "switch to". */
const UNLOCK_A = UNLOCK === 'Face ID' ? UNLOCK : 'a passkey';
/** A private copy of an identity's keys, for one operation that must outlive a lock. */
const copyIdentity = (id) => ({ ...id, encPriv: id.encPriv.slice(), sigPriv: id.sigPriv.slice() });
const HOME_REFRESH_MS = 30 * 1000; // how often the home screen asks whether a message has arrived or been read
const FIND_FROM = 7; // with this many contacts, the home screen offers a search field
/** People can invite, AI agents cannot; the server says which. (A server from before it said so let the admin and organizers invite.) */
const recruits = (me) => me.can_invite ?? (me.role === 'admin' || me.role === 'handler');
/** "ada", "ada and ben", "ada, ben and cy". */
const listNames = (names) => (names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`);
const SafariNote = () => (OTHER_IOS_BROWSER
  ? <p class="info">{UNLOCK} sign-in works best in Safari. If it fails here, open this page in Safari.</p>
  : null);
/** What a PIN may look like, before anything is said about whether it is the right one. */
const PIN_SHAPE = new RegExp(`^[A-Za-z0-9]{${MIN_PIN},${MAX_PIN}}$`);
const PIN_HINT = `${MIN_PIN} to ${MAX_PIN} letters or digits. Capitals count. Don't reuse your phone's passcode.`;
const PIN_HINT_LETTER = `${MIN_PIN} to ${MAX_PIN} letters or digits, with at least one letter. Capitals count. Don't reuse your phone's passcode.`;
/** A refusal from the server or the network, as opposed to a PIN or passphrase that cannot be right. */
const refusal = (e) => e instanceof ApiError || e instanceof TypeError;
/**
 * Keys for a passkey account that is signing in. The server takes part in
 * making them and counts the try. Accounts set up before it did have keys
 * made from the passkey and a digits-only PIN alone; those still open, and
 * are asked to update (`legacy`).
 *
 * The old way is only ever tried for a passkey from that time (`checked` is
 * false) and a PIN of digits alone, and such a passkey is never again given
 * a PIN of digits alone. So nobody who tampers with the server's answers can
 * make this app sign anything with keys that the server took no part in.
 */
async function keysAtDoor(name, secret, pin, checked) {
  let made = null;
  try {
    made = await api.passkeyIdentity({ codename: name }, secret, pin);
  } catch (e) {
    if (!(e instanceof ApiError && e.code === 'too_many')) throw e;
    if (e.data?.known === true) throw e; // this account's own tries are used up for now
    // Otherwise it was a list shared with strangers that was full, which says
    // nothing about this account: the server does not know this passkey as its own.
  }
  // A passkey from before never gets a digits-only PIN from this app once it
  // has updated. If the server knows one all the same, the update was done
  // somewhere else, with the old PIN: ask for it again, with a new PIN.
  if (made?.known) return { identity: made.identity, ticket: made.ticket, legacy: false, update: !checked && /^\d+$/.test(normalizePin(pin)) };
  wipeIdentity(made?.identity);
  if (!checked && /^\d+$/.test(normalizePin(pin))) {
    return { identity: await deriveIdentityFromPasskey(name, secret, pin), ticket: made?.ticket ?? null, legacy: true, update: true };
  }
  // The server does not know this passkey as the account's own, and the old way of making keys does not apply: nothing to try.
  throw new ApiError(401, 'unauthorized', 'Unknown account or wrong credentials.');
}
/** The keys of a signed-in passkey account, made again from scratch (to open a message, to change the PIN). */
const keysAgain = async (session, secret, pin) => (session.passkey.legacy
  ? { identity: await deriveIdentityFromPasskey(session.identity.codename, secret, pin), ticket: null, tag: null }
  : api.passkeyIdentity({ codename: session.identity.codename }, secret, pin));
const sameKeys = (a, b) => a.sigPub.length === b.sigPub.length && a.sigPub.every((x, i) => x === b.sigPub[i]);
// Phones and tablets have a microphone key on their keyboard that types what
// is said. The app itself never asks for the microphone (the site forbids it).
const DICTATE = typeof matchMedia === 'function' && matchMedia('(pointer: coarse)').matches
  ? '. To dictate, tap the microphone on your keyboard.' : '';
const TTLS = [
  { label: '1 hour', seconds: 3600 },
  { label: '24 hours', seconds: 86400 },
  { label: '7 days', seconds: 604800 },
];

/** Run an async action with busy/error state. */
function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const run = useCallback(async (fn) => {
    setBusy(true);
    setError('');
    try { return await fn(); } catch (e) { setError(explain(e)); return undefined; } finally { setBusy(false); }
  }, []);
  return { busy, error, run, setError };
}

/**
 * Before sign-in there is no session to lock, but a PIN or passphrase may
 * already be sitting in a field. Clear it if the phone is left alone or the tab is put away.
 */
function useForgetful(clear) {
  useEffect(() => {
    let last = Date.now();
    let hiddenAt = 0;
    const poke = () => { last = Date.now(); };
    const check = () => { if (Date.now() - last > FORGET_IDLE_MS) { clear(); last = Date.now(); } };
    const onVisibility = () => {
      if (document.hidden) hiddenAt = Date.now();
      else if (hiddenAt && Date.now() - hiddenAt > FORGET_AWAY_MS) clear();
    };
    const timer = setInterval(check, 5000);
    const events = ['pointerdown', 'keydown', 'input'];
    events.forEach((ev) => addEventListener(ev, poke, { passive: true }));
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      clearInterval(timer);
      events.forEach((ev) => removeEventListener(ev, poke));
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, []);
}

/**
 * What the link that opened the app carried, if anything: an invitation code
 * or a whole encrypted message. Both ride after the "#", which browsers never send to a
 * server. The address bar is cleaned straight away.
 */
function readLink() {
  const join = location.hash.match(/^#join=([A-Za-z0-9_-]{16,128})$/);
  const pkg = location.hash.match(/^#(D3D1\.[0-9A-HJKMNP-TV-Z]{10}\.[A-Za-z0-9_-]{64,4000})$/);
  if (join || pkg) history.replaceState(null, '', location.pathname);
  return { invite: join ? join[1] : null, pkg: pkg ? pkg[1] : null };
}

/** The text that carries a message: a link back to this app with the encrypted message after the "#". */
const packageLink = (envelope) => `${location.origin}/#${envelope}`;

export function App() {
  // passkey: { credentialId } when the keys came from a passkey + PIN, null for a cover key
  const [session, setSession] = useState(null); // { identity, me, passkey }
  const [boot] = useState(readLink);
  const [view, setView] = useState(() => (boot.invite ? { name: 'enlist', invite: boot.invite } : { name: 'gate' }));
  // A package that arrived by link and has not been opened yet. Held in memory only.
  const [pending, setPending] = useState(boot.pkg);
  const pendingRef = useRef(pending);
  pendingRef.current = pending;
  const [flash, setFlash] = useState('');
  const sessionRef = useRef(null);
  const openDropRef = useRef(null); // id of a revealed, not yet burned drop
  sessionRef.current = session;

  const lock = useCallback((reason = '') => {
    const s = sessionRef.current;
    sessionRef.current = null; // anything still in flight sees the lock at once
    const dropId = openDropRef.current;
    openDropRef.current = null;
    // A message left open is burned on the way out; the keys are zeroed only
    // once that request has gone (it may need to be signed twice).
    const burned = s && dropId ? api.burnDrop(s.identity, dropId, { keepalive: true }).catch(() => {}) : Promise.resolve();
    burned.finally(() => wipeIdentity(s?.identity));
    setSession(null);
    setFlash(reason);
    setView({ name: 'gate' });
  }, []);

  // Auto-lock: idle too long, or the tab was in the background too long.
  // Wall-clock checks, so a device that slept through its timers still locks.
  useEffect(() => {
    if (!session) return undefined;
    let last = Date.now();
    let hiddenAt = 0;
    const poke = () => { last = Date.now(); };
    const check = () => { if (Date.now() - last > IDLE_LOCK_MS) lock('Signed out after 5 minutes without activity.'); };
    const onVisibility = () => {
      if (document.hidden) hiddenAt = Date.now();
      else if (hiddenAt && Date.now() - hiddenAt > AWAY_LOCK_MS) lock('Signed out because the app was in the background.');
      else check();
    };
    // Leaving the page (closing the tab, following a link) burns an open message.
    const onLeave = () => {
      const s = sessionRef.current;
      if (s && openDropRef.current) api.burnDrop(s.identity, openDropRef.current, { keepalive: true }).catch(() => {});
    };
    // A page restored from the browser's back/forward cache comes back with
    // its old screen intact: lock it instead of showing it again.
    const onShow = (e) => { if (e.persisted) lock('Signed out.'); else check(); };
    const timer = setInterval(check, 5000);
    const events = ['pointerdown', 'keydown', 'input'];
    events.forEach((ev) => addEventListener(ev, poke, { passive: true }));
    addEventListener('pageshow', onShow);
    addEventListener('focus', check);
    addEventListener('pagehide', onLeave);
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      clearInterval(timer);
      events.forEach((ev) => removeEventListener(ev, poke));
      removeEventListener('pageshow', onShow);
      removeEventListener('focus', check);
      removeEventListener('pagehide', onLeave);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [session, lock]);

  useEffect(() => { scrollTo(0, 0); }, [view.name]);

  // A link tapped while the app is already open in this tab.
  useEffect(() => {
    const onHash = () => {
      const link = readLink();
      if (link.pkg) {
        setPending(link.pkg);
        // Never pull an open message, a draft or a freshly sealed package off
        // the screen; the new package waits on the home screen instead.
        if (sessionRef.current) setView((v) => (['revealed', 'compose', 'sealed'].includes(v.name) ? v : { name: 'retrieve' }));
      } else if (link.invite && !sessionRef.current) {
        setView({ name: 'enlist', invite: link.invite });
      }
    };
    addEventListener('hashchange', onHash);
    return () => removeEventListener('hashchange', onHash);
  }, []);

  // Inside the safehouse a PIN or cover key is checked on the device, where
  // the station's guessing limit cannot see it: three wrong ones lock up, and
  // the next try happens at the door, where every guess is counted.
  const misses = useRef(0);
  const proofFailed = (message) => {
    misses.current += 1;
    if (misses.current >= 3) { misses.current = 0; lock('Signed out after three wrong tries. Sign in again.'); return null; }
    return new Error(message);
  };
  const proofPassed = () => { misses.current = 0; };
  const enter = (identity, me, next, passkey = null) => {
    misses.current = 0;
    setFlash('');
    setSession({ identity, me, passkey });
    // Signing in from a package link opens that package: the sign-in is the proof of identity.
    setView(next ?? (pendingRef.current ? { name: 'retrieve', auto: true } : { name: 'home' }));
  };
  const refreshMe = async () => {
    const identity = session.identity;
    const me = await api.whoami(identity);
    setSession((s) => (s && s.identity === identity ? { ...s, me } : s)); // never onto a later sign-in
    return me;
  };
  // True while the safehouse is open; with an identity, only while that same
  // sign-in is still the current one.
  const alive = (identity) => sessionRef.current !== null && (!identity || sessionRef.current.identity === identity);
  // Late callbacks from before a lock must not navigate anywhere.
  /** The station has accepted new keys for this operative: carry on with them. */
  const rekey = async (next, passkey, ticket) => {
    const now = sessionRef.current;
    if (!now) { wipeIdentity(next); return; } // locked meanwhile
    const old = now.identity;
    sessionRef.current = { ...now, identity: next, passkey }; // at once, so a lock from here on wipes the new keys
    setSession((s) => (s ? { ...s, identity: next, passkey } : s));
    wipeIdentity(old);
    try {
      const me = await api.whoami(next, { ticket });
      setSession((s) => (s && s.identity === next ? { ...s, me } : s));
    } catch { /* the next screen refreshes it */ }
  };
  const go = (name, extra = {}) => {
    if (!alive() && !PUBLIC_VIEWS.includes(name)) return;
    setView({ name, ...extra });
  };
  const scrubReveal = () => setView((v) => (v.name === 'revealed' ? { ...v, drop: { ...v.drop, plaintext: '' } } : v));
  const clearPending = () => setPending(null);
  /** A message has just been opened: it is no longer waiting, whatever the last answer from the server said. */
  const markRead = (from, sentAt) => setSession((s) => (s
    ? { ...s, me: { ...s.me, waiting: (s.me.waiting ?? []).filter((w) => !(w.from === from && w.sent_at === sentAt)) } }
    : s));
  const ctx = { session, go, lock, refreshMe, openDropRef, alive, scrubReveal, pending, clearPending, markRead, rekey, proofFailed, proofPassed };
  const shown = !session && !PUBLIC_VIEWS.includes(view.name) ? 'gate' : view.name; // never a blank or stale screen when locked

  let screen;
  switch (shown) {
    case 'enlist': screen = <Enlist key={view.invite ?? ''} invite={view.invite} onDone={enter} onBack={() => go('gate')} />; break;
    case 'home': screen = <Home {...ctx} />; break;
    case 'compose': screen = <Compose {...ctx} to={view.to} banner={view.banner} />; break;
    case 'sealed': screen = <Sealed {...ctx} drop={view.drop} />; break;
    case 'retrieve': screen = <Retrieve {...ctx} auto={view.auto} />; break;
    case 'revealed': screen = <Revealed {...ctx} drop={view.drop} />; break;
    case 'burned': screen = <Burned {...ctx} receipt={view.receipt} from={view.from} />; break;
    case 'recruit': screen = <Recruit {...ctx} />; break;
    case 'keys': screen = <Rekey {...ctx} />; break;
    default: screen = <Gate flash={flash} waiting={Boolean(pending)} onEnter={enter} onEnlist={() => go('enlist', { invite: '' })} />;
  }

  return (
    <div class="shell">
      {session && (
        <header class="bar">
          <button type="button" class="bar-home" onClick={() => view.name !== 'revealed' && go('home')} aria-label="Home">
            <Logo small />
          </button>
          <span class="bar-name"><Avatar name={session.me.codename} size={26} /><span>{session.me.codename}</span></span>
          <button type="button" class="btn btn-secondary btn-small" onClick={() => lock('Signed out.')}>Sign out</button>
        </header>
      )}
      <main class="stage" key={view.name}>{screen}</main>
      <footer class="foot">
        <span>A novelty app. Not for real secrets.</span>
        <a href="/agents">For AI agents</a>
      </footer>
    </div>
  );
}

// ---------------------------------------------------------------------------

/** The quiet way back to the home screen at the foot of a screen. */
const Back = ({ go, children = 'Back' }) => (
  <div class="links">
    <button type="button" class="link link-row" onClick={() => go('home')}>{children}</button>
  </div>
);

function Gate({ flash, waiting, onEnter, onEnlist }) {
  const [mode, setMode] = useState(passkeysAvailable() ? 'passkey' : 'passphrase');
  const [codename, setCodename] = useState('');
  const [key, setKey] = useState('');
  const [pin, setPin] = useState('');
  const { busy, error, run, setError } = useAction();
  useForgetful(() => { setKey(''); setPin(''); });

  // Passkey: the device hands over the username and a secret after Face ID;
  // the PIN turns that secret into the keys. Nothing else is typed.
  const unlock = () => run(async () => {
    const typed = normalizePin(pin);
    if (!PIN_SHAPE.test(typed)) throw new Error(`Enter your PIN (${MIN_PIN} to ${MAX_PIN} letters or digits).`);
    if (pinProblem(typed)) throw new Error('That cannot be your PIN: it is one this app never accepts. Check it and try again.');
    let found;
    try {
      found = await usePasskey();
    } catch (e) {
      // The phone's own sheet (QR code, security key...) is what appears when
      // it holds no D3Dr0p passkey: say so, and point at the way in.
      if (e.cancelled) {
        throw new Error('Sign-in did not finish. If this device has not been set up yet, tap “New here?” below. The QR code and security key options your device may offer will not work. Otherwise, try again.');
      }
      throw e;
    }
    const { codename: name, credentialId, secret, checked } = found;
    let keys = null;
    try {
      if (!name) throw new Error('That passkey does not belong to a D3Dr0p account.');
      keys = await keysAtDoor(name, secret, typed, checked);
      const me = await api.whoami(keys.identity, { ticket: keys.ticket });
      setPin('');
      onEnter(keys.identity, me, undefined, { credentialId, legacy: keys.legacy, update: keys.update, checked });
    } catch (e) {
      wipeIdentity(keys?.identity);
      if (e instanceof ApiError && e.code === 'unauthorized') {
        throw new Error(`Wrong PIN for ${name}. Try again. After 10 wrong tries, sign-in is blocked for 15 minutes.`);
      }
      throw e;
    } finally { secret.fill(0); }
  });

  const submit = () => run(async () => {
    const identity = await deriveIdentity(codename, key);
    try {
      const me = await api.whoami(identity);
      setKey('');
      onEnter(identity, me);
    } catch (e) { wipeIdentity(identity); throw e; }
  });

  const setUp = <button type="button" class="link link-row" onClick={onEnlist}>New here? Set up with your invitation</button>;
  return (
    <section class="screen">
      <div class="brand"><Logo /></div>
      <h1 class="title">{waiting ? 'You have a message' : 'Sign in'}</h1>
      {waiting && <p class="lede">Sign in to read it.</p>}
      {flash && <p class="info" role="status">{flash}</p>}
      <SafariNote />
      {mode === 'passkey' ? (
        <>
          <Field label="PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} onEnter={unlock} />
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!pin} onClick={unlock}>{`Sign in with ${UNLOCK}`}</Btn>
          <div class="links">
            {setUp}
            <button type="button" class="link link-row" onClick={() => { setMode('passphrase'); setError(''); }}>Sign in with a passphrase instead</button>
          </div>
        </>
      ) : (
        <>
          <Field label="Username" value={codename} onInput={setCodename} maxLength={24} onEnter={submit} />
          <Field label="Passphrase" value={key} onInput={setKey} masked maxLength={2000} onEnter={submit} action={<PasteButton onPaste={setKey} />} />
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!codename || !key} onClick={submit}>Sign in</Btn>
          <div class="links">
            {setUp}
            {passkeysAvailable() && (
              <button type="button" class="link link-row" onClick={() => { setMode('passkey'); setError(''); }}>{`Sign in with ${UNLOCK} instead`}</button>
            )}
          </div>
        </>
      )}
    </section>
  );
}

/** The invitation code out of whatever was typed or pasted: the bare code, or a whole text message with the link in it. */
const inviteFrom = (text) => (text.match(/#join=([A-Za-z0-9_-]{16,128})/)?.[1] ?? text.trim());

/** Two PIN fields and the rule they must satisfy; throws a readable error. */
function checkedPin(pin, again) {
  const problem = pinProblem(pin);
  if (problem) throw new Error(problem);
  if (normalizePin(pin) !== normalizePin(again)) throw new Error('The two PINs do not match.');
  return normalizePin(pin);
}

/**
 * Get the secret out of a passkey that was just created. Some devices hand it
 * over at creation; others want one more glance, and may insist that it
 * starts from a fresh tap. Returns null in that last case.
 */
async function freshSecret(made) {
  if (made.secret) {
    const secret = made.secret;
    made.secret = null; // used once; never kept
    return secret;
  }
  try { return (await usePasskey({ credentialId: made.credentialId })).secret; } catch { return null; }
}

const INVITE_CHECK_WAIT_MS = 6000; // how long the sign-up screen waits to hear whether an invitation is still good
const FORM_SETTLE_MS = 600; // a form that has just appeared ignores taps this long: the second tap of a double tap is not meant for it

function Enlist({ invite: initial, onDone, onBack }) {
  const [mode, setMode] = useState(passkeysAvailable() ? 'passkey' : 'passphrase');
  const [invite, setInvite] = useState(initial ?? '');
  // An invitation that arrived in the link needs no field, unless it is refused.
  const [askInvite, setAskInvite] = useState(!initial);
  const [codename, setCodename] = useState(suggestCodename);
  const [key, setKey] = useState('');
  const [again, setAgain] = useState('');
  const [pin, setPin] = useState('');
  const [pinAgain, setPinAgain] = useState('');
  const [confirm, setConfirm] = useState(false); // passkey exists, waiting for one more glance
  const made = useRef(null); // { codename, credentialId, secret }
  const { busy, error, run, setError } = useAction();
  useForgetful(() => { setKey(''); setAgain(''); setPin(''); setPinAgain(''); });
  const len = normalizePassphrase(key).length;
  // An invitation that came in the link is checked before anything is asked
  // for: a link that was used long ago (and that the browser still remembers)
  // says so at once instead of showing a form.
  const [link, setLink] = useState(initial ? { state: 'checking' } : { state: 'none' }); // checking | ready | unchecked | dead | none
  useEffect(() => {
    if (!initial) return undefined;
    let here = true;
    const settle = (next) => { if (here) { here = false; clearTimeout(slow); setLink(next); } };
    // (no answer at all is not a no: the form is shown and signing up will tell)
    const slow = setTimeout(() => settle({ state: 'unchecked' }), INVITE_CHECK_WAIT_MS);
    api.checkInvite(initial).then(
      (res) => settle({ state: 'ready', expires: Number.isFinite(Date.parse(res?.expires_at)) ? res.expires_at : null }),
      (e) => settle({ state: e instanceof ApiError && e.code === 'invalid_invite' ? 'dead' : 'unchecked' }),
    );
    return () => { here = false; clearTimeout(slow); };
  }, []);

  const checkedName = () => {
    const name = normalizeCodename(codename);
    if (!CODENAME_RE.test(name)) throw new Error('A username is 3 to 24 letters, digits, - or _, and starts with a letter or digit.');
    return name;
  };
  const refusedInvite = (e) => { if (e instanceof ApiError && e.code === 'invalid_invite') setAskInvite(true); };

  const withPasskey = () => run(async () => {
    const name = checkedName();
    const digits = checkedPin(pin, pinAgain);
    if (made.current && made.current.codename !== name) {
      // A passkey made for a username that was then changed is of no use,
      // unless the server may already have enrolled it (an answer was lost).
      if (!made.current.unsure) forgetPasskey(made.current.credentialId);
      made.current = null;
    }
    if (!made.current) made.current = { codename: name, ...(await createPasskey(name)) };
    const { credentialId } = made.current;
    const secret = await freshSecret(made.current);
    if (!secret) {
      setConfirm(true);
      throw new Error(`Almost done. Tap “Confirm with ${UNLOCK}” to finish.`);
    }
    let identity;
    let entered = false;
    try {
      const code = invite.trim();
      if (code.length < 16 || code.length > 128) {
        const bad = new ApiError(403, 'invalid_invite', 'That invitation is not valid, already used, or expired.');
        refusedInvite(bad);
        throw bad;
      }
      // The server takes its part in making the keys even now, before the
      // account exists: it answers for the invitation.
      const first = await api.passkeyIdentity({ codename: name, invite: code }, secret, digits);
      identity = first.identity;
      // Until the server says a clear no, this passkey may belong to an
      // enrolled account (an answer can be lost on the way back).
      made.current.unsure = true;
      try {
        await api.enroll(identity, { invite: code, tag: first.tag, epoch: first.epoch });
      } catch (e) {
        const refused = e instanceof ApiError && (e.code === 'invalid_invite' || e.code === 'codename_taken');
        if (!refused) throw e;
        refusedInvite(e);
        // Refused, but perhaps only because an earlier try did go through and
        // its answer was lost. Then the account exists, the server knows this
        // passkey as its own, and the same PIN signs in.
        let again;
        try { again = await api.passkeyIdentity({ codename: name }, secret, digits); } catch { throw e; }
        wipeIdentity(identity);
        identity = again.identity;
        if (!again.known) { made.current.unsure = false; throw e; } // a clear no
        try {
          await api.whoami(identity, { ticket: again.ticket });
        } catch (probe) {
          if (probe instanceof ApiError && probe.code === 'unauthorized') made.current.unsure = false; // a clear no, twice
          throw e;
        }
      }
      const me = await api.whoami(identity);
      setPin(''); setPinAgain('');
      made.current = null;
      entered = true;
      onDone(identity, me, { name: 'home' }, { credentialId, legacy: false, checked: true });
    } finally {
      secret.fill(0);
      if (!entered) wipeIdentity(identity);
    }
  });

  const withPassphrase = () => run(async () => {
    const name = checkedName();
    const problem = passphraseProblem(key);
    if (problem) throw new Error(problem);
    if (normalizePassphrase(key) !== normalizePassphrase(again)) throw new Error('The two passphrases do not match.');
    const identity = await deriveIdentity(name, key);
    try {
      await api.enroll(identity, { invite: invite.trim() });
      const me = await api.whoami(identity);
      setKey(''); setAgain('');
      onDone(identity, me, { name: 'home' });
    } catch (e) { wipeIdentity(identity); refusedInvite(e); throw e; }
  });

  const passkey = mode === 'passkey';
  if (link.state === 'checking') {
    return (
      <section class="screen">
        <div class="brand"><Logo /></div>
        <h1 class="title">Set up your account</h1>
        <p class="lede" role="status">Checking your invitation…</p>
        <div class="links">
          <button type="button" class="link link-row" onClick={onBack}>Back to sign in</button>
        </div>
      </section>
    );
  }
  if (link.state === 'dead') {
    return (
      <section class="screen">
        <div class="brand"><Logo /></div>
        <h1 class="title">This invitation can no longer be used</h1>
        <p class="lede">
          It was already used, was cancelled, or has expired. Nothing was created. If you already have an account, sign in.
          Otherwise ask the person who invited you for a new invitation.
        </p>
        <Btn onClick={onBack}>Sign in</Btn>
        <div class="links">
          <button type="button" class="link link-row" onClick={() => { setInvite(''); setAskInvite(true); setLink({ state: 'none' }); }}>
            I have a different invitation
          </button>
        </div>
      </section>
    );
  }
  return (
    <section class="screen">
      <div class="brand"><Logo /></div>
      <h1 class="title">Set up your account</h1>
      <p class="lede">
        {askInvite
          ? 'Paste the invitation link you were sent, then choose a username.'
          : link.state === 'ready'
            ? `Your invitation is ready${link.expires ? ` (it expires in ${until(link.expires)})` : ''}. Choose a username.`
            : 'Choose a username.'}
      </p>
      <SafariNote />
      {askInvite && (
        <Field
          label="Invitation"
          value={invite}
          onInput={(v) => setInvite(inviteFrom(v))}
          maxLength={300}
          mono
          action={<PasteButton onPaste={(t) => setInvite(inviteFrom(t))} />}
          hint={invite ? undefined : 'It arrives as a link in a text message. Tap that link, or paste it here.'}
        />
      )}
      <Field
        label="Username"
        value={codename}
        onInput={(v) => { setCodename(v); setError(''); setConfirm(false); }}
        maxLength={24}
        action={<button type="button" class="link" onClick={() => { setCodename(suggestCodename()); setConfirm(false); }}>Suggest another</button>}
        hint="The name your contact will see. Don't use your real name."
      />
      {passkey ? (
        <>
          <Field label="PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} hint={PIN_HINT} />
          <Field label="Repeat PIN" value={pinAgain} onInput={setPinAgain} masked maxLength={MAX_PIN + 4} onEnter={withPasskey} />
          <p class="hint">
            You will sign in with this PIN and {UNLOCK}. Nobody can reset it for you: if you forget the PIN or
            lose this device, you will need a new invitation.
          </p>
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!invite || !codename || !pin || !pinAgain} onClick={withPasskey}>
            {confirm ? `Confirm with ${UNLOCK}` : 'Create account'}
          </Btn>
        </>
      ) : (
        <>
          <Field
            label="Passphrase"
            value={key}
            onInput={setKey}
            masked
            maxLength={2000}
            action={<PasteButton onPaste={setKey} />}
            hint={`${len} of at least ${MIN_PASSPHRASE} characters`}
          />
          <div class={`meter ${len >= MIN_PASSPHRASE ? 'meter-ok' : ''}`} aria-hidden="true">
            <span style={{ width: `${Math.min(100, (len / MIN_PASSPHRASE) * 100)}%` }} />
          </div>
          <Field label="Repeat passphrase" value={again} onInput={setAgain} masked maxLength={2000} action={<PasteButton onPaste={setAgain} />} />
          <p class="hint">
            Use a long sentence only you would think of. Nobody can reset it for you: if you forget it, you will
            need a new invitation.
          </p>
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!invite || !codename || !key || !again} onClick={withPassphrase}>Create account</Btn>
        </>
      )}
      <div class="links">
        {passkey
          ? <button type="button" class="link link-row" onClick={() => { setMode('passphrase'); setError(''); }}>Use a passphrase instead</button>
          : passkeysAvailable() && <button type="button" class="link link-row" onClick={() => { setMode('passkey'); setError(''); }}>{`Use ${UNLOCK} and a PIN instead`}</button>}
        <button type="button" class="link link-row" onClick={onBack}>Back to sign in</button>
      </div>
    </section>
  );
}

/** What became of the last message sent to a contact, if that is still worth a line. */
function sentNote(d) {
  if (!d) return null;
  if (d.status === 'live') return 'Your last message: not read yet';
  if (d.opened_at) return `Your last message: read ${when(d.opened_at)}`;
  if (d.burn_method === 'keys_changed') return 'Your last message was deleted unread, because one of you changed PIN or phone. Send it again if it mattered.';
  if (d.burn_method === 'expired_unread') return 'Your last message was not read in time and deleted itself.';
  return null;
}

function Home({ session, go, lock, refreshMe, alive, pending }) {
  const { me } = session;
  const { error, run } = useAction();
  const [sent, setSent] = useState(null); // messages this account sent, newest first
  const [find, setFind] = useState('');
  useEffect(() => {
    const identity = session.identity;
    let loading = false;
    const load = async () => {
      if (loading || !alive(identity)) return; // one at a time: refreshes never pile up behind a slow one
      loading = true;
      try {
        await refreshMe();
        if (!alive(identity)) return; // signed out meanwhile: ask nothing more
        const list = (await api.receipts(identity)).sent;
        if (alive(identity)) setSent(list);
      } catch (e) {
        // The server no longer takes these keys: the PIN was changed on another
        // device, the account was removed, or sign-in is blocked for a while.
        // Asking again would only count as more wrong tries, so stop here.
        if (e instanceof ApiError && e.code === 'unauthorized' && alive(identity)) {
          lock('Signed out because the server did not accept this sign-in. If you changed your PIN on another device, use the new one. Otherwise wait a few minutes and sign in again.');
          return;
        }
        throw e;
      } finally { loading = false; }
    };
    run(load);
    // Keep the list current while it is on screen: a message may arrive, or one of yours may be read.
    const quiet = () => { if (!document.hidden) load().catch(() => {}); };
    const timer = setInterval(quiet, HOME_REFRESH_MS);
    document.addEventListener('visibilitychange', quiet);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', quiet);
    };
  }, []);
  const inviter = recruits(me);
  const has = me.contacts.length > 0;
  const only = me.contacts.length === 1 ? me.contacts[0] : null;

  // Messages waiting to be read, by sender. The server lists who and when; the
  // message itself is in the link that person sent by text.
  const fresh = (me.waiting ?? []).filter((w) => !w.opened);
  const newFrom = (name) => fresh.filter((w) => w.from === name);
  const senders = [...new Set(fresh.map((w) => w.from))];
  const lastSent = (name) => (sent ?? []).find((d) => d.to === name);
  const wanted = find.trim().toLowerCase();
  const shown = me.contacts
    .filter((c) => !wanted || c.codename.includes(wanted))
    .map((c) => ({ ...c, fresh: newFrom(c.codename) }))
    .sort((a, b) => (b.fresh.length > 0) - (a.fresh.length > 0)); // whoever has written to you comes first

  return (
    <section class="screen">
      <h1 class="title">{has ? 'Messages' : 'Welcome'}</h1>
      {!has && (
        <p class="lede">
          {inviter
            ? 'Invite the person you want to message. They get a link by text and are ready in about a minute.'
            : 'You have no contacts right now. Ask the person who invited you for a new invitation.'}
        </p>
      )}
      <Notice>{error}</Notice>
      {session.passkey?.update && (
        <div class="group">
          <p class="info">
            New: the server can now count every try at your PIN, so someone who gets hold of your phone gets only a few guesses.
            Turning it on takes a minute.
          </p>
          <Btn kind="secondary" onClick={() => go('keys')}>Update PIN protection</Btn>
        </div>
      )}
      {pending && <Btn onClick={() => go('retrieve')}>Open the message from your link</Btn>}
      {!pending && fresh.length === 1 && (
        <p class="info" role="status">
          <strong>{fresh[0].from}</strong> sent you a message {when(fresh[0].sent_at)}. To read it, tap the link they texted you.
        </p>
      )}
      {!pending && fresh.length > 1 && (
        <p class="info" role="status">
          You have {fresh.length} new messages, from <strong>{listNames(senders)}</strong>. To read one, tap the link that person texted you.
        </p>
      )}
      {only && (
        <>
          <div class="solo">
            <Avatar name={only.codename} size={52} />
            <div class="contact-who">
              <span class="contact-name">{only.codename}</span>
              {only.hint && <small>{only.hint}</small>}
              {only.kind === 'agent' && <small>AI agent</small>}
            </div>
          </div>
          <Btn kind={pending ? 'secondary' : 'primary'} onClick={() => go('compose', { to: only.codename })}>
            {`New message to ${only.codename}`}
          </Btn>
          {sentNote(lastSent(only.codename)) && <p class="hint">{sentNote(lastSent(only.codename))}</p>}
        </>
      )}
      {me.contacts.length > 1 && (
        <div class="group">
          <h2 class="section">Your contacts</h2>
          {me.contacts.length >= FIND_FROM && (
            <input
              class="input"
              type="search"
              aria-label="Find a contact"
              placeholder="Find a contact"
              value={find}
              onInput={(e) => setFind(e.currentTarget.value)}
              autocomplete="off"
              autocapitalize="none"
              spellcheck={false}
              maxLength={24}
            />
          )}
          <div class="contacts">
            {shown.map((c) => {
              const note = sentNote(lastSent(c.codename));
              return (
                <div class={`contact ${c.fresh.length ? 'contact-new' : ''}`} key={c.codename}>
                  <Avatar name={c.codename} size={42} />
                  <div class="contact-who">
                    <span class="contact-name">{c.codename}</span>
                    {c.hint && <small>{c.hint}</small>}
                    {c.kind === 'agent' && <small>AI agent</small>}
                    {c.fresh.length > 0 && (
                      <small class="contact-fresh">
                        {c.fresh.length === 1 ? `New message for you, sent ${when(c.fresh[0].sent_at)}` : `${c.fresh.length} new messages for you`}
                      </small>
                    )}
                    {note && <small>{note}</small>}
                  </div>
                  <button type="button" class="btn btn-secondary btn-small" aria-label={`New message to ${c.codename}`} onClick={() => go('compose', { to: c.codename })}>
                    New message
                  </button>
                </div>
              );
            })}
            {shown.length === 0 && <p class="hint contact-none">No contact with that name.</p>}
          </div>
        </div>
      )}
      {inviter && (has
        ? <Btn kind="secondary" onClick={() => go('recruit')}>Invite</Btn>
        : <Btn onClick={() => go('recruit')}>Invite someone</Btn>)}
      <div class="links">
        {has && <button type="button" class="link link-row" onClick={() => go('retrieve')}>Open a message by pasting its link</button>}
        {(session.passkey ? !session.passkey.update : passkeysAvailable()) && (
          <button type="button" class="link link-row" onClick={() => go('keys')}>
            {session.passkey ? 'Change PIN' : `Switch to ${UNLOCK_A} and a PIN`}
          </button>
        )}
      </div>
      {has && (
        <details class="codes">
          <summary>Security codes</summary>
          <p class="hint">
            To be sure nobody is in the middle, compare these with each contact in person or on a call. Both of
            you should see the same code next to each name.
          </p>
          <dl class="rows">
            <div class="row"><dt>You</dt><dd class="code code-mine">{me.fingerprint}</dd></div>
            {me.contacts.map((c) => (
              <div class="row" key={c.codename}><dt>{c.codename}</dt><dd class="code code-theirs">{c.fingerprint}</dd></div>
            ))}
          </dl>
        </details>
      )}
    </section>
  );
}

function Compose({ session, go, alive, refreshMe, to, banner }) {
  const contact = session.me.contacts.find((c) => c.codename === to);
  const [text, setText] = useState('');
  const [ttl, setTtl] = useState(86400);
  const { busy, error, run } = useAction();
  const tooLong = utf8(text).length > MAX_MESSAGE_BYTES; // accents, emoji and non-Latin scripts take several bytes each

  const seal = () => run(async () => {
    if (!text.trim()) throw new Error('Write a message first.');
    if (tooLong) throw new Error('That message is too long. Shorten it and try again.');
    const identity = session.identity;
    let drop;
    try {
      drop = await api.makeDrop(session.identity, {
        to: contact.codename, plaintext: text, ttlSeconds: ttl, contacts: session.me.contacts,
      });
    } catch (e) {
      // The contact changed keys since this list was fetched: fetch their new
      // key (and security code) so it can be checked before sending again.
      if (e instanceof ApiError && e.code === 'stale_contact') { try { await refreshMe(); } catch { /* keep the first error */ } }
      throw e;
    }
    if (!alive(identity)) return; // signed out (or someone else signed in) while encrypting
    setText('');
    go('sealed', { drop });
  });

  if (!contact) return <section class="screen"><Notice>That person is no longer one of your contacts.</Notice><Btn onClick={() => go('home')}>Back</Btn></section>;
  return (
    <section class="screen">
      <h1 class="title">New message</h1>
      <p class="lede">To {contact.codename}. It is deleted once they have read it.</p>
      {banner && <p class="info" role="status">{banner}</p>}
      <Field
        label="Your message"
        value={text}
        onInput={setText}
        multiline
        rows={7}
        prose
        maxLength={MAX_CHARS}
        hint={tooLong ? 'Too long. Shorten it a little.' : `${text.length} of ${MAX_CHARS} characters${DICTATE}`}
      />
      <div class="field">
        <div class="field-head"><span class="label">Delete if unread after</span></div>
        <div class="chips" role="radiogroup" aria-label="Delete if unread after">
          {TTLS.map((t) => (
            <button type="button" role="radio" aria-checked={ttl === t.seconds} class={`chip ${ttl === t.seconds ? 'chip-on' : ''}`} key={t.seconds} onClick={() => setTtl(t.seconds)}>
              {t.label}
            </button>
          ))}
        </div>
      </div>
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!text.trim() || tooLong} onClick={seal}>Encrypt message</Btn>
      <Back go={go}>Cancel</Back>
    </section>
  );
}

function Sealed({ session, go, drop }) {
  const canShare = typeof navigator.share === 'function';
  const link = packageLink(drop.envelope);
  // A line to go with the link, so that in a thread full of links it is plain
  // which is which. It says who and when, never what.
  const [stamp] = useState(() => new Date().toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }));
  const text = `You have a new drop from ${session.identity.codename} on ${stamp}:\n${link}`;
  return (
    <section class="screen">
      <h1 class="title">Ready to send</h1>
      <p class="lede">Text this to {drop.to}. Only they can open the link, and the message is deleted once they have read it.</p>
      <TextButton text={text}>Send by text</TextButton>
      <div class="split">
        <CopyButton text={text} kind="secondary">Copy</CopyButton>
        {canShare && (
          <Btn kind="secondary" onClick={() => navigator.share({ text }).catch(() => {})}>Share…</Btn>
        )}
      </div>
      <pre class="linkbox" aria-label="What will be sent: a line saying who it is from, and the encrypted message link">{text}</pre>
      <p class="hint">
        What you wrote is no longer on this device. If the message is not read within {until(drop.expiresAt)}, it
        deletes itself. The Messages screen shows when it is read.
      </p>
      <Btn kind="secondary" onClick={() => go('home')}>Done</Btn>
    </section>
  );
}

function Retrieve({ session, go, openDropRef, alive, pending, clearPending, markRead, auto, proofFailed, proofPassed }) {
  const [pkg, setPkg] = useState(pending ?? '');
  const [key, setKey] = useState('');
  const [seen, setSeen] = useState(null); // { from, sentAt } once the server has said who the link is from, or { gone } if it is no longer there
  const { busy, error, run } = useAction();

  // Ask who the link is from and when it was sent. This opens nothing and
  // starts no timer; the sender is proven only when the message is opened.
  useEffect(() => {
    setSeen(null);
    const text = pkg.trim();
    if (auto || !text) return undefined; // signing in from a link opens it at once
    try { parseEnvelope(text); } catch { return undefined; }
    const identity = session.identity;
    let current = true;
    const timer = setTimeout(() => {
      if (!alive(identity)) return;
      api.peekDrop(identity, text).then(
        (s) => { if (current && alive(identity)) setSeen(s); },
        (e) => { if (current && e instanceof ApiError && e.code === 'not_found') setSeen({ gone: explain(e) }); }, // say so before a PIN is asked for
      );
    }, 300);
    return () => { current = false; clearTimeout(timer); };
  }, [pkg]);

  /** Fetch the key fragment (the delete timer starts here), decrypt, show. `signer` holds the keys to use. */
  const open = async (signer, text, ticket) => {
    const identity = session.identity;
    let drop;
    try {
      drop = await api.revealDrop(signer, text, { contacts: session.me.contacts, ticket });
    } catch (e) {
      // A message that is gone for good should not keep being offered, and a
      // link that is damaged or cut short must be replaceable: either way the
      // link field comes back. Only a network failure keeps the link waiting.
      if (e instanceof ApiError ? (e.code === 'burned' || e.code === 'not_found') : !(e instanceof TypeError)) clearPending();
      throw e;
    }
    if (!alive(identity)) {
      // Signed out while the message was being opened: delete it rather than show it.
      await api.burnDrop(signer, drop.dropId).catch(() => {});
      return;
    }
    openDropRef.current = drop.dropId;
    clearPending();
    markRead(drop.from, drop.sentAt);
    setPkg(''); setKey('');
    go('revealed', { drop });
  };

  // Once signed in, every message still asks for proof again: the passphrase,
  // or the PIN and a glance. An open session on its own reads nothing.
  const reveal = () => run(async () => {
    try { parseEnvelope(pkg); } catch (e) { clearPending(); throw e; } // fail early, before the delete timer can start
    let proof = null;
    let ticket = null;
    if (session.passkey) {
      // PIN and a glance, exactly as at sign-in: the keys are made again
      // from scratch (the server takes its part and counts the try) and must
      // come out the same.
      const { secret } = await usePasskey({ credentialId: session.passkey.credentialId });
      try {
        ({ identity: proof, ticket } = await keysAgain(session, secret, key));
      } catch (e) {
        if (refusal(e)) throw e; // out of tries, or no connection: not a wrong PIN
        /* otherwise: not a possible PIN */
      } finally { secret.fill(0); }
    } else {
      try { proof = await deriveIdentity(session.identity.codename, key); } catch { /* not a possible passphrase */ }
    }
    try {
      if (!alive(session.identity)) return; // signed out while proving: the message stays unopened
      if (!proof || !sameKeys(proof, session.identity)) {
        const refusal = proofFailed(session.passkey ? 'That is not your PIN.' : 'That is not your passphrase.');
        if (refusal) throw refusal;
        return; // third miss: signed out
      }
      proofPassed();
      await open(proof, pkg, ticket);
    } finally { wipeIdentity(proof); }
  });

  // Arrived by tapping a message link and just signed in for it: that
  // sign-in was the proof, so the message opens without asking again.
  useEffect(() => {
    if (!auto || !pending) return;
    run(async () => {
      try { parseEnvelope(pending); } catch (e) { clearPending(); throw e; }
      // Its own copy of the keys, so a sign-out that lands mid-open can still delete the message.
      const proof = copyIdentity(session.identity);
      try { await open(proof, pending); } finally { wipeIdentity(proof); }
    });
  }, []);
  // A link tapped while this screen is already showing fills the field.
  useEffect(() => { if (pending) setPkg(pending); }, [pending]);

  if (auto && pending && !error) {
    return <section class="screen"><h1 class="title">Opening your message…</h1></section>;
  }
  const secretName = session.passkey ? 'PIN' : 'passphrase';
  return (
    <section class="screen">
      <h1 class="title">Open a message</h1>
      <p class="lede">
        {pending
          ? `Enter your ${secretName} to open the message from your link.`
          : `Paste the link you were sent, then enter your ${secretName}.`}
      </p>
      {!pending && (
        <Field label="Message link" value={pkg} onInput={setPkg} multiline rows={4} mono maxLength={8000} action={<PasteButton onPaste={setPkg} />} />
      )}
      {seen?.gone && !error && <p class="info" role="status">{seen.gone}</p>}
      {seen?.from && session.me.contacts.some((c) => c.codename === seen.from) && (
        <p class="from" role="status">
          <Avatar name={seen.from} size={40} />
          <span>
            From <strong>{seen.from}</strong>
            <small>Sent {when(seen.sentAt)}</small>
          </span>
        </p>
      )}
      {session.passkey
        ? <Field label="PIN" value={key} onInput={setKey} masked maxLength={MAX_PIN + 4} onEnter={reveal} />
        : <Field label="Passphrase" value={key} onInput={setKey} masked maxLength={2000} onEnter={reveal} action={<PasteButton onPaste={setKey} />} />}
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!pkg.trim() || !key} onClick={reveal}>
        {session.passkey ? `Open with ${UNLOCK}` : 'Open message'}
      </Btn>
      <div class="links">
        {pending && <button type="button" class="link link-row" onClick={() => { clearPending(); setPkg(''); }}>Paste a different link</button>}
        <button type="button" class="link link-row" onClick={() => go('home')}>Back</button>
      </div>
    </section>
  );
}

function Revealed({ session, go, alive, drop, openDropRef, scrubReveal }) {
  // The countdown follows the server's deadline, not a local guess.
  const deadline = Date.parse(drop.burnDeadline);
  const [left, setLeft] = useState(() => deadline - api.serverNow());
  const [burning, setBurning] = useState(false);
  const { error, run } = useAction();
  const started = useRef(false);
  const lastTry = useRef(0);

  const burn = (thenReply) => {
    if (started.current) return;
    started.current = true;
    lastTry.current = Date.now();
    setBurning(true);
    run(async () => {
      const [receipt] = await Promise.all([
        api.burnDrop(session.identity, drop.dropId),
        new Promise((r) => setTimeout(r, 450)), // let the words fade out
      ]);
      if (!alive(session.identity)) return; // signed out meanwhile; that already cleared the screen
      openDropRef.current = null;
      if (thenReply) {
        go('compose', { to: drop.from, banner: 'The message you just read has been deleted.' });
      } else {
        go('burned', { receipt, from: drop.from });
      }
    }).then(() => { started.current = false; setBurning(false); });
  };

  useEffect(() => {
    const timer = setInterval(() => {
      const ms = deadline - api.serverNow();
      setLeft(ms);
      if (ms <= 0) {
        scrubReveal(); // the words leave the screen at zero, whatever the network is doing
        if (Date.now() - lastTry.current > 5000) burn(false); // and keep trying until the server confirms
      }
    }, 500);
    return () => clearInterval(timer);
  }, []);

  const secs = Math.max(0, Math.ceil(left / 1000));
  const canReply = session.me.contacts.some((c) => c.codename === drop.from);
  return (
    <section class="screen">
      <h1 class="from">
        <Avatar name={drop.from} size={44} />
        <span>
          From <strong>{drop.from}</strong>
          {drop.sentAt && <small>Sent {when(drop.sentAt)}</small>}
        </span>
      </h1>
      <div class={`letter ${burning ? 'letter-going' : ''}`}>
        <p class="message">{drop.plaintext}</p>
      </div>
      <div class="timer" role="timer" aria-label="Time until this message deletes itself">
        <span class="timer-bar"><span style={{ width: `${Math.max(0, Math.min(100, (left / BURN_WINDOW_MS) * 100))}%` }} /></span>
        <span class="timer-text">Deletes itself in {Math.floor(secs / 60)}:{String(secs % 60).padStart(2, '0')}</span>
      </div>
      <Notice>{error}</Notice>
      <div class="split">
        {canReply && <Btn busy={burning} onClick={() => burn(true)}>Reply</Btn>}
        <Btn kind="secondary" busy={burning} onClick={() => burn(false)}>Delete</Btn>
      </div>
      <p class="hint">{canReply ? 'Either button deletes this message for good.' : 'This deletes the message for good.'}</p>
    </section>
  );
}

function Burned({ session, go, receipt, from }) {
  const canReply = session.me.contacts.some((c) => c.codename === from);
  return (
    <section class="screen">
      <h1 class="title">Message deleted</h1>
      <p class="lede">
        Nobody can open it again. The link in your texts no longer works, so you can delete that text too.
      </p>
      <Rows items={[
        ['Read', when(receipt.opened_at)],
        ['Deleted', when(receipt.burned_at)],
      ]} />
      <p class="hint">{from} can see that you read it.</p>
      {canReply && <Btn onClick={() => go('compose', { to: from })}>{`Reply to ${from}`}</Btn>}
      <Btn kind="secondary" onClick={() => go('home')}>Done</Btn>
    </section>
  );
}

// The list of sent messages is hidden for now (the owner asked, 2026-12-08): the
// Messages screen says when the last message to each contact was read, and a
// list would be one more trace of who wrote to whom. Nothing leads here.
const SENT_STATE = { live: 'Not read yet', retrieved: 'Read', burned: 'Deleted' };

function Ledger({ session, go }) {
  const [data, setData] = useState(null);
  const { busy, error, run } = useAction();
  const load = () => run(async () => setData(await api.receipts(session.identity)));
  useEffect(() => { load(); }, []);
  const act = (fn) => run(async () => { await fn(); setData(await api.receipts(session.identity)); });
  const none = data && data.sent.length === 0;

  return (
    <section class="screen">
      <div class="sent-head">
        <h1 class="title">Sent messages</h1>
        <button type="button" class="link" onClick={load}>Refresh</button>
      </div>
      <p class="lede">
        {none
          ? 'Nothing here. A message you send is listed until a day after it is deleted.'
          : 'See when a message is read, or delete it before it is.'}
      </p>
      <Notice>{error}</Notice>
      {!data && busy && <p class="hint">Loading…</p>}
      {data && !none && (
        <div class="sent">
          {data.sent.map((d) => (
            <article class="sent-item" key={d.drop_id}>
              <div class="sent-head">
                <span class="sent-to">To {d.to}</span>
                <span class={`state state-${d.status}`}>{SENT_STATE[d.status] ?? d.status}</span>
              </div>
              <Rows items={[
                ['Sent', when(d.created_at)],
                d.opened_at && ['Read', when(d.opened_at)],
                d.status === 'live' && ['Deletes itself if unread in', until(d.expires_at)],
                d.status === 'retrieved' && ['Deletes itself in', until(d.burn_deadline)],
                d.burned_at && ['Deleted', when(d.burned_at)],
                d.burned_at && ['Why', goneReason(d.burn_method, true)],
              ]} />
              {d.status === 'burned'
                ? <Btn kind="secondary" onClick={() => act(() => api.shredReceipt(session.identity, d.drop_id))}>Remove from this list</Btn>
                : <Btn kind="danger" onClick={() => act(() => api.recallDrop(session.identity, d.drop_id))}>Delete this message</Btn>}
            </article>
          ))}
        </div>
      )}
      <Back go={go} />
    </section>
  );
}

const INVITE_KINDS = {
  person: ['Human contact', 'The two of you can securely message each other. They get three free invitations of their own.'],
  agent: ['AI agent', 'A program you can message. Whoever runs it sets it up.'],
  handler: ['Organizer', 'Gets an account of their own and can invite up to three people. You cannot message them or see who they invite.'],
};

function Recruit({ session, go, refreshMe, alive }) {
  const { me } = session;
  const admin = me.role === 'admin';
  const [retiring, setRetiring] = useState('');
  const [what, setWhat] = useState('person'); // person | agent | handler
  const [label, setLabel] = useState('');
  const [fresh, setFresh] = useState(null);
  const [pending, setPending] = useState([]);
  const [removed, setRemoved] = useState('');
  const { busy, error, run } = useAction();
  const reload = async () => {
    setPending((await api.listInvites(session.identity)).invites);
    await refreshMe(); // someone may have joined, or a place may have opened up
  };
  useEffect(() => { run(reload); }, []);

  const formBack = useRef(0); // when "Create another invitation" last brought the form back
  const making = useRef(false);
  const settled = () => Date.now() - formBack.current >= FORM_SETTLE_MS;
  const forge = () => (making.current || !settled()) ? undefined : run(async () => {
    making.current = true;
    try {
      setFresh(await api.createInvite(session.identity, what === 'handler' ? { grant: 'handler', label } : { kind: what === 'agent' ? 'agent' : 'human', label }));
    } finally { making.current = false; }
    setLabel('');
    await reload();
  });
  const retire = (codename) => (retiring === codename
    ? run(async () => {
      setRemoved('');
      const identity = session.identity;
      // A large group goes in several requests; keep going until the server says it is done.
      let res;
      let runs = 0;
      while (!res) {
        try {
          res = await api.retireOperative(identity, codename);
        } catch (e) {
          // (once it is under way, "no such contact" means another request finished the job)
          if (runs > 0 && e instanceof ApiError && e.code === 'no_such_contact') { res = { also: 0 }; break; }
          if (!(e instanceof ApiError && e.code === 'more_to_remove') || ++runs >= 12) throw e;
          if (!alive(identity)) return;
        }
      }
      if (!alive(identity)) return;
      setRetiring('');
      setRemoved(runs > 0
        ? `${codename} was removed, and so was everyone they invited.`
        : res.also > 0
          ? `${codename} was removed, and so ${res.also === 1 ? 'was the one person' : `were the ${res.also} people`} they invited.`
          : `${codename} was removed.`);
      await refreshMe();
    })
    : (setRemoved(''), setRetiring(codename)));
  const mine = me.contacts.filter((c) => c.invited_by_me ?? true);
  const link = fresh && `${location.origin}/#join=${fresh.code}`;
  const agentSetup = fresh && [
    `curl -fsSO ${location.origin}/agent/d3dr0p.mjs`,
    `export D3DR0P_URL=${location.origin}`,
    'export D3DR0P_CODENAME=<choose-a-username>',
    "export D3DR0P_PASSPHRASE='<40+ characters, kept secret>'",
    `node d3dr0p.mjs enroll --invite ${fresh.code}`,
  ].join('\n');
  const kinds = ['person', 'agent', ...(admin ? ['handler'] : [])];
  const left = me.circle ? me.circle.max - me.circle.used : null;

  return (
    <section class="screen">
      <h1 class="title">Invite</h1>
      <p class="lede">An invitation is a link that works once and expires after 24 hours.</p>
      {/* once an invitation is made, the form steps aside: one tap makes one invitation */}
      {!fresh && (
      <div class="choices" role="radiogroup" aria-label="Who the invitation is for">
        {kinds.map((k) => (
          <button type="button" role="radio" aria-checked={what === k} class={`choice ${what === k ? 'choice-on' : ''}`} key={k} onClick={() => { if (settled()) setWhat(k); }}>
            <strong>{INVITE_KINDS[k][0]}</strong>
            <span>{INVITE_KINDS[k][1]}</span>
          </button>
        ))}
      </div>
      )}
      {!fresh && left !== null && (
        <p class="hint">
          {left > 0
            ? `You can invite ${left} more ${left === 1 ? 'person' : 'people'} (${me.circle.max} in total). An invitation that expires or is cancelled gives its place back.`
            : `You have invited ${me.circle.max} people, which is the limit. Remove someone you invited or cancel an invitation first.`}
        </p>
      )}
      {!fresh && (
        <Field
          label="Who is this for? (optional)"
          value={label}
          onInput={setLabel}
          maxLength={40}
          hint="A hint for you alone, shown next to their username once they join, so you remember who is who. Don't use real names."
        />
      )}
      <Notice>{error}</Notice>
      {!fresh && <Btn busy={busy} disabled={left === 0} onClick={forge}>Create invitation</Btn>}
      {fresh && fresh.kind === 'human' && (
        <div class="group fresh">
          <p class="info" role="status">Invitation created. Text this link to them now: it is shown only once.</p>
          <TextButton text={link}>Send by text</TextButton>
          <CopyButton text={link} kind="secondary">Copy link</CopyButton>
          <pre class="linkbox">{link}</pre>
        </div>
      )}
      {fresh && fresh.kind === 'agent' && (
        <div class="group fresh">
          <p class="info" role="status">Invitation created. Give these commands to whoever runs the agent: they are shown only once. The “For AI agents” page explains the rest.</p>
          <pre class="linkbox linkbox-tall">{agentSetup}</pre>
          <CopyButton text={agentSetup}>Copy commands</CopyButton>
        </div>
      )}
      {fresh && (
        <div class="group">
          {left !== null && (
            <p class="hint">
              {left > 0
                ? `You can invite ${left} more ${left === 1 ? 'person' : 'people'}.`
                : `That was your last invitation (${me.circle.max} in total).`}
            </p>
          )}
          {left !== 0 && <Btn kind="secondary" onClick={() => { formBack.current = Date.now(); setFresh(null); }}>Create another invitation</Btn>}
        </div>
      )}
      {pending.length > 0 && (
        <div class="group">
          <h2 class="section">Open invitations</h2>
          <div class="people">
            {pending.map((i) => (
              <div class="person" key={i.id}>
                <span>{i.grant === 'handler' ? 'Organizer' : i.kind === 'agent' ? 'AI agent' : 'Human contact'}{i.label ? `: ${i.label}` : ''}<small>expires in {until(i.expires_at)}</small></span>
                <button type="button" class="link" onClick={() => run(async () => { await api.revokeInvite(session.identity, i.id); await reload(); })}>Cancel</button>
              </div>
            ))}
          </div>
        </div>
      )}
      {removed && <p class="info" role="status">{removed}</p>}
      {mine.length > 0 && (
        <div class="group">
          <h2 class="section">People you invited</h2>
          <div class="people">
            {mine.map((c) => (
              <div class="person" key={c.codename}>
                <span class="person-who">
                  <Avatar name={c.codename} size={34} />
                  <span>{c.codename}{c.hint && <small>{c.hint}</small>}{c.kind === 'agent' && <small>AI agent</small>}</span>
                </span>
                <button type="button" class="link link-danger" onClick={() => retire(c.codename)}>
                  {retiring === c.codename ? 'Tap again to remove' : 'Remove'}
                </button>
              </div>
            ))}
          </div>
          <p class="hint">
            Removing someone deletes their account, any unread messages between you, and everyone they invited.
            Do this if their phone is lost, then send them a new invitation.
          </p>
        </div>
      )}
      {admin && (me.members ?? []).length > 0 && (
        <div class="group">
          <h2 class="section">Organizers</h2>
          <div class="people">
            {me.members.map((m) => (
              <div class="person" key={m.codename}>
                <span class="person-who">
                  <Avatar name={m.codename} size={34} />
                  <span>{m.codename}{m.hint && <small>{m.hint}</small>}</span>
                </span>
                <button type="button" class="link link-danger" onClick={() => retire(m.codename)}>
                  {retiring === m.codename ? 'Tap again to remove' : 'Remove'}
                </button>
              </div>
            ))}
          </div>
          <p class="hint">Removing an organizer also removes everyone they invited.</p>
        </div>
      )}
      <Back go={go} />
    </section>
  );
}

/**
 * Change what this account's keys are made from: move a passphrase account
 * onto a passkey and PIN, or give a passkey account a new PIN. Either way the
 * keys themselves change, so the server deletes every unread message.
 */
function Rekey({ session, go, rekey, alive, proofFailed, proofPassed }) {
  // fixed when the screen opens: after a switch-over the session has a passkey too
  const [changing] = useState(() => Boolean(session.passkey));
  // an account from before the server checked PINs: this screen moves it over
  const [legacy] = useState(() => Boolean(session.passkey?.update));
  // A passkey from that time keeps its old digits-only PIN guessable by
  // whoever holds the phone and the old security code, so the new PIN must
  // differ; and it must have a letter, because the old way of making keys is
  // only ever tried with digits (see keysAtDoor).
  const [needsLetter] = useState(() => Boolean(session.passkey && !session.passkey.checked));
  const [current, setCurrent] = useState(''); // the passphrase or PIN in force now
  const [pin, setPin] = useState('');
  const [again, setAgain] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [done, setDone] = useState(null); // { destroyed }
  const made = useRef(null); // { credentialId, secret }
  const { busy, error, run } = useAction();
  useForgetful(() => { setCurrent(''); setPin(''); setAgain(''); });

  const submit = () => run(async () => {
    const digits = checkedPin(pin, again);
    const identity = session.identity;
    const name = identity.codename;
    if (needsLetter && !/[A-Za-z]/.test(digits)) throw new Error('Your new PIN needs at least one letter.');
    if (changing) {
      const old = normalizePin(current);
      if (old === digits) throw new Error('That is the PIN you already have.');
      // (the old PIN with a letter added is a short step from the old PIN)
      if (old.length >= MIN_PIN && (digits.includes(old) || digits.replace(/[A-Za-z]/g, '') === old)) {
        throw new Error('That is too close to your current PIN. Choose a different one.');
      }
    }
    // The passkey step comes first: the phone only shows its prompt straight after a tap.
    let credentialId;
    let secret;
    let checked = true; // a passkey made now
    if (changing) {
      ({ credentialId, checked } = session.passkey);
      ({ secret } = await usePasskey({ credentialId }));
    } else {
      if (!made.current) made.current = await createPasskey(name);
      ({ credentialId } = made.current);
      secret = await freshSecret(made.current);
      if (!secret) {
        setConfirm(true);
        throw new Error(`Almost done. Tap “Confirm with ${UNLOCK}” to finish.`);
      }
    }
    let prover = null;
    let proverTicket = null;
    let next;
    let adopted = false;
    try {
      // Being signed in is not enough to change the keys: the keys in force
      // are made again from what the person knows, and must come out the same.
      try {
        if (changing) ({ identity: prover, ticket: proverTicket } = await keysAgain(session, secret, current));
        else prover = await deriveIdentity(name, current);
      } catch (e) {
        if (refusal(e)) throw e; // out of tries, or no connection: not a wrong PIN
        /* otherwise: not a possible PIN or passphrase */
      }
      if (!alive(identity)) return; // signed out meanwhile: nothing was changed
      if (!prover || !sameKeys(prover, identity)) {
        const refusal = proofFailed(changing ? 'That is not your current PIN.' : 'That is not your passphrase.');
        if (refusal) throw refusal;
        return; // third miss: signed out
      }
      proofPassed();
      // The new keys are always the server-checked kind. Asked for with the
      // keys in force, so nobody else can get in the way.
      const fresh = await api.passkeyIdentity({ as: prover, ticket: proverTicket }, secret, digits);
      next = fresh.identity;
      if (!alive(identity)) return;
      let res;
      try {
        res = await api.rotateKeys(prover, next, { tag: fresh.tag, epoch: fresh.epoch });
      } catch (e) {
        // If the answer was lost on the way back, the server may already have
        // the new keys (the old ones then stop working). Ask with the new ones.
        if (e instanceof ApiError && e.code !== 'unauthorized') throw e;
        try { await api.whoami(next, { ticket: fresh.ticket }); } catch { throw e; }
        res = { destroyed: 0 };
      }
      adopted = true;
      made.current = null;
      await rekey(next, { credentialId, legacy: false, checked: Boolean(checked) }, fresh.ticket);
      setCurrent(''); setPin(''); setAgain('');
      setDone(res);
    } finally {
      secret.fill(0);
      wipeIdentity(prover);
      if (!adopted) wipeIdentity(next);
    }
  });

  if (done) {
    return (
      <section class="screen">
        <h1 class="title">{legacy ? 'PIN protection updated' : changing ? 'PIN changed' : 'Sign-in changed'}</h1>
        <p class="lede">
          {legacy
            ? 'From now on the server counts every try at your PIN, so someone who gets hold of your phone gets only a few guesses. Your old PIN no longer works.'
            : changing ? 'Your old PIN no longer works.' : `Your passphrase no longer works. From now on you sign in with your PIN and ${UNLOCK}.`}
          {' '}Your security code has changed too: tell your contact, so they can compare it again.
          {done.destroyed > 0 && ` ${done.destroyed === 1 ? 'One unread message was' : `${done.destroyed} unread messages were`} deleted. Send again if it mattered.`}
        </p>
        <Btn onClick={() => go('home')}>Done</Btn>
      </section>
    );
  }
  return (
    <section class="screen">
      <h1 class="title">{legacy ? 'Update PIN protection' : changing ? 'Change PIN' : `Switch to ${UNLOCK_A} and a PIN`}</h1>
      <p class="lede">
        {legacy
          ? 'Choose a new PIN with at least one letter. Unread messages to or from you will be deleted.'
          : changing ? 'Unread messages to or from you will be deleted.' : 'Same username and contacts. Unread messages to or from you will be deleted.'}
      </p>
      {changing
        ? <Field label="Current PIN" value={current} onInput={setCurrent} masked maxLength={MAX_PIN + 4} />
        : <Field label="Current passphrase" value={current} onInput={setCurrent} masked maxLength={2000} action={<PasteButton onPaste={setCurrent} />} />}
      <Field label="New PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} hint={needsLetter ? PIN_HINT_LETTER : PIN_HINT} />
      <Field label="Repeat new PIN" value={again} onInput={setAgain} masked maxLength={MAX_PIN + 4} onEnter={submit} />
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!current || !pin || !again} onClick={submit}>
        {confirm ? `Confirm with ${UNLOCK}` : legacy ? 'Update' : changing ? 'Change PIN' : 'Switch'}
      </Btn>
      <Back go={go} />
    </section>
  );
}

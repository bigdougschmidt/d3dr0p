// D3Dr0p web app. One page, no storage: keys live in memory only and are
// wiped on lock, on idle and when the tab has been away too long.
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { ApiError, createClient } from '../core/client.js';
import {
  deriveIdentity, copyIdentity, wipeIdentity, passphraseProblem, pinProblem, normalizePassphrase,
  normalizePin, normalizeCodename, utf8, MIN_PASSPHRASE, MIN_PIN, MAX_PIN, CODENAME_RE, MAX_MESSAGE_BYTES,
} from '../core/crypto.js';
import { OTHER_IOS_BROWSER, UNLOCK, createPasskey, forgetPasskey, passkeysAvailable, usePasskey } from './passkey.js';
import { Btn, CopyButton, Field, Logo, Notice, PasteButton, Rows, TextButton } from './kit.jsx';
import { explain, goneReason, suggestCodename, until, when } from './words.js';
import { recoveryCode, secretFromCode } from './recovery.js';
import { Avatar } from './avatar.jsx';

const api = createClient();
const IDLE_LOCK_MS = 5 * 60 * 1000;
const AWAY_LOCK_MS = 2 * 60 * 1000;
const FORGET_IDLE_MS = 2 * 60 * 1000; // a typed but unused PIN or passphrase is cleared after this
const FORGET_AWAY_MS = 60 * 1000;
const BURN_WINDOW_MS = 10 * 60 * 1000;
const SENT_SCREEN_MS = 60 * 1000; // how long the "Message sent" confirmation stays before going back
const MAX_CHARS = 1000;
const RECOVERY_SHOWN_MS = 60 * 1000; // how long a recovery code stays on the screen
const PUBLIC_VIEWS = ['gate', 'enlist', 'recover', 'out', 'deleted'];
/** "Face ID" on an iPhone; elsewhere "your passkey" reads badly after "switch to". */
const UNLOCK_A = UNLOCK === 'Face ID' ? UNLOCK : 'a passkey';
const HOME_REFRESH_MS = 30 * 1000; // how often the home screen asks whether a message has arrived or been read
const FIND_FROM = 7; // with this many contacts, the home screen offers a search field
/** People can invite, AI agents cannot; the server says which. (A server from before it said so let the admin and organizers invite.) */
const recruits = (me) => me.can_invite ?? (me.role === 'admin' || me.role === 'handler');
/** "ada", "ada and ben", "ada, ben and cy". */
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
 * making them and counts the try; there is no other way to make them. (Until
 * 2026-12-09 accounts from before the server did had a second way, from the
 * passkey and a digits-only PIN alone. Every account has moved over, and
 * that way is gone from the app.)
 */
async function keysAtDoor(name, secret, pin) {
  let made = null;
  try {
    made = await api.passkeyIdentity({ codename: name }, secret, pin);
  } catch (e) {
    if (!(e instanceof ApiError && e.code === 'too_many')) throw e;
    if (e.data?.known === true) throw e; // this account's own tries are used up for now
    // Otherwise it was a list shared with strangers that was full, which says
    // nothing about this account: the server does not know this passkey as its own.
  }
  if (made?.known) return { identity: made.identity, ticket: made.ticket };
  wipeIdentity(made?.identity);
  // The server does not know this passkey as the account's own: nothing to try.
  throw new ApiError(401, 'unauthorized', 'Unknown account or wrong credentials.');
}
/** The keys of a signed-in passkey account, made again from scratch (to change the PIN). */
const keysAgain = (session, secret, pin) => api.passkeyIdentity({ codename: session.identity.codename }, secret, pin);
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
 * What the link that opened the app carried, if anything: an invitation code.
 * It rides after the "#", which browsers never send to a server, and the
 * address bar is cleaned straight away. (`old`: a link from when a message
 * travelled inside its link. Messages wait in the app now; that link opens
 * nothing.)
 */
function readLink() {
  const join = location.hash.match(/^#join=([A-Za-z0-9_-]{16,128})$/);
  const old = /^#D3D1\./.test(location.hash);
  if (join || old) history.replaceState(null, '', location.pathname);
  return { invite: join ? join[1] : null, old };
}
const OLD_LINK = 'That link is from an earlier version of D3Dr0p and can no longer be opened: ask whoever sent it to send the message again. New messages wait for you here: sign in to see them.';

export function App() {
  // passkey: { credentialId } when the keys came from a passkey + PIN, null for a cover key
  const [session, setSession] = useState(null); // { identity, me, passkey }
  const [boot] = useState(readLink);
  const [view, setView] = useState(() => (boot.invite ? { name: 'enlist', invite: boot.invite } : { name: 'gate' }));
  const [flash, setFlash] = useState(boot.old ? OLD_LINK : '');
  // An invitation that someone who already has an account is about to use: kept while they sign in.
  const [joining, setJoining] = useState('');
  const [menu, setMenu] = useState(false); // the small menu under the username
  // The only admin is reminded at every sign-in to keep a recovery code; "I have saved it" hides that until the next one.
  const [remind, setRemind] = useState(false);
  const sessionRef = useRef(null);
  const openDropRef = useRef(null); // id of a revealed, not yet burned drop
  sessionRef.current = session;
  // Nobody signed in to use it: forgotten by the same rule as a typed PIN, so it never waits for whoever comes next.
  useForgetful(() => { if (!sessionRef.current) setJoining(''); });

  // `after`: the screen to show once locked. Signing out by hand shows 'out'; every automatic lock shows the sign-in screen.
  const lock = useCallback((reason = '', after = 'gate') => {
    const s = sessionRef.current;
    sessionRef.current = null; // anything still in flight sees the lock at once
    const dropId = openDropRef.current;
    openDropRef.current = null;
    // A message left open is burned on the way out; the keys are zeroed only
    // once that request has gone (it may need to be signed twice).
    const burned = s && dropId ? api.burnDrop(s.identity, dropId, { keepalive: true }).catch(() => {}) : Promise.resolve();
    // (what the client keeps in memory about the account while signed in goes with the keys)
    burned.finally(() => { if (s) api.forget(s.identity); wipeIdentity(s?.identity); });
    setSession(null);
    setFlash(reason);
    setJoining('');
    setView(typeof after === 'string' ? { name: after } : after);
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

  useEffect(() => { scrollTo(0, 0); setMenu(false); }, [view.name]);
  // The menu under the username closes when anything else is touched, or with Escape.
  useEffect(() => {
    if (!menu) return undefined;
    const close = (e) => {
      if (e.type === 'keydown' ? e.key === 'Escape' : !e.target.closest?.('.bar-account')) setMenu(false);
    };
    document.addEventListener('keydown', close);
    document.addEventListener('pointerdown', close);
    return () => { document.removeEventListener('keydown', close); document.removeEventListener('pointerdown', close); };
  }, [menu]);

  // A link tapped while the app is already open in this tab.
  useEffect(() => {
    const onHash = () => {
      const link = readLink();
      if (link.old) {
        if (!sessionRef.current) setFlash(OLD_LINK);
      } else if (link.invite && !sessionRef.current) {
        setView({ name: 'enlist', invite: link.invite });
      } else if (link.invite) {
        // Signed in already: the invitation connects this account with whoever sent it.
        // (Never away from a message that is open: its screen is the only way to it.)
        setView((v) => (v.name === 'revealed' ? v : { name: 'connect', invite: link.invite }));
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
    setRemind(me.role === 'admin' && Boolean(passkey));
    // Signed in to use an invitation: that comes first.
    setView(next ?? (joining ? { name: 'connect', invite: joining } : { name: 'home' }));
    setJoining('');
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
  const pick = (name) => { setMenu(false); go(name); };
  const scrubReveal = () => setView((v) => (v.name === 'revealed' ? { ...v, drop: { ...v.drop, plaintext: '' } } : v));
  /** A message has just been opened: it is no longer waiting, whatever the last answer from the server said. */
  const markRead = (dropId) => setSession((s) => (s
    ? { ...s, me: { ...s.me, waiting: (s.me.waiting ?? []).filter((w) => w.drop_id !== dropId) } }
    : s));
  /**
   * Star a contact (or take the star off). The screen follows at once; the
   * star is saved in this account's own locked contact list, and the list as
   * it was saved is read back afterwards. If it could not be saved, the list
   * is read back as it is and the error is shown.
   */
  const toggleFavorite = async (name, on) => {
    const identity = session.identity;
    const mark = (c) => {
      if (c.codename !== name) return c;
      const { favorite: _was, ...rest } = c;
      return on ? { ...rest, favorite: true } : rest;
    };
    setSession((s) => (s && s.identity === identity ? { ...s, me: { ...s.me, contacts: s.me.contacts.map(mark) } } : s));
    try {
      await api.setFavorite(identity, name, on);
    } catch (e) {
      if (alive(identity)) await refreshMe().catch(() => {});
      throw e;
    }
    if (alive(identity)) await refreshMe().catch(() => {});
  };
  const ctx = { session, go, lock, refreshMe, openDropRef, alive, scrubReveal, markRead, toggleFavorite, rekey, proofFailed, proofPassed };
  // Never a blank or stale screen when locked.
  const shown = !session ? (PUBLIC_VIEWS.includes(view.name) ? view.name : 'gate') : view.name;
  const joinNote = joining ? 'Sign in as usual. Nothing is connected until you say so on the next screen.' : '';

  let screen;
  switch (shown) {
    case 'enlist':
      screen = (
        <Enlist
          key={view.invite ?? ''}
          invite={view.invite}
          onDone={enter}
          onBack={() => go('gate')}
          onMember={(invite) => { setJoining(invite); setFlash(''); go('gate'); }}
        />
      );
      break;
    case 'home': screen = <Home {...ctx} note={view.note} remind={remind} onReminded={() => setRemind(false)} />; break;
    case 'connect': screen = <Connect key={view.invite} {...ctx} invite={view.invite} />; break;
    case 'contacts': screen = <Contacts {...ctx} />; break;
    case 'codes': screen = <Codes {...ctx} />; break;
    case 'tips': screen = <Tips {...ctx} />; break;
    case 'leave': screen = <Leave {...ctx} />; break;
    case 'out': screen = <SignedOut onSignIn={() => go('gate')} />; break;
    case 'deleted': screen = <Deleted name={view.codename ?? ''} onSignIn={() => go('gate')} />; break;
    case 'compose': screen = <Compose {...ctx} to={view.to} banner={view.banner} />; break;
    case 'sealed': screen = <Sealed {...ctx} drop={view.drop} />; break;
    case 'revealed': screen = <Revealed {...ctx} drop={view.drop} />; break;
    case 'burned': screen = <Burned {...ctx} receipt={view.receipt} from={view.from} />; break;
    case 'recruit': screen = <Recruit {...ctx} />; break;
    case 'keys': screen = <Rekey {...ctx} />; break;
    case 'recovery': screen = <RecoveryCode {...ctx} back={view.back} />; break;
    case 'recover':
      screen = <Recover onEnter={enter} onBack={(note = '') => { setFlash(note); go('gate'); }} />;
      break;
    default: screen = <Gate flash={joinNote || flash} onEnter={enter} onEnlist={() => { setJoining(''); go('enlist', { invite: '' }); }} onRecover={() => { setFlash(''); go('recover'); }} />;
  }

  return (
    <div class="shell">
      {session && (
        <header class="bar">
          <button type="button" class="bar-home" onClick={() => view.name !== 'revealed' && go('home')} aria-label="Home">
            <Logo small />
          </button>
          {session.me.kind === 'agent' || shown === 'revealed' ? (
            <span class="bar-name"><Avatar name={session.me.codename} size={26} /><span>{session.me.codename}</span></span>
          ) : (
            <span class="bar-account">
              <button type="button" class="bar-name bar-name-button" aria-expanded={menu} aria-label={`Account options for ${session.me.codename}`} onClick={() => setMenu((m) => !m)}>
                <Avatar name={session.me.codename} size={26} /><span>{session.me.codename}</span>
              </button>
              {menu && (
                <nav class="bar-menu" aria-label="Account">
                  {recruits(session.me) && <button type="button" class="link" onClick={() => pick('recruit')}>Invite</button>}
                  {(session.me.contacts.length > 0 || (session.me.members ?? []).length > 0) && (
                    <button type="button" class="link" onClick={() => pick('contacts')}>Manage contacts</button>
                  )}
                  {(session.passkey || passkeysAvailable()) && (
                    <button type="button" class="link" onClick={() => pick('keys')}>
                      {session.passkey ? 'Change PIN' : `Switch to ${UNLOCK_A} and a PIN`}
                    </button>
                  )}
                  {session.passkey && <button type="button" class="link" onClick={() => pick('recovery')}>Recovery code</button>}
                  {session.me.contacts.length > 0 && <button type="button" class="link" onClick={() => pick('codes')}>Security codes</button>}
                  <button type="button" class="link" onClick={() => pick('tips')}>Pro Tips</button>
                  <hr class="bar-menu-sep" />
                  {session.me.role === 'admin'
                    ? <span class="hint">The admin account cannot be deleted.</span>
                    : <button type="button" class="link" onClick={() => pick('leave')}>Delete account</button>}
                </nav>
              )}
            </span>
          )}
          <button type="button" class="btn btn-secondary btn-small" onClick={() => lock('', 'out')}>Sign out</button>
        </header>
      )}
      <main class="stage" key={view.name}>{screen}</main>
      <footer class="foot">
        <span>A novelty app. Not for real secrets.</span>
        {/* Signed in, the way to this page is on the Invite screen (in a new tab, so the session is not lost). */}
        {!session && <a href="/agents">For AI agents</a>}
      </footer>
    </div>
  );
}

// ---------------------------------------------------------------------------

/** A short label that opens the longer explanation: what a screen needs to say, said once, out of the way. */
const More = ({ title, children }) => (
  <details class="more">
    <summary>{title}</summary>
    <div class="more-body">{children}</div>
  </details>
);

/** The logo at the top of every signed-out screen: tapping it goes back to the main sign-in screen. */
const Brand = ({ onHome }) => (
  <div class="brand">
    <button type="button" class="bar-home" onClick={onHome} aria-label="D3Dr0p: back to the sign-in screen"><Logo /></button>
  </div>
);

/** The star next to a contact's name: gold when they are a favorite. One tap switches it. */
const Star = ({ name, on, onToggle }) => (
  <button
    type="button"
    class={`star ${on ? 'star-on' : ''}`}
    aria-pressed={on}
    aria-label={on ? `Remove ${name} from favorites` : `Make ${name} a favorite`}
    onClick={onToggle}
  >
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l2.9 6 6.6.9-4.8 4.6 1.2 6.5L12 17.3 6.1 20.5l1.2-6.5L2.5 9.4l6.6-.9z" /></svg>
  </button>
);

/** The page for AI agents and whoever runs them. In a new tab: leaving the app would sign you out. */
const AgentsLink = ({ children }) => <a href="/agents" target="_blank" rel="noopener">{children} (opens in a new tab)</a>;

/** The quiet way back to the home screen at the foot of a screen. */
const Back = ({ go, children = 'Back' }) => (
  <div class="links">
    <button type="button" class="link link-row" onClick={() => go('home')}>{children}</button>
  </div>
);

function Gate({ flash, onEnter, onEnlist, onRecover }) {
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
        throw new Error('Sign-in did not finish. An account lives on the device it was set up on. If yours was set up on another device, it cannot be used here: ask for a new invitation and open Options below and tap “New here?”. The QR code and security key options your device may offer will not work. Otherwise, try again.');
      }
      throw e;
    }
    const { codename: name, credentialId, secret, checked } = found;
    let keys = null;
    try {
      if (!name) throw new Error('That passkey does not belong to a D3Dr0p account.');
      keys = await keysAtDoor(name, secret, typed);
      const me = await api.whoami(keys.identity, { ticket: keys.ticket });
      setPin('');
      onEnter(keys.identity, me, undefined, { credentialId, checked });
    } catch (e) {
      wipeIdentity(keys?.identity);
      if (e instanceof ApiError && e.code === 'unauthorized') {
        throw new Error(`Wrong PIN for ${name}, or that account was deleted. Try again. After 10 wrong tries, sign-in is blocked for 15 minutes.`);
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
  // (a recovery ends with a new passkey on this device, so it is only offered where one can be made)
  const lost = passkeysAvailable()
    ? <button type="button" class="link link-row" onClick={onRecover}>Lost your passkey? Use a recovery code</button>
    : null;
  return (
    <section class="screen">
      <Brand onHome={() => { setMode(passkeysAvailable() ? 'passkey' : 'passphrase'); setCodename(''); setKey(''); setPin(''); setError(''); }} />
      <h1 class="title">Sign in</h1>
      {flash && <p class="info" role="status">{flash}</p>}
      <SafariNote />
      {mode === 'passkey' ? (
        <>
          <Field label="PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} onEnter={unlock} />
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!pin} onClick={unlock}>{`Sign in with ${UNLOCK}`}</Btn>
          <details class="more options">
            <summary>Options</summary>
            <div class="links">
              {setUp}
              <button type="button" class="link link-row" onClick={() => { setMode('passphrase'); setError(''); }}>Sign in with a passphrase instead</button>
              {lost}
            </div>
          </details>
        </>
      ) : (
        <>
          <Field label="Username" value={codename} onInput={setCodename} maxLength={24} onEnter={submit} />
          <Field label="Passphrase" value={key} onInput={setKey} masked maxLength={2000} onEnter={submit} action={<PasteButton onPaste={setKey} />} />
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!codename || !key} onClick={submit}>Sign in</Btn>
          <details class="more options">
            <summary>Options</summary>
            <div class="links">
              {setUp}
            </div>
          </details>
          {passkeysAvailable() && (
            <div class="links">
              <button type="button" class="link link-row" onClick={() => { setMode('passkey'); setKey(''); setError(''); }}>{`Back to sign in with ${UNLOCK}`}</button>
            </div>
          )}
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

function Enlist({ invite: initial, onDone, onBack, onMember }) {
  const [mode, setMode] = useState(passkeysAvailable() ? 'passkey' : 'passphrase');
  const [invite, setInvite] = useState(initial ?? '');
  // An invitation that arrived in the link needs no field, unless it is refused.
  const [askInvite, setAskInvite] = useState(!initial);
  // An invitation link asks one thing first: new here, or already have an account? Nothing is suggested before that.
  const [isNew, setIsNew] = useState(false);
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
  const [link, setLink] = useState(initial ? { state: 'checking' } : { state: 'none' }); // checking | ready | member | unchecked | dead | none
  useEffect(() => {
    if (!initial) return undefined;
    let here = true;
    const settle = (next) => { if (here) { here = false; clearTimeout(slow); setLink(next); } };
    // (no answer at all is not a no: the form is shown and signing up will tell)
    const slow = setTimeout(() => settle({ state: 'unchecked' }), INVITE_CHECK_WAIT_MS);
    api.checkInvite(initial).then(
      // (`member`: it connects accounts that already exist, and makes none; `fresh`: it makes a new account, and nothing else)
      (res) => settle({
        state: res?.only === 'member' ? 'member' : 'ready', expires: Number.isFinite(Date.parse(res?.expires_at)) ? res.expires_at : null,
        fresh: res?.kind === 'agent' || res?.grant === 'handler' || res?.grant === 'founder',
      }),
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
      onDone(identity, me, { name: 'home' }, { credentialId, checked: true });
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
        <Brand onHome={onBack} />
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
        <Brand onHome={onBack} />
        <h1 class="title">This invitation can no longer be used</h1>
        <p class="lede">
          It was already used, was declined or cancelled, or has expired. Nothing was created. If you already have an account, sign in.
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
  if (link.state === 'member') {
    return (
      <section class="screen">
        <Brand onHome={onBack} />
        <h1 class="title">This invitation is for someone who already has an account</h1>
        <p class="lede">
          Sign in, and you can connect with the person who sent it. It cannot be used to make a new account:
          if you have none, ask them, or someone else on D3Dr0p, for an invitation for a new person.
        </p>
        <Btn onClick={() => onMember(initial)}>Sign in to connect</Btn>
        <div class="links">
          <button type="button" class="link link-row" onClick={() => { setInvite(''); setAskInvite(true); setLink({ state: 'none' }); }}>
            I have a different invitation
          </button>
        </div>
      </section>
    );
  }
  if (link.state === 'ready' && !link.fresh && !isNew) {
    return (
      <section class="screen">
        <Brand onHome={onBack} />
        <h1 class="title">You have an invitation</h1>
        <p class="lede">Someone wants to connect with you on D3Dr0p. Which one are you?</p>
        <div class="stack">
          <button type="button" class="choice" onClick={() => setIsNew(true)}>
            <strong>I’m new here</strong>
            <span>Create an account and connect with the person who invited you.</span>
          </button>
          <button type="button" class="choice" onClick={() => onMember(initial)}>
            <strong>I already have an account</strong>
            <span>Sign in, then accept or decline. Your account stays as it is.</span>
          </button>
        </div>
        <p class="hint">This invitation works once{link.expires ? ` and expires in ${until(link.expires)}` : ''}.</p>
      </section>
    );
  }
  // (an invitation that only makes a new account is not offered to someone who has one)
  const inviteReady = /^[A-Za-z0-9_-]{16,128}$/.test(invite) && !(link.fresh && invite === initial);
  return (
    <section class="screen">
      <Brand onHome={onBack} />
      <h1 class="title">Create your account</h1>
      <p class="lede">
        {askInvite
          ? 'Paste the invitation link you were sent, then choose a username.'
          : link.state === 'ready'
            ? (link.fresh
              // (a host's invitation, or the very first one: nobody to be connected with)
              ? `Your invitation is ready${link.expires ? ` (it expires in ${until(link.expires)})` : ''}. Choose a username.`
              : `You will be connected with the person who invited you${link.expires ? ` (the invitation expires in ${until(link.expires)})` : ''}. Choose a username.`)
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
        label="Suggested Username"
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
          <p class="hint">You sign in with this PIN and {UNLOCK}. Nobody can reset it: if you forget it or lose this device, you need a new invitation.</p>
          <p class="info">
            <strong>This account will live on this device.</strong>{' '}
            You cannot add another phone, tablet, or computer later, so set up on the device you will use most. It works elsewhere only where this device’s passkeys are synced (an iPhone and a Mac on the same Apple account, say).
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
          <p class="hint">Use a long sentence only you would think of. Nobody can reset it: if you forget it, you need a new invitation.</p>
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!invite || !codename || !key || !again} onClick={withPassphrase}>Create account</Btn>
        </>
      )}
      <div class="links">
        {/* someone who has an account uses the invitation to connect with whoever sent it, instead of making a second account */}
        {inviteReady && (
          <button type="button" class="link link-row" onClick={() => onMember(invite)}>I already have an account: sign in to connect</button>
        )}
        {passkey
          ? <button type="button" class="link link-row" onClick={() => { setMode('passphrase'); setError(''); }}>Use a passphrase instead</button>
          : passkeysAvailable() && <button type="button" class="link link-row" onClick={() => { setMode('passkey'); setError(''); }}>{`Use ${UNLOCK} and a PIN instead`}</button>}
        <button type="button" class="link link-row" onClick={onBack}>Back to sign in</button>
      </div>
    </section>
  );
}

/** "Sunday, December 13, 2026 at 2:41 PM": how the text that carries an invitation says when it was made. */
function inviteStamp(d) {
  const day = d.toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' });
  return `${day} at ${d.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' })}`;
}

/** What became of the last message sent to a contact, if that is still worth a line. */
function sentNote(d) {
  if (!d) return null;
  if (d.status === 'live') return 'Your last message: not read yet';
  if (d.opened_at) return `Your last message: read ${when(d.opened_at)}`;
  if (d.burn_method === 'keys_changed') return 'Your last message was deleted unread, because one of you changed PIN or phone. Send it again if it mattered.';
  if (d.burn_method === 'expired_unread') return 'Your last message was not read in time and deleted itself.';
  if (d.burn_method === 'burned_by_recipient') return 'Your last message was deleted without being read.';
  return null;
}

function Home({ session, go, lock, refreshMe, alive, openDropRef, markRead, toggleFavorite, note, remind, onReminded }) {
  const { me } = session;
  const { error, run } = useAction();
  const star = (c) => <Star name={c.codename} on={Boolean(c.favorite)} onToggle={() => run(() => toggleFavorite(c.codename, !c.favorite))} />;
  const [opening, setOpening] = useState(''); // id of the message being opened or deleted
  const [asking, setAsking] = useState(''); // id of the message whose "Delete" was tapped: it asks once more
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

  // Messages waiting to be read, oldest first: the server lists who each is
  // from and when it was sent. The screen is one list, like a messenger: each
  // contact, and under their name the messages from them, in the order they
  // were sent. Tapping one fetches it and opens it here.
  const waiting = me.waiting ?? [];
  const waitingFrom = (name) => waiting.filter((w) => w.from === name);
  const lastFrom = (name) => waiting.map((w) => w.from).lastIndexOf(name); // -1: nothing from them

  /**
   * Open one waiting message. Being signed in is not enough to read one: each
   * asks for a glance first (Face ID, on this account's own passkey), so a
   * phone picked up while the app is open shows nothing. Then the message and
   * its key are fetched (the delete timer starts there), and it is decrypted
   * on this device. An account that signs in with a passphrase has no passkey
   * to glance at; for it the sign-in stands.
   */
  const starting = useRef(false);
  const here = useRef(true); // false once this screen has been left
  useEffect(() => () => { here.current = false; }, []);
  const read = (w) => {
    if (starting.current) return; // one at a time, however fast the taps
    starting.current = true;
    setOpening(w.drop_id);
    run(async () => {
      const identity = session.identity;
      if (session.passkey) {
        // (asked for from the tap itself: browsers show the sheet only in answer to a touch)
        const glance = await usePasskey({ credentialId: session.passkey.credentialId });
        glance.secret.fill(0);
        if (glance.codename !== identity.codename) throw new Error('That is not the passkey of this account.');
        if (!alive(identity) || !here.current) return; // signed out, or gone elsewhere, while the sheet was up: nothing is opened
      }
      // Its own copy of the keys, so a sign-out that lands mid-open can still delete the message.
      const proof = copyIdentity(identity);
      try {
        let drop;
        try {
          drop = await api.readDrop(proof, w.drop_id, { contacts: me.contacts });
        } catch (e) {
          // A message that will never open is deleted rather than left on the list to fail again.
          const deleted = e?.unreadable ? await api.burnDrop(proof, w.drop_id).then(() => true, () => false) : false;
          // Gone, or it would not open: the list should say what is really there. (A network failure changes nothing.)
          if (!(e instanceof TypeError) && alive(identity)) await refreshMe().catch(() => {});
          if (e?.unreadable) throw new Error(`${e.message} ${deleted ? 'It has been deleted: ask' : 'Ask'} ${w.from} to send it again.`);
          throw e;
        }
        if (!alive(identity)) {
          // Signed out while the message was being opened: delete it rather than show it.
          await api.burnDrop(proof, drop.dropId).catch(() => {});
          return;
        }
        // Gone to another screen meanwhile (writing, say): nobody is pulled away from that.
        // The message is open and stays on the list, to be read within its 10 minutes.
        if (!here.current) return;
        openDropRef.current = drop.dropId;
        markRead(drop.dropId);
        go('revealed', { drop });
      } finally { wipeIdentity(proof); }
    }).finally(() => { starting.current = false; if (here.current) setOpening(''); });
  };
  /**
   * Delete one waiting message without reading it (asked for twice: the quiet
   * "Delete" link, then "Yes, delete"). It is destroyed on the server like a
   * message that was read; whoever sent it sees that it went unread.
   */
  const remove = (w) => {
    if (starting.current) return;
    starting.current = true;
    setOpening(w.drop_id);
    run(async () => {
      const identity = session.identity;
      try {
        await api.burnDrop(identity, w.drop_id);
      } catch (e) {
        if (!(e instanceof ApiError && e.code === 'not_found')) throw e; // already gone is as good as deleted
      }
      if (!alive(identity)) return;
      markRead(w.drop_id); // off the list at once
      await refreshMe().catch(() => {});
    }).finally(() => { starting.current = false; if (here.current) { setOpening(''); setAsking(''); } });
  };
  const lastSent = (name) => (sent ?? []).find((d) => d.to === name);
  const wanted = find.trim().toLowerCase();
  const shown = me.contacts
    .filter((c) => !wanted || c.codename.includes(wanted))
    .map((c) => ({ ...c, fresh: waitingFrom(c.codename) }))
    .sort((a, b) => lastFrom(b.codename) - lastFrom(a.codename)); // whoever wrote to you last comes first
  // Favorites are listed first, under their own small label; with none there are no labels at all.
  const favorites = shown.filter((c) => c.favorite);
  const others = shown.filter((c) => !c.favorite);
  const onlyNew = only ? waitingFrom(only.codename) : [];
  const counted = (n) => (n === 1 ? '1 new message for you' : `${n} new messages for you`);
  /**
   * The messages one contact sent. Most of each row is one button that opens
   * the message. Deleting it unread is a quiet link below, well away from
   * "Read", and asks once more before anything is deleted.
   */
  const letters = (name, list) => list.length > 0 && (
    <div class="inbox">
      {list.map((w) => (
        <div class="waiting" key={w.drop_id}>
          <button
            type="button"
            class="waiting-open"
            aria-label={`Read the message from ${name}, sent ${when(w.sent_at)}`}
            disabled={Boolean(opening)}
            onClick={() => read(w)}
          >
            <span class="contact-who">
              <span class="waiting-when">Sent {when(w.sent_at)}</span>
              <small>
                {w.opened
                  ? `Opened. Deletes itself in ${until(w.burn_deadline)}`
                  : `Deletes itself if unread in ${until(w.expires_at)}`}
              </small>
            </span>
            <span class="waiting-go">{opening === w.drop_id && asking !== w.drop_id ? 'Opening…' : 'Read'}</span>
          </button>
          {asking === w.drop_id ? (
            <div class="waiting-ask">
              <span>{`Delete this message${w.opened ? '' : ' without reading it'}? It cannot be brought back.`}</span>
              <span class="waiting-ask-row">
                <button type="button" class="link" disabled={Boolean(opening)} onClick={() => setAsking('')}>Keep it</button>
                <button type="button" class="link link-danger" disabled={Boolean(opening)} onClick={() => remove(w)}>
                  {opening === w.drop_id ? 'Deleting…' : 'Yes, delete'}
                </button>
              </span>
            </div>
          ) : (
            <button
              type="button"
              class="link waiting-delete"
              aria-label={`Delete the message from ${name}, sent ${when(w.sent_at)}`}
              disabled={Boolean(opening)}
              onClick={() => setAsking(w.drop_id)}
            >
              Delete
            </button>
          )}
        </div>
      ))}
    </div>
  );
  /** One contact in the list: who, what is waiting from them, and the way to write to them. */
  const card = (c) => {
    const note = sentNote(lastSent(c.codename));
    return (
      <div class={`contact ${c.fresh.length ? 'contact-new' : ''}`} key={c.codename}>
        <div class="contact-head">
          <Avatar name={c.codename} size={42} />
          <div class="contact-who">
            <span class="name-row"><span class="contact-name">{c.codename}</span>{star(c)}</span>
            {c.hint && <small>{c.hint}</small>}
            {c.kind === 'agent' && <small>AI agent</small>}
            {c.fresh.length > 0 && <small class="contact-fresh">{counted(c.fresh.length)}</small>}
            {note && <small>{note}</small>}
          </div>
          <button type="button" class="btn btn-secondary btn-small" aria-label={`New message to ${c.codename}`} onClick={() => go('compose', { to: c.codename })}>
            New message
          </button>
        </div>
        {letters(c.codename, c.fresh)}
      </div>
    );
  };
  return (
    <section class="screen">
      <h1 class="title">{has ? 'Messages' : 'Welcome'}</h1>
      {!has && (
        <p class="lede">
          {inviter
            ? 'Invite someone to start messaging. Or open an invitation you were sent and choose “I already have an account”.'
            : 'No contacts yet. Open an invitation you were sent and choose “I already have an account”.'}
        </p>
      )}
      {note && <p class="info" role="status">{note}</p>}
      {remind && (
        <div class="info remind" role="note">
          <p>You are the only admin. If this passkey is lost, nobody can ever invite a Host again. Save a recovery code and keep it somewhere safe.</p>
          <div class="remind-row">
            <Btn compact wide={false} onClick={() => go('recovery')}>Save a recovery code</Btn>
            <Btn kind="secondary" compact wide={false} onClick={onReminded}>I have saved it</Btn>
          </div>
        </div>
      )}
      <Notice>{error}</Notice>
      {only && (
        <>
          <div class={`solo ${onlyNew.length ? 'contact-new' : ''}`}>
            <Avatar name={only.codename} size={52} />
            <div class="contact-who">
              <span class="name-row"><span class="contact-name">{only.codename}</span>{star(only)}</span>
              {only.hint && <small>{only.hint}</small>}
              {only.kind === 'agent' && <small>AI agent</small>}
              {onlyNew.length > 0 && <small class="contact-fresh">{counted(onlyNew.length)}</small>}
            </div>
          </div>
          {letters(only.codename, onlyNew)}
          <Btn kind={onlyNew.length > 0 ? 'secondary' : 'primary'} onClick={() => go('compose', { to: only.codename })}>
            {`New message to ${only.codename}`}
          </Btn>
          {sentNote(lastSent(only.codename)) && <p class="hint">{sentNote(lastSent(only.codename))}</p>}
        </>
      )}
      {me.contacts.length > 1 && (
        <div class="group">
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
          {favorites.length === 0
            ? (
              <div class="contacts">
                {others.map(card)}
                {shown.length === 0 && <p class="hint contact-none">No contact with that name.</p>}
              </div>
            )
            : (
              <>
                <h2 class="list-label">Favorites</h2>
                <div class="contacts">{favorites.map(card)}</div>
                {others.length > 0 && (
                  <>
                    <h2 class="list-label">Everyone else</h2>
                    <div class="contacts">{others.map(card)}</div>
                  </>
                )}
              </>
            )}
        </div>
      )}
      {inviter && !has && <Btn onClick={() => go('recruit')}>Invite someone</Btn>}
    </section>
  );
}

/** Security codes: what each contact should see next to your name, and you next to theirs. */
function Codes({ session, go }) {
  const { me } = session;
  return (
    <section class="screen">
      <h1 class="title">Security codes</h1>
      <p class="lede">Compare these with each contact in person or on a call. You should both see the same code next to each name.</p>
      <dl class="rows">
        <div class="row"><dt>You</dt><dd class="code code-mine">{me.fingerprint}</dd></div>
        {me.contacts.map((c) => (
          <div class="row" key={c.codename}><dt>{c.codename}</dt><dd class="code code-theirs">{c.fingerprint}{c.kem_pub == null ? ' (will change)' : ''}</dd></div>
        ))}
      </dl>
      {me.contacts.some((c) => c.kem_pub == null) && (
        <p class="hint">“Will change” means that person has not opened D3Dr0p since its encryption was strengthened. Compare after they sign in.</p>
      )}
      <Back go={go} />
    </section>
  );
}

/** Pro Tips: how to get the most out of D3Dr0p. */
function Tips({ session, go }) {
  return (
    <section class="screen">
      <h1 class="title">Pro Tips</h1>
      <ul class="points">
        <li>
          <strong>Read when you are ready.</strong>{' '}
          {session.passkey ? `Each message asks for ${UNLOCK} before it opens. ` : ''}
          Once you open one you have 10 minutes to read it. Then it is deleted for good.
        </li>
        <li><strong>Compare security codes once.</strong> Do it in person or on a call (Security codes in the menu). If a contact’s code changes later, ask them why before you send anything.</li>
        <li><strong>Let messages expire.</strong> Pick a short lifetime when you write: a message nobody has read disappears by itself.</li>
        <li><strong>Keep names made up.</strong> Choose a username and descriptions that mean something only to you. Real names defeat the point.</li>
        <li><strong>Guard your PIN.</strong> Nobody can reset it. If you forget it, you need a new invitation, so keep it somewhere safe that is not this phone. A long PIN with letters is much harder to guess.</li>
        <li><strong>One account, one device.</strong> Your account lives on the device you set it up on. You cannot add a second phone, tablet, or computer.</li>
        {session.passkey && (
          <li><strong>Save a recovery code if you want a way back.</strong> If your passkey is deleted, the code and your PIN get you back in (Recovery code in the menu). Keep the code away from your PIN.</li>
        )}
        <li><strong>Changing your PIN clears the slate.</strong> Unread messages and unused invitations are deleted, and your security code changes. Tell your contacts.</li>
        <li><strong>Invitations work once and last 24 hours.</strong> Send each one to one person. If they decline it, the link stops working.</li>
        <li><strong>A missing contact left.</strong> If someone is gone from your list, they deleted their account or their connection with you. Either of you can delete the connection under Manage contacts.</li>
        <li><strong>Deleting your account is for good.</strong> There is no way to bring it back, and your username becomes free for anyone.</li>
        <li><strong>Use a private window, and sign out when you are done.</strong> No website can erase your browser history; a private window keeps nothing once you close it. The app signs you out after 5 minutes without activity.</li>
      </ul>
      <Back go={go} />
    </section>
  );
}

/**
 * Shown after signing out by hand. A website cannot erase browser history, so
 * this says so and points to a private window. "Burn" swaps this page for the
 * browser's own empty page (nothing is requested from anywhere).
 */
function SignedOut({ onSignIn }) {
  return (
    <section class="screen">
      <Brand onHome={onSignIn} />
      <h1 class="title">You are signed out</h1>
      <p class="lede">Nothing is kept on this device.</p>
      <HistoryNote />
      <div class="stack">
        <BurnScreen />
        <Btn kind="secondary" onClick={onSignIn}>Sign in</Btn>
      </div>
    </section>
  );
}

/** Said every time someone leaves: a website cannot erase browser history, and a private window is the way to leave none. */
function HistoryNote() {
  return (
    <div class="info">
      <strong>Want no trace in your browser history?</strong>{' '}
      Websites cannot erase history. Next time, open D3Dr0p in a private window: the browser then never writes the visit down, and closing the window clears the rest.
      <More title="Open private window steps">
        <ol class="points">
          <li><strong>iPhone Safari:</strong> tap the tabs button, then Private.</li>
          <li><strong>Android Chrome:</strong> menu, then New Incognito tab.</li>
          <li><strong>Computer:</strong> Ctrl or Cmd + Shift + N (Chrome), Ctrl or Cmd + Shift + P (Firefox), Cmd + Shift + N (Safari).</li>
          <li><strong>Already visited?</strong> Open History, find d3dr0p.vercel.app and remove it.</li>
        </ol>
      </More>
    </div>
  );
}

/** Swaps the page for the browser's own empty one (no request goes anywhere). It cannot touch the history, and says so. */
function BurnScreen() {
  return (
    <>
      <Btn onClick={() => location.replace('about:blank')}>Burn this screen</Btn>
      <p class="hint">Burn this screen replaces this page with an empty one. The line in your history stays.</p>
    </>
  );
}

/** What someone sees once their account is deleted: they are signed out, and there is no way back in. */
function Deleted({ name, onSignIn }) {
  return (
    <section class="screen">
      <Brand onHome={onSignIn} />
      <h1 class="title">Your account is deleted</h1>
      <p class="lede">{name ? `${name} no longer exists. ` : ''}You are signed out and nothing is kept on this device by D3Dr0p.</p>
      <p class="info">
        <strong>One thing left for you.</strong>{' '}
        The passkey or passphrase for {name || 'the account'} may still be in your device’s saved passwords. It opens nothing now. You can remove it there.
      </p>
      <p class="info">
        <strong>Want to use D3Dr0p again?</strong>{' '}
        Ask someone with an account for a new invitation.
      </p>
      <HistoryNote />
      <div class="stack">
        <BurnScreen />
      </div>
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
      drop = await api.sendDrop(session.identity, {
        to: contact.codename, plaintext: text, ttlSeconds: ttl, contacts: session.me.contacts,
      });
    } catch (e) {
      // The contact changed keys since this list was fetched: fetch their new
      // key (and security code) so it can be checked before sending again.
      // (or they have signed in since, and now have the key they lacked)
      if (e instanceof ApiError && (e.code === 'stale_contact' || e.code === 'contact_needs_update')) {
        let now = null;
        try { now = (await refreshMe()).contacts.find((c) => c.codename === contact.codename); } catch { /* keep the first error */ }
        if (e.code === 'contact_needs_update' && now?.kem_pub != null) {
          throw new Error(`${contact.codename} has signed in since, and their security code has changed. Compare codes with them (Security codes, in the menu under your username), then send again.`);
        }
      }
      throw e;
    }
    if (!alive(identity)) return; // signed out (or someone else signed in) while sending
    setText('');
    go('sealed', { drop });
  });

  if (!contact) return <section class="screen"><Notice>That person is no longer one of your contacts.</Notice><Btn onClick={() => go('home')}>Back</Btn></section>;
  return (
    <section class="screen">
      <h1 class="title">New message</h1>
      <p class="lede">To {contact.codename}. It is deleted once they have read it.</p>
      {banner && <p class="info" role="status">{banner}</p>}
      {contact.kem_pub == null && (
        <p class="info" role="status">
          {contact.codename} has not opened D3Dr0p since its encryption was strengthened. They need to sign in once; after that you can write to them.
        </p>
      )}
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
      <Btn busy={busy} disabled={!text.trim() || tooLong} onClick={seal}>Send message</Btn>
      <Back go={go}>Cancel</Back>
    </section>
  );
}

function Sealed({ session, go, drop }) {
  const canShare = typeof navigator.share === 'function';
  // The message is already waiting for its reader in the app. What goes by
  // text is only the word that it is there: who and when, never what, and a
  // link that is the same every time and carries nothing.
  const [stamp] = useState(() => new Date().toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }));
  const text = `You have a new drop from ${session.identity.codename} on ${stamp}:\n${location.origin}`;
  // A confirmation, not a place to stay: it goes back to the Messages screen by itself.
  useEffect(() => {
    const timer = setTimeout(() => go('home'), SENT_SCREEN_MS);
    return () => clearTimeout(timer);
  }, []);
  return (
    <section class="screen">
      <h1 class="title">Message sent</h1>
      <p class="lede">It is waiting for {drop.to} in D3Dr0p.</p>
      <div class="group">
        <h2 class="section">Let {drop.to} know</h2>
        <div class="split">
          <TextButton text={text} kind="secondary" compact>Text</TextButton>
          {canShare && (
            <Btn kind="secondary" compact onClick={() => navigator.share({ text }).catch(() => {})}>Share</Btn>
          )}
        </div>
        <pre class="linkbox" aria-label="What the text or share will say">{text}</pre>
        <p class="hint">
          It says only that there is a message, never what you wrote. If the message is not read
          within {until(drop.expiresAt)}, it deletes itself.
        </p>
      </div>
      <p class="hint">This screen closes by itself after 1 minute.</p>
      <Btn onClick={() => go('home')}>Done</Btn>
    </section>
  );
}

function Revealed({ session, go, alive, drop, openDropRef, scrubReveal, refreshMe }) {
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
      let receipt = null;
      let gone = '';
      try {
        [receipt] = await Promise.all([
          api.burnDrop(session.identity, drop.dropId),
          new Promise((r) => setTimeout(r, 450)), // let the words fade out
        ]);
      } catch (e) {
        // Already gone on the server (its sender deleted the connection or
        // their account): there is nothing left to delete, and the words leave the screen.
        if (!(e instanceof ApiError && e.code === 'not_found')) throw e;
        gone = e.code;
      }
      if (!alive(session.identity)) return; // signed out meanwhile; that already cleared the screen
      openDropRef.current = null;
      if (gone) {
        go('home', { note: 'That message is deleted.' });
        return;
      }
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
        Nobody can open it again.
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

/**
 * Someone who already has an account opened an invitation: say who it is
 * from, and connect the two only when asked to.
 */
function Connect({ session, go, refreshMe, alive, invite }) {
  const [from, setFrom] = useState('');
  const [failed, setFailed] = useState(false);
  const [declined, setDeclined] = useState(false);
  const { busy, error, run } = useAction();
  useEffect(() => {
    const identity = session.identity;
    run(async () => {
      try {
        const res = await api.openInvite(identity, invite);
        if (alive(identity)) setFrom(res.from);
      } catch (e) { setFailed(true); throw e; }
    });
  }, []);
  const connect = () => run(async () => {
    const identity = session.identity;
    await api.acceptInvite(identity, invite);
    if (!alive(identity)) return;
    await refreshMe().catch(() => {});
    go('home', { note: `You are now connected with ${from}.` });
  });
  const decline = () => run(async () => {
    const identity = session.identity;
    await api.declineInvite(identity, invite);
    if (alive(identity)) setDeclined(true);
  });
  if (declined) {
    return (
      <section class="screen">
        <h1 class="title">Not connected</h1>
        <p class="lede">You are not connected with {from}. The invitation is used up and the link no longer works.</p>
        <Btn onClick={() => go('home')}>Go to Messages</Btn>
      </section>
    );
  }
  return (
    <section class="screen">
      <h1 class="title">{from ? `Connect with ${from}?` : 'Connect'}</h1>
      {from ? (
        <>
          <p class="from">
            <Avatar name={from} size={44} />
            <span>This invitation was made by <strong>{from}</strong>.</span>
          </p>
          <p class="lede">If you connect, you each appear in the other’s contacts and can send each other messages. Either of you can delete the connection later.</p>
          <p class="info">A username does not tell you who the person is. Connect only if you know who sent you this link.</p>
          <p class="hint">Declining uses this invitation up. To connect later you would need a new one.</p>
        </>
      ) : !failed && <p class="lede">Looking at the invitation…</p>}
      <Notice>{error}</Notice>
      {from && <Btn busy={busy} onClick={connect}>Connect</Btn>}
      {from
        ? <Btn kind="secondary" disabled={busy} onClick={decline}>Decline</Btn>
        : <Btn kind="secondary" onClick={() => go('home')}>Back to Messages</Btn>}
    </section>
  );
}

/**
 * Everyone this account is connected with, and the way to delete a
 * connection. Deleting one touches nothing else: both accounts stay, and so
 * does everyone either of them invited. An AI agent talks only to whoever set
 * it up, so its account goes with its connection.
 */
function Contacts({ session, go, refreshMe, alive, toggleFavorite }) {
  const { me } = session;
  const [asking, setAsking] = useState(''); // username whose "Delete connection" was tapped: it asks once more
  const [done, setDone] = useState('');
  const { busy, error, run } = useAction();
  useEffect(() => { run(refreshMe); }, []);
  const working = useRef(false);
  const remove = (c, organizer) => {
    if (working.current) return;
    working.current = true;
    run(async () => {
      setDone('');
      const identity = session.identity;
      try {
        await api.removeContact(identity, c.codename);
      } catch (e) {
        if (!(e instanceof ApiError && e.code === 'no_such_contact')) throw e; // already gone is as good as deleted
      }
      if (!alive(identity)) return;
      setAsking('');
      // (the list is brought up to date before it says so)
      try {
        await refreshMe();
      } finally {
        if (alive(identity)) {
          setDone(organizer
            ? `${c.codename} is off your list of hosts.`
            : c.kind === 'agent' ? `${c.codename} was deleted.` : `Your connection with ${c.codename} is deleted.`);
        }
      }
    }).finally(() => { working.current = false; });
  };
  const row = (c, organizer) => (
    <div class="person-block" key={c.codename}>
      <div class="person">
        <span class="person-who">
          <Avatar name={c.codename} size={34} />
          <span>
            <span class="name-row">{c.codename}{!organizer && <Star name={c.codename} on={Boolean(c.favorite)} onToggle={() => run(() => toggleFavorite(c.codename, !c.favorite))} />}</span>
            {c.hint && <small>{c.hint}</small>}
            {c.kind === 'agent' && <small>AI agent</small>}
            {!organizer && c.kind !== 'agent' && me.circle && c.invited_by_me && <small>Invited by you</small>}
          </span>
        </span>
        {asking !== c.codename && (
          <button type="button" class="link" disabled={busy} aria-label={`${organizer ? 'Remove from this list' : 'Delete connection'}: ${c.codename}`} onClick={() => { setDone(''); setAsking(c.codename); }}>
            {organizer ? 'Remove from this list' : c.kind === 'agent' ? 'Delete' : 'Delete connection'}
          </button>
        )}
      </div>
      {asking === c.codename && (
        <div class="person-ask">
          <span>
            {organizer
              ? `Take ${c.codename} off this list? Their account, and everyone they invited, stay as they are.`
              : c.kind === 'agent'
                ? `Delete ${c.codename}? This AI agent's account is deleted for good, with any unread messages between you. To have it again, set it up with a new invitation.`
                : `Delete your connection with ${c.codename}? You come off each other's contact list, and any unread messages between you are deleted. Their account, and everyone either of you invited, stay as they are. To connect again, one of you sends the other a new invitation.`}
          </span>
          <span class="waiting-ask-row">
            <button type="button" class="link" disabled={busy} onClick={() => setAsking('')}>Keep</button>
            <button type="button" class="link link-danger" disabled={busy} onClick={() => remove(c, organizer)}>{busy ? 'Deleting…' : 'Yes, delete'}</button>
          </span>
        </div>
      )}
    </div>
  );
  const organizers = me.role === 'admin' ? (me.members ?? []) : [];
  return (
    <section class="screen">
      <h1 class="title">Manage Contacts</h1>
      <Notice>{error}</Notice>
      {done && <p class="info" role="status">{done}</p>}
      {me.contacts.length > 0
        ? <div class="people">{me.contacts.map((c) => row(c, false))}</div>
        : <p class="lede">You have no contacts right now.</p>}
      <p class="hint">Someone missing from this list? They deleted their account, or deleted their connection with you. The app is not told which.</p>
      {organizers.length > 0 && (
        <div class="group">
          <h2 class="section">Hosts you appointed</h2>
          <div class="people">{organizers.map((m) => row(m, true))}</div>
          <p class="hint">You are not connected to a host and cannot see who they invite.</p>
        </div>
      )}
      <Back go={go} />
    </section>
  );
}

/** Delete this account: what it means, asked for twice in two different places (and with a glance, where there is a passkey). */
function Leave({ session, go, lock, alive }) {
  const [sure, setSure] = useState(false);
  const askedAt = useRef(0);
  const { busy, error, run } = useAction();
  const name = session.me.codename;
  const ask = () => { askedAt.current = Date.now(); setSure(true); };
  // (the question has only just appeared: the second tap of a double tap is not an answer to it)
  const leave = () => (Date.now() - askedAt.current < FORM_SETTLE_MS ? undefined : run(async () => {
    const identity = session.identity;
    if (session.passkey) {
      // (asked for from the tap itself: browsers show the sheet only in answer to a touch)
      const glance = await usePasskey({ credentialId: session.passkey.credentialId });
      glance.secret.fill(0);
      if (glance.codename !== identity.codename) throw new Error('That is not the passkey of this account.');
      if (!alive(identity)) return;
    }
    try {
      await api.deleteAccount(identity);
    } catch (e) {
      // (these keys were good a moment ago: if they are not known now, the account went and only the answer was lost)
      if (!(e instanceof ApiError && e.code === 'unauthorized')) throw e;
    }
    if (!alive(identity)) return;
    // The account is gone: signed out at once, onto a screen that says so.
    lock('', { name: 'deleted', codename: name });
  }));
  return (
    <section class="screen">
      <h1 class="title">Delete account</h1>
      <p class="lede">This deletes <strong>{name}</strong> for good. There is no undo and no way to reactivate.</p>
      {!sure && (
        <>
          <ul class="points">
            <li>Your contacts stop seeing you. They are not told why.</li>
            <li>Messages waiting to or from you are deleted, unread.</li>
            <li>Your open invitations and any AI agents you set up are deleted.</li>
            <li>The username {name} becomes free for anyone to take.</li>
            <li>To use D3Dr0p again you need a new invitation. You start as a new person with no contacts.</li>
          </ul>
          <p class="info">
            <strong>What the app cannot remove.</strong>{' '}
            The passkey or passphrase saved on this device, invitation links sitting in text messages, your browser history, and anything a contact already read.
          </p>
        </>
      )}
      <Notice>{error}</Notice>
      {sure ? (
        <div class="person-ask">
          <span>Delete {name} for good? Your contacts, waiting messages, open invitations and AI agents are deleted and do not come back.</span>
          <span class="waiting-ask-row">
            <button type="button" class="link" disabled={busy} onClick={() => setSure(false)}>Keep my account</button>
            <button type="button" class="link link-danger" disabled={busy} onClick={leave}>{busy ? 'Deleting…' : 'Yes, delete'}</button>
          </span>
        </div>
      ) : <Btn kind="danger" onClick={ask}>Delete my account</Btn>}
      <Btn kind="secondary" onClick={() => go('home')}>Cancel</Btn>
    </section>
  );
}

const INVITE_KINDS = {
  person: ['Human', 'The two of you can securely message each other. Someone new can bring in three new people of their own.'],
  agent: ['AI agent', 'A program you can message. Whoever runs it sets it up.'],
  handler: ['Host', 'Gets an account of their own and can bring in up to three new people. You are not connected to them and cannot see who they invite.'],
};

function Recruit({ session, go, refreshMe }) {
  const { me } = session;
  const admin = me.role === 'admin';
  const [what, setWhat] = useState('person'); // person | agent | handler
  const [label, setLabel] = useState('');
  const [fresh, setFresh] = useState(null);
  const [pending, setPending] = useState([]);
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
      const made = await api.createInvite(session.identity, what === 'handler' ? { grant: 'handler', label } : { kind: what === 'agent' ? 'agent' : 'human', label });
      setFresh(made && { ...made, at: Date.now() });
    } finally { making.current = false; }
    setLabel('');
    await reload();
  });
  const link = fresh && `${location.origin}/#join=${fresh.code}`;
  // What goes by text with the link: when it was made (this device's own clock and wording), and what it is for.
  const linkText = fresh && `${inviteStamp(new Date(fresh.at))} -- ${fresh.grant === 'handler'
    ? 'You have been invited as a Host on D3Dr0p. Sign up and create anonymous connections with humans and AI agents.'
    : 'You have been invited to connect with someone anonymously on D3Dr0p.'} Invitation expires in 24 hours.\n${link}`;
  const agentSetup = fresh && [
    `# How to use it: ${location.origin}/agents`,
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
      <p class="lede">A link that works once and expires after 24 hours.</p>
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
      {!fresh && what === 'agent' && <p class="hint">New to this? <AgentsLink>For AI agents</AgentsLink> explains how an agent is set up and what it can do.</p>}
      {!fresh && left !== null && (
        <p class="hint">
          {left > 0
            ? `${left} of ${me.circle.max} places left for new people or AI agents.`
            : 'No places left for new people or AI agents. You can still invite someone who already has an account.'}
        </p>
      )}
      {!fresh && (
        <More title="How invitations work">
          <p>An invitation works for someone new, and for someone who already has an account.</p>
          <p>Open invitations count as places. A place comes back if the invitation expires, is cancelled or declined, or is used by someone who already has an account. Deleting an AI agent you set up gives its place back too.</p>
        </More>
      )}
      {!fresh && (
        <Field
          label="Description (not required)"
          value={label}
          onInput={setLabel}
          maxLength={40}
          multiline
          rows={4}
          placeholder="A hint for you alone, shown next to their username once they join, so you remember who is who. Don't use real names for absolute secrecy."
        />
      )}
      <Notice>{error}</Notice>
      {!fresh && <Btn busy={busy} disabled={left === 0 && what !== 'person'} onClick={forge}>Create invitation</Btn>}
      {fresh && fresh.kind === 'human' && (
        <div class="group fresh">
          <p class="info" role="status">
            {fresh.only === 'member'
              ? 'Invitation created. It works only for someone who already has a D3Dr0p account. Text this link to them now: it is shown only once.'
              : 'Invitation created. Text this link to them now: it is shown only once.'}
          </p>
          <TextButton text={linkText}>Send by text</TextButton>
          <CopyButton text={link} kind="secondary">Copy link</CopyButton>
          <pre class="linkbox">{link}</pre>
        </div>
      )}
      {fresh && fresh.kind === 'agent' && (
        <div class="group fresh">
          <p class="info" role="status">Invitation created. Give these commands to whoever runs the agent: they are shown only once. <AgentsLink>For AI agents</AgentsLink> explains the rest.</p>
          <pre class="linkbox linkbox-tall">{agentSetup}</pre>
          <CopyButton text={agentSetup}>Copy commands</CopyButton>
        </div>
      )}
      {fresh && (
        <div class="group">
          {left !== null && (
            <p class="hint">
              {left > 0
                ? `You can bring in ${left} more new ${left === 1 ? 'person or AI agent' : 'people or AI agents'}.`
                : fresh.only === 'member'
                  ? 'You can still invite people who already have an account.'
                  : `That was your last place for someone new (${me.circle.max} in total). You can still invite people who already have an account.`}
            </p>
          )}
          <Btn kind="secondary" onClick={() => { formBack.current = Date.now(); setFresh(null); }}>Create another invitation</Btn>
        </div>
      )}
      {pending.length > 0 && (
        <div class="group">
          <h2 class="section">Open invitations</h2>
          <div class="people">
            {pending.map((i) => (
              <div class="person" key={i.id}>
                <span>{i.grant === 'handler' ? 'Host' : i.kind === 'agent' ? 'AI agent' : i.only === 'member' ? 'Someone with an account' : 'Human'}{i.label ? `: ${i.label}` : ''}
                  {i.declined
                    ? <small><strong class="declined">Declined.</strong> The link no longer works.</small>
                    : <small>expires in {until(i.expires_at)}</small>}
                </span>
                <button type="button" class="link" onClick={() => run(async () => { await api.revokeInvite(session.identity, i.id); await reload(); })}>{i.declined ? 'Remove' : 'Cancel'}</button>
              </div>
            ))}
          </div>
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
/** Tell the device to drop a passkey that was made and never used. Never one the account may have moved to. */
const dropUnused = (made) => {
  if (made.current && !made.current.unsure) forgetPasskey(made.current.credentialId);
  made.current = null;
};
/**
 * Move an account to a passkey made just now, keeping its PIN. `prover`: the
 * keys in force, made a moment ago from what the person holds and knows.
 * `made` remembers the new passkey between taps, so a second try never makes
 * a second one. Resolves to { next, ticket, credentialId, destroyed }, or to
 * null when the device wants one more tap before it hands the secret over.
 */
async function moveToNewPasskey(prover, pin, made, proverTicket = null) {
  if (!made.current) made.current = await createPasskey(prover.codename);
  const { credentialId } = made.current;
  const secret = await freshSecret(made.current);
  if (!secret) return null;
  let next = null;
  let moved = false;
  try {
    if (made.current.unsure) {
      // An earlier try got no answer: the account may be on this passkey
      // already. Ask the way a sign-in would; if so, there is nothing left to change.
      const there = await api.passkeyIdentity({ codename: prover.codename }, secret, pin).catch(() => null);
      if (there?.known) {
        next = there.identity;
        try { await api.whoami(next, { ticket: there.ticket }); moved = true; } catch { /* not the account's keys after all */ }
        if (moved) {
          made.current = null;
          return { next, ticket: null, credentialId, destroyed: 0 };
        }
      }
      wipeIdentity(there?.identity);
      next = null;
    }
    const fresh = await api.passkeyIdentity({ as: prover, ticket: proverTicket }, secret, pin);
    next = fresh.identity;
    let res;
    // From here on the server may take the new keys whatever this device hears back:
    // the passkey is never again treated as one that was made and not used.
    made.current.unsure = true;
    try {
      res = await api.rotateKeys(prover, next, { tag: fresh.tag, epoch: fresh.epoch });
    } catch (e) {
      // If the answer was lost on the way back, the server may already have
      // the new keys (the old ones then stop working). Ask with the new ones.
      if (e instanceof ApiError && e.code !== 'unauthorized') throw e;
      try { await api.whoami(next, { ticket: fresh.ticket }); } catch { throw e; }
      res = { destroyed: 0 };
    }
    moved = true;
    made.current = null;
    return { next, ticket: fresh.ticket, credentialId, destroyed: res?.destroyed ?? 0 };
  } finally {
    secret.fill(0);
    if (!moved) wipeIdentity(next);
  }
}

const lostUnread = (n) => (n > 0 ? ` ${n === 1 ? 'One unread message was' : `${n} unread messages were`} deleted. Send again if it mattered.` : '');

/**
 * Back into an account whose passkey is gone, with its recovery code: the
 * username, the code and the PIN make the keys, checked by the server like
 * any sign-in. Nobody gets in on the code alone: the account then moves to a
 * new passkey made on this device, which ends the old passkey and the code.
 */
function Recover({ onEnter, onBack }) {
  const [name, setName] = useState('');
  const [code, setCode] = useState('');
  const [pin, setPin] = useState('');
  const [step, setStep] = useState('ask'); // 'ask', then 'make'
  const [confirm, setConfirm] = useState(false);
  const prover = useRef(null); // the keys the code and PIN gave, once the server has accepted them
  const made = useRef(null);
  const { busy, error, run: runAction, setError } = useAction();
  const working = useRef(false); // one thing at a time, and nothing is forgotten under a request that is on its way
  const run = async (fn) => {
    if (working.current) return undefined;
    working.current = true;
    try { return await runAction(fn); } finally { working.current = false; }
  };
  const drop = () => {
    // (nobody is signed in: what the keys opened does not stay in memory either)
    if (prover.current) api.forget(prover.current);
    wipeIdentity(prover.current);
    prover.current = null;
    dropUnused(made);
  };
  // Left alone, the screen forgets everything typed and goes back to its start.
  useForgetful(() => {
    if (working.current) return;
    drop(); setCode(''); setPin(''); setStep('ask'); setConfirm(false); setError('');
  });
  useEffect(() => drop, []);

  const check = () => run(async () => {
    const who = normalizeCodename(name);
    if (!CODENAME_RE.test(who)) throw new Error('Enter your username.');
    const typed = normalizePin(pin);
    if (!PIN_SHAPE.test(typed) || pinProblem(typed)) throw new Error(`Enter your PIN (${MIN_PIN} to ${MAX_PIN} letters or digits).`);
    const secret = secretFromCode(code);
    if (!secret) throw new Error('A recovery code has 52 letters and digits. Check it and try again.');
    let keys = null;
    try {
      keys = await keysAtDoor(who, secret, typed);
      await api.whoami(keys.identity, { ticket: keys.ticket });
      drop();
      prover.current = keys.identity;
      keys = null;
      setCode('');
      setStep('make');
    } catch (e) {
      if (e instanceof ApiError && e.code === 'unauthorized') {
        throw new Error('That did not work. Check the username, the recovery code and the PIN. After 10 wrong tries, sign-in is blocked for 15 minutes.');
      }
      throw e;
    } finally {
      if (keys) api.forget(keys.identity);
      wipeIdentity(keys?.identity);
      secret.fill(0);
    }
  });

  const make = () => run(async () => {
    const old = prover.current;
    if (!old) { setStep('ask'); return; }
    const out = await moveToNewPasskey(old, normalizePin(pin), made);
    if (!out) {
      setConfirm(true);
      throw new Error(`Almost done. Tap “Confirm with ${UNLOCK}” to finish.`);
    }
    prover.current = null;
    wipeIdentity(old);
    setPin('');
    let me;
    try {
      me = await api.whoami(out.next, { ticket: out.ticket });
    } catch {
      api.forget(out.next);
      wipeIdentity(out.next);
      onBack('Your account has moved to the new passkey on this device. Sign in with it and your PIN.');
      return;
    }
    onEnter(out.next, me, { name: 'recovery', back: { destroyed: out.destroyed } }, { credentialId: out.credentialId, checked: true });
  });

  if (step === 'make') {
    return (
      <section class="screen">
        <Brand onHome={() => { if (!busy) { drop(); onBack(); } }} />
        <h1 class="title">Make a new passkey</h1>
        <p class="lede">The recovery code and PIN are right. To finish, the account moves to a new passkey on this device.</p>
        <ul class="points">
          <li>Your username, your contacts and your PIN stay the same.</li>
          <li>Unread messages to or from you, and unused invitations, are deleted.</li>
          <li>Your old passkey and this recovery code stop working.</li>
        </ul>
        <Notice>{error}</Notice>
        <Btn busy={busy} onClick={make}>{confirm ? `Confirm with ${UNLOCK}` : 'Make a new passkey'}</Btn>
        <Btn kind="secondary" disabled={busy} onClick={() => { drop(); onBack(); }}>Cancel: change nothing</Btn>
      </section>
    );
  }
  return (
    <section class="screen">
      <Brand onHome={() => { if (!busy) { drop(); onBack(); } }} />
      <h1 class="title">Recover your account</h1>
      <p class="lede">For an account whose passkey is gone, if you saved a recovery code for it.</p>
      <Field label="Username" value={name} onInput={setName} maxLength={24} />
      <Field label="Recovery code" value={code} onInput={setCode} mono multiline rows={3} maxLength={120} hint="52 letters and digits. Spaces and capitals do not matter." action={<PasteButton onPaste={setCode} />} />
      <Field label="PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} onEnter={check} />
      <p class="hint">After 10 wrong tries, sign-in is blocked for 15 minutes.</p>
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!name || !code || !pin} onClick={check}>Continue</Btn>
      <Back go={() => onBack()}>Back to sign in</Back>
    </section>
  );
}

/**
 * The recovery code of a passkey account: shown only when asked for, after a
 * glance at the passkey, and never kept by the app or told to the server. The
 * same screen replaces the passkey (and with it the code) for someone who
 * thinks theirs has been seen, and greets an account that has just been recovered.
 */
function RecoveryCode({ session, go, rekey, alive, proofFailed, proofPassed, back }) {
  const [mode, setMode] = useState(back ? 'back' : 'intro'); // 'intro', 'shown', 'renew', 'renewed', 'back'
  const [code, setCode] = useState('');
  const [pin, setPin] = useState('');
  const [proved, setProved] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [destroyed, setDestroyed] = useState(back?.destroyed ?? 0);
  const prover = useRef(null); // the keys in force, made again from the passkey and the PIN
  const ticket = useRef(null);
  const made = useRef(null);
  const { busy, error, run: runAction, setError } = useAction();
  const working = useRef(false); // one thing at a time, and nothing is forgotten under a request that is on its way
  const run = async (fn) => {
    if (working.current) return undefined;
    working.current = true;
    try { return await runAction(fn); } finally { working.current = false; }
  };
  const name = session.me.codename;
  /** A PIN try that was counted and came out right is given back with the next signed request. */
  const giveBack = (t) => { if (t) api.whoami(session.identity, { ticket: t }).catch(() => {}); };
  const drop = () => {
    wipeIdentity(prover.current);
    prover.current = null;
    giveBack(ticket.current);
    ticket.current = null;
    dropUnused(made);
  };
  const unprove = () => { drop(); setPin(''); setProved(false); setConfirm(false); };
  useForgetful(() => { if (!working.current) unprove(); });
  useEffect(() => drop, []);
  // The code leaves the screen by itself: after a minute, or when the app is put away.
  useEffect(() => {
    if (mode !== 'shown') return undefined;
    const hide = () => { setCode(''); setMode('intro'); };
    const onVisibility = () => { if (document.hidden) hide(); };
    const timer = setTimeout(hide, RECOVERY_SHOWN_MS);
    document.addEventListener('visibilitychange', onVisibility);
    addEventListener('pagehide', hide);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisibility);
      removeEventListener('pagehide', hide);
    };
  }, [mode]);

  // (any passkey: every passkey account's keys are made with the server's part now, whenever its passkey was made)
  if (!session.passkey) {
    return (
      <section class="screen">
        <h1 class="title">Recovery code</h1>
        <p class="lede">Only an account that signs in with a passkey and a PIN has a recovery code.</p>
        <Back go={go} />
      </section>
    );
  }

  // A glance is not enough to see the code (a phone's passcode can stand in
  // for a face): the PIN is asked for too, and checked by making the keys in force again.
  const show = () => run(async () => {
    const identity = session.identity;
    const typed = normalizePin(pin);
    if (!PIN_SHAPE.test(typed)) throw new Error(`Enter your PIN (${MIN_PIN} to ${MAX_PIN} letters or digits).`);
    const { secret } = await usePasskey({ credentialId: session.passkey.credentialId });
    let keys = null;
    try {
      try {
        keys = await keysAgain(session, secret, typed);
      } catch (e) {
        if (refusal(e)) throw e; // out of tries, or no connection: not a wrong PIN
      }
      if (!alive(identity)) return;
      if (!keys || !sameKeys(keys.identity, identity)) {
        const refused = proofFailed('That is not your PIN.');
        if (refused) throw refused;
        return; // third miss: signed out
      }
      proofPassed();
      giveBack(keys.ticket);
      setPin('');
      setCode(recoveryCode(secret));
      setMode('shown');
    } finally {
      secret.fill(0);
      wipeIdentity(keys?.identity);
    }
  });

  // First tap: the PIN is checked, by making the keys in force again.
  const prove = () => run(async () => {
    const identity = session.identity;
    const typed = normalizePin(pin);
    if (!PIN_SHAPE.test(typed)) throw new Error(`Enter your PIN (${MIN_PIN} to ${MAX_PIN} letters or digits).`);
    const { secret } = await usePasskey({ credentialId: session.passkey.credentialId });
    let keys = null;
    try {
      try {
        keys = await keysAgain(session, secret, typed);
      } catch (e) {
        if (refusal(e)) throw e; // out of tries, or no connection: not a wrong PIN
      }
      if (!alive(identity)) return;
      if (!keys || !sameKeys(keys.identity, identity)) {
        const refused = proofFailed('That is not your PIN.');
        if (refused) throw refused;
        return; // third miss: signed out
      }
      proofPassed();
      drop();
      prover.current = keys.identity;
      ticket.current = keys.ticket;
      keys = null;
      setProved(true);
    } finally {
      secret.fill(0);
      wipeIdentity(keys?.identity);
    }
  });

  // Second tap: the new passkey is made and the account moves to it.
  const make = () => run(async () => {
    const old = prover.current;
    if (!old) { unprove(); return; }
    const before = session.passkey.credentialId;
    const out = await moveToNewPasskey(old, normalizePin(pin), made, ticket.current);
    if (!out) {
      setConfirm(true);
      throw new Error(`Almost done. Tap “Confirm with ${UNLOCK}” to finish.`);
    }
    ticket.current = null;
    prover.current = null;
    wipeIdentity(old);
    await rekey(out.next, { credentialId: out.credentialId, checked: true }, out.ticket);
    forgetPasskey(before); // (where the device can be told: it opens nothing now)
    setPin(''); setProved(false); setConfirm(false);
    setDestroyed(out.destroyed);
    setMode('renewed');
  });

  if (mode === 'shown') {
    return (
      <section class="screen">
        <h1 class="title">Your recovery code</h1>
        <p class="recovery" aria-label="Recovery code">
          {code.split(' ').map((group, i) => <span key={i}>{group}</span>)}
        </p>
        <CopyButton text={code} kind="secondary" />
        <p class="hint">
          Write it down, or copy it into a password manager. Keep it away from your PIN. It leaves this screen after one minute, or when you switch apps.
          Copying puts it on this device’s clipboard: paste it where you keep it, then copy something else.
        </p>
        <Btn onClick={() => { setCode(''); setMode('intro'); }}>Done</Btn>
      </section>
    );
  }
  if (mode === 'back' || mode === 'renewed') {
    return (
      <section class="screen">
        <h1 class="title">{mode === 'back' ? 'You are back in' : 'New passkey made'}</h1>
        <p class="lede">
          {mode === 'back'
            ? `${name} now signs in with the new passkey on this device and the same PIN. The recovery code you used no longer works.`
            : 'Your old recovery code no longer works, and neither does your old passkey. If this device still lists the old passkey, it opens nothing and you can delete it.'}
          {' '}Your security code has changed too: tell your contacts, so they can compare it again.
          {lostUnread(destroyed)}
        </p>
        <Field label="PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} onEnter={show} hint="To show the new code." />
        <Notice>{error}</Notice>
        <Btn busy={busy} disabled={!pin} onClick={show}>{mode === 'back' ? 'Save a new recovery code' : 'Show my new recovery code'}</Btn>
        <Btn kind="secondary" disabled={busy} onClick={() => go('home')}>Go to Messages</Btn>
      </section>
    );
  }
  if (mode === 'renew') {
    return (
      <section class="screen">
        <h1 class="title">Make a new passkey</h1>
        <p class="lede">Your account moves to a new passkey on this device. The recovery code you have now stops working, and you can save a new one.</p>
        <ul class="points">
          <li>Your username, your contacts and your PIN stay the same.</li>
          <li>Unread messages to or from you, and unused invitations, are deleted.</li>
          <li>Your security code changes: tell your contacts.</li>
        </ul>
        {proved
          ? <p class="info" role="status">PIN checked. One more tap makes the new passkey.</p>
          : <Field label="PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} onEnter={prove} />}
        <Notice>{error}</Notice>
        {proved
          ? <Btn busy={busy} onClick={make}>{confirm ? `Confirm with ${UNLOCK}` : 'Make the new passkey'}</Btn>
          : <Btn busy={busy} disabled={!pin} onClick={prove}>Continue</Btn>}
        <Btn kind="secondary" disabled={busy} onClick={() => { unprove(); setError(''); setMode('intro'); }}>Cancel: change nothing</Btn>
      </section>
    );
  }
  return (
    <section class="screen">
      <h1 class="title">Recovery code</h1>
      <p class="lede">
        A recovery code is a copy of your passkey’s secret, written as 52 letters and digits. If your passkey is ever deleted, the code and your PIN get you back into {name}.
      </p>
      <ul class="points">
        <li>Keep it on paper or in a password manager, away from this device.</li>
        <li>It does not work without your PIN, so never keep the two together.</li>
        <li>The app does not save it, and the server is never told that you have one. You can show it again whenever you are signed in.</li>
        <li>Changing your PIN does not change the code.</li>
      </ul>
      <p class="info">
        <strong>The risk you take on.</strong> Anyone who has the code and your PIN can read your messages and act as you, possibly without you noticing.
        And with the code, your PIN is the only lock left: someone who finds the code can try PINs from anywhere, a few hundred a day. Use a long PIN with letters.
        If you would rather not carry that risk, go back: nothing has been made.
      </p>
      <Field label="PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} onEnter={show} />
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!pin} onClick={show}>Show my recovery code</Btn>
      <More title="Think someone has seen your code?">
        <p>Make a new passkey. The code you have now stops working, and you can save a new one.</p>
        <button type="button" class="link" onClick={() => { setError(''); setPin(''); setMode('renew'); }}>Make a new passkey</button>
      </More>
      <Back go={go} />
    </section>
  );
}

function Rekey({ session, go, rekey, alive, proofFailed, proofPassed }) {
  // fixed when the screen opens: after a switch-over the session has a passkey too
  const [changing] = useState(() => Boolean(session.passkey));
  // A passkey from before the server checked PINs keeps its old digits-only PIN guessable by
  // whoever holds the phone and the old security code, so the new PIN must
  // differ; and it must have a letter, which a PIN from that time never had.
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
      await rekey(next, { credentialId, checked: Boolean(checked) }, fresh.ticket);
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
        <h1 class="title">{changing ? 'PIN changed' : 'Sign-in changed'}</h1>
        <p class="lede">
          {changing ? 'Your old PIN no longer works.' : `Your passphrase no longer works. From now on you sign in with your PIN and ${UNLOCK}.`}
          {' '}Your security code has changed too: tell your contact, so they can compare it again.
          {done.destroyed > 0 && ` ${done.destroyed === 1 ? 'One unread message was' : `${done.destroyed} unread messages were`} deleted. Send again if it mattered.`}
        </p>
        <Btn onClick={() => go('home')}>Done</Btn>
      </section>
    );
  }
  return (
    <section class="screen">
      <h1 class="title">{changing ? 'Change PIN' : `Switch to ${UNLOCK_A} and a PIN`}</h1>
      <p class="lede">
        {changing ? 'Unread messages to or from you, and unused invitations, will be deleted.' : 'Same username and contacts. Unread messages to or from you, and unused invitations, will be deleted.'}
      </p>
      {changing
        ? <Field label="Current PIN" value={current} onInput={setCurrent} masked maxLength={MAX_PIN + 4} />
        : <Field label="Current passphrase" value={current} onInput={setCurrent} masked maxLength={2000} action={<PasteButton onPaste={setCurrent} />} />}
      <Field label="New PIN" value={pin} onInput={setPin} masked maxLength={MAX_PIN + 4} hint={needsLetter ? PIN_HINT_LETTER : PIN_HINT} />
      <Field label="Repeat new PIN" value={again} onInput={setAgain} masked maxLength={MAX_PIN + 4} onEnter={submit} />
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!current || !pin || !again} onClick={submit}>
        {confirm ? `Confirm with ${UNLOCK}` : changing ? 'Change PIN' : 'Switch'}
      </Btn>
      <Back go={go} />
    </section>
  );
}

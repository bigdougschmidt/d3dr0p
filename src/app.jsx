// D3Dr0p web app. One page, no storage: keys live in memory only and are
// wiped on lock, on idle and when the tab has been away too long.
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { ApiError, createClient } from '../core/client.js';
import {
  deriveIdentity, deriveIdentityFromPasskey, wipeIdentity, passphraseProblem, pinProblem, normalizePassphrase,
  normalizePin, normalizeCodename, parseEnvelope, utf8, MIN_PASSPHRASE, MIN_PIN, MAX_PIN, CODENAME_RE, MAX_MESSAGE_BYTES,
} from '../core/crypto.js';
import { OTHER_IOS_BROWSER, UNLOCK, createPasskey, forgetPasskey, passkeysAvailable, usePasskey } from './passkey.js';
import { Btn, CopyButton, Field, Logo, Notice, PasteButton, Rows, Stamp, TextButton, Wire } from './kit.jsx';
import { BURN_METHODS, countersign, explain, suggestCodename, until, when } from './lingo.js';

const api = createClient();
const IDLE_LOCK_MS = 5 * 60 * 1000;
const AWAY_LOCK_MS = 2 * 60 * 1000;
const FORGET_IDLE_MS = 2 * 60 * 1000; // typed-but-unused cover keys are cleared after this
const FORGET_AWAY_MS = 60 * 1000;
const BURN_WINDOW_MS = 10 * 60 * 1000;
const MAX_CHARS = 1000;
const PUBLIC_VIEWS = ['gate', 'enlist'];
const UNLOCK_CAPS = UNLOCK.toUpperCase();
/** A private copy of an identity's keys, for one operation that must outlive a lock. */
const copyIdentity = (id) => ({ ...id, encPriv: id.encPriv.slice(), sigPriv: id.sigPriv.slice() });
const RANK = { admin: 'station chief', handler: 'handler', operative: 'operative' };
/** Chiefs and handlers bring people in; operatives do not. */
const recruits = (me) => me.role === 'admin' || me.role === 'handler';
const SafariNote = () => (OTHER_IOS_BROWSER
  ? <p class="banner">On iPhone, {UNLOCK} sign-in is only proven in Safari. If it misbehaves in this browser, open this page in Safari.</p>
  : null);
const sameKeys = (a, b) => a.sigPub.length === b.sigPub.length && a.sigPub.every((x, i) => x === b.sigPub[i]);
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
 * Before sign-in there is no session to lock, but a cover key may already be
 * sitting in a field. Clear it if the phone is left alone or the tab is put away.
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
 * or a whole package. Both ride after the "#", which browsers never send to a
 * server. The address bar is cleaned straight away.
 */
function readLink() {
  const join = location.hash.match(/^#join=([A-Za-z0-9_-]{16,128})$/);
  const pkg = location.hash.match(/^#(D3D1\.[0-9A-HJKMNP-TV-Z]{10}\.[A-Za-z0-9_-]{64,4000})$/);
  if (join || pkg) history.replaceState(null, '', location.pathname);
  return { invite: join ? join[1] : null, pkg: pkg ? pkg[1] : null };
}

/** The text that carries a package: a link back to this app with the package after the "#". */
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
    const check = () => { if (Date.now() - last > IDLE_LOCK_MS) lock('Safehouse locked after 5 quiet minutes.'); };
    const onVisibility = () => {
      if (document.hidden) hiddenAt = Date.now();
      else if (hiddenAt && Date.now() - hiddenAt > AWAY_LOCK_MS) lock('Safehouse locked while you were away.');
      else check();
    };
    // Leaving the page (closing the tab, following a link) burns an open message.
    const onLeave = () => {
      const s = sessionRef.current;
      if (s && openDropRef.current) api.burnDrop(s.identity, openDropRef.current, { keepalive: true }).catch(() => {});
    };
    // A page restored from the browser's back/forward cache comes back with
    // its old screen intact: lock it instead of showing it again.
    const onShow = (e) => { if (e.persisted) lock('Safehouse locked.'); else check(); };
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
    if (misses.current >= 3) { misses.current = 0; lock('Safehouse locked after three wrong tries.'); return null; }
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
    const me = await api.whoami(session.identity);
    setSession((s) => (s ? { ...s, me } : s));
    return me;
  };
  // True while the safehouse is open; with an identity, only while that same
  // sign-in is still the current one.
  const alive = (identity) => sessionRef.current !== null && (!identity || sessionRef.current.identity === identity);
  // Late callbacks from before a lock must not navigate anywhere.
  /** The station has accepted new keys for this operative: carry on with them. */
  const rekey = async (next, passkey) => {
    const now = sessionRef.current;
    if (!now) { wipeIdentity(next); return; } // locked meanwhile
    const old = now.identity;
    sessionRef.current = { ...now, identity: next, passkey }; // at once, so a lock from here on wipes the new keys
    setSession((s) => (s ? { ...s, identity: next, passkey } : s));
    wipeIdentity(old);
    try {
      const me = await api.whoami(next);
      setSession((s) => (s && s.identity === next ? { ...s, me } : s));
    } catch { /* the next screen refreshes it */ }
  };
  const go = (name, extra = {}) => {
    if (!alive() && !PUBLIC_VIEWS.includes(name)) return;
    setView({ name, ...extra });
  };
  const scrubReveal = () => setView((v) => (v.name === 'revealed' ? { ...v, drop: { ...v.drop, plaintext: '' } } : v));
  const clearPending = () => setPending(null);
  const ctx = { session, go, lock, refreshMe, openDropRef, alive, scrubReveal, pending, clearPending, rekey, proofFailed, proofPassed };
  const shown = !session && !PUBLIC_VIEWS.includes(view.name) ? 'gate' : view.name; // never a blank or stale screen when locked

  let screen;
  switch (shown) {
    case 'enlist': screen = <Enlist invite={view.invite} onDone={enter} onBack={() => go('gate')} />; break;
    case 'briefing': screen = <Briefing {...ctx} />; break;
    case 'home': screen = <Home {...ctx} />; break;
    case 'compose': screen = <Compose {...ctx} to={view.to} banner={view.banner} />; break;
    case 'sealed': screen = <Sealed {...ctx} drop={view.drop} />; break;
    case 'retrieve': screen = <Retrieve {...ctx} auto={view.auto} />; break;
    case 'revealed': screen = <Revealed {...ctx} drop={view.drop} />; break;
    case 'burned': screen = <Burned {...ctx} receipt={view.receipt} from={view.from} />; break;
    case 'ledger': screen = <Ledger {...ctx} />; break;
    case 'recruit': screen = <Recruit {...ctx} />; break;
    case 'keys': screen = <Rekey {...ctx} />; break;
    default: screen = <Gate flash={flash} waiting={Boolean(pending)} onEnter={enter} onEnlist={() => go('enlist', { invite: '' })} />;
  }

  return (
    <div class="shell">
      {session && (
        <header class="bar">
          <button type="button" class="bar-home" onClick={() => view.name !== 'revealed' && go('home')} aria-label="Safehouse">
            <Logo small />
          </button>
          <span class="bar-who">
            <span class="bar-name">{session.me.codename}</span>
            <span class="bar-role">{RANK[session.me.role] ?? 'operative'}</span>
          </span>
          <button type="button" class="btn btn-ghost btn-lock" onClick={() => lock('Safehouse locked.')}>LOCK</button>
        </header>
      )}
      <main class="stage" key={view.name}>{screen}</main>
      <footer class="foot">
        <span>Novelty item. Not for actual espionage.</span>
        <a href="/agents">For AI agents</a>
      </footer>
    </div>
  );
}

// ---------------------------------------------------------------------------

function Gate({ flash, waiting, onEnter, onEnlist }) {
  const [mode, setMode] = useState(passkeysAvailable() ? 'passkey' : 'coverkey');
  const [codename, setCodename] = useState('');
  const [key, setKey] = useState('');
  const [pin, setPin] = useState('');
  const [sign] = useState(countersign);
  const { busy, error, run, setError } = useAction();
  useForgetful(() => { setKey(''); setPin(''); });
  const go = waiting ? 'ENTER & OPEN THE PACKAGE' : 'ENTER THE SAFEHOUSE';
  const signIn = waiting ? 'SIGN IN & OPEN THE PACKAGE' : `SIGN IN WITH ${UNLOCK_CAPS}`;

  // Passkey: the device hands over the codename and a secret after Face ID;
  // the PIN turns that secret into the keys. Nothing else is typed.
  const unlock = () => run(async () => {
    const digits = normalizePin(pin);
    if (!/^\d+$/.test(digits) || digits.length < MIN_PIN || digits.length > MAX_PIN) {
      throw new Error(`Enter your PIN first (${MIN_PIN} to ${MAX_PIN} digits).`);
    }
    let found;
    try {
      found = await usePasskey();
    } catch (e) {
      // The phone's own sheet (QR code, security key...) is what appears when
      // it holds no D3Dr0p passkey: say so, and point at the way in.
      if (e.cancelled) {
        throw new Error(`No D3Dr0p passkey answered on this phone. If this phone has never been set up, use SET UP THIS PHONE below: the QR code and security key choices your phone offers cannot help. If you only cancelled, try again.`);
      }
      throw e;
    }
    const { codename: name, credentialId, secret } = found;
    let identity;
    try {
      if (!name) throw new Error('That passkey does not belong to a D3Dr0p operative.');
      identity = await deriveIdentityFromPasskey(name, secret, digits);
      const me = await api.whoami(identity);
      setPin('');
      onEnter(identity, me, undefined, { credentialId });
    } catch (e) {
      wipeIdentity(identity);
      if (e instanceof ApiError && e.code === 'unauthorized') {
        throw new Error(`Control does not recognise that PIN for ${name}. After ten wrong tries a codename is refused for 15 minutes, right PIN or not.`);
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

  return (
    <section class="card card-dark">
      <div class="masthead">
        <Logo />
        <p class="tagline">Dead drops for the digitally discreet.</p>
      </div>
      <Wire text={flash || (waiting ? 'A package is waiting. Identify yourself to open it.' : 'Identify yourself.')} />
      <SafariNote />
      {mode === 'passkey' ? (
        <>
          <h2 class="subhead">Already set up on this phone</h2>
          <Field
            label="PIN"
            value={pin}
            onInput={setPin}
            masked
            numeric
            maxLength={MAX_PIN + 4}
            onEnter={unlock}
            hint={`Your PIN, then ${UNLOCK}. The PIN is never stored and never sent.`}
          />
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!pin} onClick={unlock}>{signIn}</Btn>
          <div class="door-new">
            <h2 class="subhead">First time on this phone</h2>
            <p class="hint">You need an invitation. It arrives as a link in a text message: tap it, or paste its code on the next screen, and this phone is ready in a minute.</p>
            <Btn kind="ghost" onClick={onEnlist}>SET UP THIS PHONE</Btn>
          </div>
          <button type="button" class="link link-block" onClick={() => { setMode('coverkey'); setError(''); }}>Signed up with a cover key? Use it instead →</button>
        </>
      ) : (
        <>
          <Field label="Codename" value={codename} onInput={setCodename} maxLength={24} onEnter={submit} />
          <Field
            label="Cover key"
            value={key}
            onInput={setKey}
            masked
            maxLength={2000}
            onEnter={submit}
            action={<PasteButton onPaste={setKey} />}
            hint="Never stored, never sent. You enter it every time."
          />
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!codename || !key} onClick={submit}>{go}</Btn>
          {passkeysAvailable() && (
            <button type="button" class="link link-block" onClick={() => { setMode('passkey'); setError(''); }}>← Use {UNLOCK} and a PIN</button>
          )}
          <button type="button" class="link link-block" onClick={onEnlist}>Holding an invitation? Report for enlistment →</button>
        </>
      )}
      <p class="countersign">Today's countersign: “{sign}”</p>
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

function Enlist({ invite: initial, onDone, onBack }) {
  const [mode, setMode] = useState(passkeysAvailable() ? 'passkey' : 'coverkey');
  const [invite, setInvite] = useState(initial ?? '');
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

  const checkedName = () => {
    const name = normalizeCodename(codename);
    if (!CODENAME_RE.test(name)) throw new Error('Codename: 3 to 24 letters, digits, - or _ (must start with a letter or digit).');
    return name;
  };

  const withPasskey = () => run(async () => {
    const name = checkedName();
    const digits = checkedPin(pin, pinAgain);
    if (made.current && made.current.codename !== name) {
      // A passkey made for a codename that was then changed is of no use,
      // unless the station may already have enlisted it (an answer was lost).
      if (!made.current.unsure) forgetPasskey(made.current.credentialId);
      made.current = null;
    }
    if (!made.current) made.current = { codename: name, ...(await createPasskey(name)) };
    const { credentialId } = made.current;
    const secret = await freshSecret(made.current);
    if (!secret) {
      setConfirm(true);
      throw new Error(`Passkey created. One more glance to finish: tap CONFIRM WITH ${UNLOCK_CAPS}.`);
    }
    let identity;
    let entered = false;
    try {
      identity = await deriveIdentityFromPasskey(name, secret, digits);
      // Until the station says a clear no, this passkey may belong to an
      // enlisted operative (an answer can be lost on the way back).
      made.current.unsure = true;
      try {
        await api.enroll(identity, { invite: invite.trim() });
      } catch (e) {
        const refused = e instanceof ApiError && (e.code === 'invalid_invite' || e.code === 'codename_taken');
        if (!refused) throw e;
        // Refused, but perhaps only because an earlier try did go through and
        // its answer was lost: if the station knows these keys, we are in.
        try {
          await api.whoami(identity);
        } catch (probe) {
          if (probe instanceof ApiError && probe.code === 'unauthorized') made.current.unsure = false; // a clear no, twice
          throw e;
        }
      }
      const me = await api.whoami(identity);
      setPin(''); setPinAgain('');
      made.current = null;
      entered = true;
      onDone(identity, me, { name: 'briefing' }, { credentialId });
    } finally {
      secret.fill(0);
      if (!entered) wipeIdentity(identity);
    }
  });

  const withCoverKey = () => run(async () => {
    const name = checkedName();
    const problem = passphraseProblem(key);
    if (problem) throw new Error(problem);
    if (normalizePassphrase(key) !== normalizePassphrase(again)) throw new Error('The two cover keys do not match.');
    const identity = await deriveIdentity(name, key);
    try {
      await api.enroll(identity, { invite: invite.trim() });
      const me = await api.whoami(identity);
      setKey(''); setAgain('');
      onDone(identity, me, { name: 'briefing' });
    } catch (e) { wipeIdentity(identity); throw e; }
  });

  const passkey = mode === 'passkey';
  return (
    <section class="card card-dark">
      <div class="masthead masthead-tight"><Logo small /><Stamp tone="amber">ENLISTMENT</Stamp></div>
      <Wire text={passkey
        ? `A new recruit. Keep the codename or change it, choose a PIN, and ${UNLOCK} does the rest. We never learn your PIN, so we can never remind you of it.`
        : 'A new recruit. Choose a codename and a cover key. We never learn your cover key, so we can never remind you of it.'} />
      <SafariNote />
      <Field
        label="Invitation code"
        value={invite}
        onInput={(v) => setInvite(inviteFrom(v))}
        maxLength={300}
        mono
        action={<PasteButton onPaste={(t) => setInvite(inviteFrom(t))} />}
        hint={invite ? undefined : 'No invitation? It comes as a link by text from whoever is bringing you in. Tap that link, or paste it here.'}
      />
      <Field
        label="Codename"
        value={codename}
        onInput={(v) => { setCodename(v); setError(''); setConfirm(false); }}
        maxLength={24}
        action={<button type="button" class="link" onClick={() => { setCodename(suggestCodename()); setConfirm(false); }}>ANOTHER</button>}
        hint="What your contact will know you as. Not your real name."
      />
      {passkey ? (
        <>
          <Field label="PIN" value={pin} onInput={setPin} masked numeric maxLength={MAX_PIN + 4} hint={`${MIN_PIN} to ${MAX_PIN} digits. Not your phone's passcode.`} />
          <Field label="PIN, once more" value={pinAgain} onInput={setPinAgain} masked numeric maxLength={MAX_PIN + 4} onEnter={withPasskey} />
          <p class="tradecraft">
            <strong>Tradecraft.</strong> Your keys are made from two things together: a passkey this device keeps
            behind {UNLOCK}, and your PIN. Someone holding your unlocked phone still needs the PIN; someone who
            knows the PIN still needs the phone. Forget the PIN, or lose every device that holds the passkey, and
            this identity is gone for good.
          </p>
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!invite || !codename || !pin || !pinAgain} onClick={withPasskey}>
            {confirm ? `CONFIRM WITH ${UNLOCK_CAPS}` : 'ENLIST'}
          </Btn>
          <button type="button" class="link link-block" onClick={() => { setMode('coverkey'); setError(''); }}>Use a long cover key instead →</button>
        </>
      ) : (
        <>
          <Field
            label="Cover key"
            value={key}
            onInput={setKey}
            masked
            maxLength={2000}
            action={<PasteButton onPaste={setKey} />}
            hint={`${len} / ${MIN_PASSPHRASE} characters minimum`}
          />
          <div class={`meter ${len >= MIN_PASSPHRASE ? 'meter-ok' : ''}`} aria-hidden="true">
            <span style={{ width: `${Math.min(100, (len / MIN_PASSPHRASE) * 100)}%` }} />
          </div>
          <p class="tradecraft">
            <strong>Tradecraft.</strong> Pick something long that hides in plain sight: the full web address of an
            obscure page you can always find again, plus a twist only you know (an extra word, a changed number). A
            famous page on its own can be guessed. Lose the key and this identity is gone for good.
          </p>
          <Field label="Cover key, once more" value={again} onInput={setAgain} masked maxLength={2000} action={<PasteButton onPaste={setAgain} />} />
          <Notice>{error}</Notice>
          <Btn busy={busy} disabled={!invite || !codename || !key || !again} onClick={withCoverKey}>ENLIST</Btn>
          {passkeysAvailable() && (
            <button type="button" class="link link-block" onClick={() => { setMode('passkey'); setError(''); }}>← Use {UNLOCK} and a PIN</button>
          )}
        </>
      )}
      <button type="button" class="link link-block" onClick={onBack}>← Back to the door</button>
    </section>
  );
}

function Briefing({ session, go }) {
  const chief = recruits(session.me);
  return (
    <section class="card card-paper">
      <Stamp>BRIEFING</Stamp>
      <h1 class="paper-title">Welcome, {session.me.codename}.</h1>
      <ol class="rules">
        <li><strong>One message at a time.</strong> You write it, it is encrypted on this device, and one tap sends it to your contact by text.</li>
        <li><strong>Read, then burn.</strong> Once a message is read, its key is destroyed. The text left on the phone can never be opened again.</li>
        <li><strong>Nothing is kept.</strong> No inbox, no history, no saved logins. {session.passkey ? `Your PIN and ${UNLOCK} are asked for every time.` : 'Your cover key is asked for every time.'}</li>
        <li><strong>Leave no trace.</strong> Delete the scrambled texts from your Messages app when you are done.</li>
      </ol>
      <Btn onClick={() => go(chief ? 'recruit' : 'home')}>{chief ? 'RECRUIT YOUR FIRST CONTACT' : 'TO THE SAFEHOUSE'}</Btn>
    </section>
  );
}

function Home({ session, go, refreshMe, pending }) {
  const { me } = session;
  const [picked, setTarget] = useState('');
  // contacts can change after a refresh (a recruit just enlisted), so resolve the selection on every render
  const target = me.contacts.some((c) => c.codename === picked) ? picked : (me.contacts[0]?.codename ?? '');
  const { error, run } = useAction();
  useEffect(() => { run(refreshMe); }, []);
  const chief = recruits(me);
  const waiting = me.inbound_live;
  const status = me.contacts.length === 0
    ? (chief ? 'The safehouse is yours. You have no contacts yet: recruit one.' : 'Your handler has gone quiet. Stand by.')
    : waiting > 0
      ? `${waiting === 1 ? 'A package is' : `${waiting} packages are`} waiting for you. Check your texts.`
      : 'All quiet. No packages waiting for you.';

  return (
    <section class="card card-dark">
      <Wire text={status} />
      <Notice>{error}</Notice>
      {me.contacts.length > 0 && (
        <div class="contacts" role="radiogroup" aria-label="Contact">
          {me.contacts.map((c) => (
            <button
              type="button"
              role="radio"
              aria-checked={target === c.codename}
              class={`contact ${target === c.codename ? 'contact-on' : ''}`}
              key={c.codename}
              onClick={() => setTarget(c.codename)}
            >
              <span class="contact-name">{c.codename}</span>
              <span class="contact-kind">{c.kind === 'agent' ? 'AI agent' : 'operative'}</span>
              <span class="contact-seal">seal {c.fingerprint}</span>
            </button>
          ))}
        </div>
      )}
      {pending && <Btn onClick={() => go('retrieve')}>OPEN THE PACKAGE FROM YOUR LINK</Btn>}
      <Btn kind={pending ? 'ghost' : 'primary'} disabled={!target} onClick={() => go('compose', { to: target })}>MAKE A DROP</Btn>
      <Btn kind="paper" onClick={() => go('retrieve')}>RETRIEVE A DROP</Btn>
      <div class="split">
        <Btn kind="ghost" onClick={() => go('ledger')}>BURN LEDGER</Btn>
        {chief && <Btn kind="ghost" onClick={() => go('recruit')}>RECRUIT</Btn>}
      </div>
      <p class="seal-note">Your seal: {me.fingerprint}. Compare seals with your contact in person once, to be sure nobody is in the middle.</p>
      {(session.passkey || passkeysAvailable()) && (
        <button type="button" class="link link-block" onClick={() => go('keys')}>
          {session.passkey ? 'Change your PIN' : `Switch to ${UNLOCK} and a PIN →`}
        </button>
      )}
    </section>
  );
}

function Compose({ session, go, alive, refreshMe, to, banner }) {
  const contact = session.me.contacts.find((c) => c.codename === to);
  const [text, setText] = useState('');
  const [ttl, setTtl] = useState(86400);
  const { busy, error, run } = useAction();
  const bytes = utf8(text).length;
  const packageChars = 16 + Math.ceil(((48 + bytes) * 4) / 3);
  const texts = packageChars <= 160 ? 1 : Math.ceil(packageChars / 153);

  const tooLong = bytes > MAX_MESSAGE_BYTES; // accents, emoji and non-Latin scripts take several bytes each
  const seal = () => run(async () => {
    if (!text.trim()) throw new Error('There is nothing to encrypt.');
    if (tooLong) throw new Error('That message is too long for one drop. Trim it and try again.');
    const identity = session.identity;
    let drop;
    try {
      drop = await api.makeDrop(session.identity, {
        to: contact.codename, plaintext: text, ttlSeconds: ttl, contacts: session.me.contacts,
      });
    } catch (e) {
      // The contact re-keyed since this list was fetched: fetch their new key
      // (and seal) so the operative can check it and send again.
      if (e instanceof ApiError && e.code === 'stale_contact') { try { await refreshMe(); } catch { /* keep the first error */ } }
      throw e;
    }
    if (!alive(identity)) return; // locked (or someone else signed in) while sealing
    setText('');
    go('sealed', { drop });
  });

  if (!contact) return <section class="card card-dark"><Notice>No such contact.</Notice><Btn onClick={() => go('home')}>BACK</Btn></section>;
  return (
    <section class="card card-dark">
      {banner && <p class="banner">{banner}</p>}
      <Wire text={`Write it once, for ${contact.codename} only. It will not be kept.`} />
      <Field
        label={`Message for ${contact.codename}`}
        value={text}
        onInput={setText}
        multiline
        rows={7}
        prose
        maxLength={MAX_CHARS}
        hint={tooLong
          ? 'Too long for one drop. Trim it a little.'
          : `${text.length} / ${MAX_CHARS} characters · about ${texts} text${texts > 1 ? 's' : ''} long once encrypted`}
      />
      <div class="field">
        <div class="field-head"><span class="label">Self-destruct if unread after</span></div>
        <div class="chips" role="radiogroup" aria-label="Self-destruct timer">
          {TTLS.map((t) => (
            <button type="button" role="radio" aria-checked={ttl === t.seconds} class={`chip ${ttl === t.seconds ? 'chip-on' : ''}`} key={t.seconds} onClick={() => setTtl(t.seconds)}>
              {t.label}
            </button>
          ))}
        </div>
      </div>
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!text.trim() || tooLong} onClick={seal}>ENCRYPT &amp; SEAL</Btn>
      <button type="button" class="link link-block" onClick={() => go('home')}>← Abort</button>
    </section>
  );
}

function Sealed({ go, drop }) {
  const canShare = typeof navigator.share === 'function';
  const link = packageLink(drop.envelope);
  return (
    <section class="card card-dark">
      <div class="masthead masthead-tight"><Stamp tone="green">SEALED</Stamp><span class="dropid">DROP {drop.dropId}</span></div>
      <Wire text={`Package sealed. Text it to ${drop.to}: one tap opens it on their side. To everyone else it is line noise.`} />
      <TextButton text={link}>SEND BY TEXT</TextButton>
      <div class="split">
        <CopyButton text={link} kind="ghost">COPY LINK</CopyButton>
        {canShare && (
          <Btn kind="ghost" onClick={() => navigator.share({ text: link }).catch(() => {})}>SHARE…</Btn>
        )}
      </div>
      <pre class="package package-small" aria-label="Encrypted package link">{link}</pre>
      <Rows items={[
        ['Burns unread in', until(drop.expiresAt)],
        ['Fragment seal', drop.fingerprint],
      ]} />
      <p class="hint">Your words are already gone from this device. You will see when it is read, and when it burns, in the burn ledger.</p>
      <Btn kind="ghost" onClick={() => go('home')}>DONE · WIPE THIS SCREEN</Btn>
    </section>
  );
}

function Retrieve({ session, go, openDropRef, alive, pending, clearPending, auto, proofFailed, proofPassed }) {
  const [pkg, setPkg] = useState(pending ?? '');
  const [key, setKey] = useState('');
  const { busy, error, run } = useAction();

  /** Fetch the fragment (the burn clock starts here), decrypt, show. `signer` holds the keys to use. */
  const open = async (signer, text) => {
    const identity = session.identity;
    let drop;
    try {
      drop = await api.revealDrop(signer, text, { contacts: session.me.contacts });
    } catch (e) {
      // a package that is gone for good should not keep being offered
      if (e instanceof ApiError && (e.code === 'burned' || e.code === 'not_found')) clearPending();
      throw e;
    }
    if (!alive(identity)) {
      // The safehouse locked while the package was being opened: destroy it rather than show it.
      await api.burnDrop(signer, drop.dropId).catch(() => {});
      return;
    }
    openDropRef.current = drop.dropId;
    clearPending();
    setPkg(''); setKey('');
    go('revealed', { drop });
  };

  // Inside the safehouse every reveal asks for proof again: the cover key, or
  // the PIN and a glance. An open safehouse on its own reads nothing.
  const reveal = () => run(async () => {
    parseEnvelope(pkg); // fail early, before the burn clock can start
    let proof = null;
    if (session.passkey) {
      // PIN and a glance, exactly as at the door: the keys are made again
      // from scratch and must come out the same.
      const { secret } = await usePasskey({ credentialId: session.passkey.credentialId });
      try { proof = await deriveIdentityFromPasskey(session.identity.codename, secret, key); } catch { /* not a possible PIN */ } finally { secret.fill(0); }
    } else {
      try { proof = await deriveIdentity(session.identity.codename, key); } catch { /* not a possible cover key */ }
    }
    try {
      if (!alive(session.identity)) return; // locked while proving: the package stays unopened
      if (!proof || !sameKeys(proof, session.identity)) {
        const refusal = proofFailed(session.passkey ? 'That is not your PIN.' : 'That is not your cover key.');
        if (refusal) throw refusal;
        return; // third miss: the safehouse has locked
      }
      proofPassed();
      await open(proof, pkg);
    } finally { wipeIdentity(proof); }
  });

  // Arrived by tapping a package link and just signed in for it: that
  // sign-in was the proof, so the package opens without asking again.
  useEffect(() => {
    if (!auto || !pending) return;
    run(async () => {
      parseEnvelope(pending);
      // Its own copy of the keys, so a lock that lands mid-open can still burn the package.
      const proof = copyIdentity(session.identity);
      try { await open(proof, pending); } finally { wipeIdentity(proof); }
    });
  }, []);
  // A link tapped while this screen is already showing fills the field.
  useEffect(() => { if (pending) setPkg(pending); }, [pending]);

  if (auto && pending && !error) {
    return <section class="card card-dark"><Wire text="Opening the package…" /></section>;
  }
  return (
    <section class="card card-dark">
      <Wire text={pending ? 'The package from your link is loaded. Prove it is really you.' : 'Paste the package or its link exactly as it arrived. Then prove it is really you.'} />
      <Field label="Package" value={pkg} onInput={setPkg} multiline rows={5} mono maxLength={8000} placeholder="D3D1.…" action={<PasteButton onPaste={setPkg} />} />
      {session.passkey
        ? <Field label="PIN" value={key} onInput={setKey} masked numeric maxLength={MAX_PIN + 4} onEnter={reveal} />
        : <Field label="Cover key" value={key} onInput={setKey} masked maxLength={2000} onEnter={reveal} action={<PasteButton onPaste={setKey} />} />}
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!pkg.trim() || !key} onClick={reveal}>
        {session.passkey ? `DECRYPT WITH ${UNLOCK_CAPS}` : 'DECRYPT'}
      </Btn>
      <button type="button" class="link link-block" onClick={() => go('home')}>← Back</button>
    </section>
  );
}

function Revealed({ session, go, alive, drop, openDropRef, scrubReveal }) {
  // The countdown follows the station's deadline, not a local guess.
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
        new Promise((r) => setTimeout(r, 1700)), // let the paper finish burning
      ]);
      if (!alive(session.identity)) return; // locked meanwhile; the lock already cleared the screen
      openDropRef.current = null;
      if (thenReply) {
        go('compose', { to: drop.from, banner: `Previous package destroyed at ${when(receipt.burned_at)}. Nothing remains.` });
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
        if (Date.now() - lastTry.current > 5000) burn(false); // and keep trying until the station confirms
      }
    }, 500);
    return () => clearInterval(timer);
  }, []);

  const secs = Math.max(0, Math.ceil(left / 1000));
  const canReply = session.me.contacts.some((c) => c.codename === drop.from);
  return (
    <section class="card card-bare">
      <div class={`paper ${burning ? 'paper-burning' : ''}`}>
        <div class="paper-head">
          <Stamp>EYES ONLY</Stamp>
          <span class="paper-meta">FROM {drop.from}<br />READ {when(drop.openedAt)}</span>
        </div>
        <p class="message">{drop.plaintext}</p>
        <span class="ember" aria-hidden="true" />
      </div>
      <div class="fuse" role="timer" aria-label="Time until self-destruct">
        <span class="fuse-bar"><span style={{ width: `${Math.max(0, Math.min(100, (left / BURN_WINDOW_MS) * 100))}%` }} /></span>
        <span class="fuse-text">Self-destructs in {Math.floor(secs / 60)}:{String(secs % 60).padStart(2, '0')}</span>
      </div>
      <Notice>{error}</Notice>
      {canReply && <Btn busy={burning} onClick={() => burn(true)}>BURN &amp; REPLY</Btn>}
      <Btn kind="danger" busy={burning} onClick={() => burn(false)}>BURN AFTER READING</Btn>
    </section>
  );
}

function Burned({ session, go, receipt, from }) {
  const canReply = session.me.contacts.some((c) => c.codename === from);
  return (
    <section class="card card-dark">
      <div class="masthead masthead-tight"><Stamp>DESTROYED</Stamp><span class="dropid">DROP {receipt.drop_id}</span></div>
      <Wire text="It never existed." />
      <Rows items={[
        ['Read', when(receipt.opened_at)],
        ['Destroyed', when(receipt.burned_at)],
        ['Method', BURN_METHODS[receipt.burn_method] ?? receipt.burn_method],
        ['Fragment seal', receipt.fingerprint],
      ]} />
      <p class="hint">
        The key fragment for this package has been erased. The scrambled text still sitting in your Messages app can
        never be opened again, by anyone. Delete it anyway: tidy agents leave nothing. {from} can see this receipt.
      </p>
      {canReply && <Btn onClick={() => go('compose', { to: from })}>REPLY TO {from.toUpperCase()}</Btn>}
      <Btn kind="ghost" onClick={() => go('home')}>BACK TO THE SAFEHOUSE</Btn>
    </section>
  );
}

function Ledger({ session, go }) {
  const [data, setData] = useState(null);
  const { busy, error, run } = useAction();
  const load = () => run(async () => setData(await api.receipts(session.identity)));
  useEffect(() => { load(); }, []);
  const act = (fn) => run(async () => { await fn(); setData(await api.receipts(session.identity)); });

  return (
    <section class="card card-dark">
      <div class="masthead masthead-tight"><Stamp tone="amber">BURN LEDGER</Stamp>
        <button type="button" class="link" onClick={load}>REFRESH</button>
      </div>
      <Wire text={data && data.sent.length === 0 ? 'No trail. As it should be.' : 'Every drop you made that still leaves a trace.'} />
      <Notice>{error}</Notice>
      {!data && busy && <p class="redacting">RETRIEVING</p>}
      {data?.sent.map((d) => (
        <article class={`receipt receipt-${d.status}`} key={d.drop_id}>
          <header>
            <span class="dropid">DROP {d.drop_id}</span>
            <Stamp tone={d.status === 'burned' ? 'red' : d.status === 'retrieved' ? 'amber' : 'green'}>
              {d.status === 'burned' ? 'ASH' : d.status === 'retrieved' ? 'READ' : 'IN PLAY'}
            </Stamp>
          </header>
          <Rows items={[
            ['To', d.to],
            ['Dropped', when(d.created_at)],
            ['Read', d.opened_at ? when(d.opened_at) : 'Not yet'],
            d.status === 'live' && ['Burns unread in', until(d.expires_at)],
            d.status === 'retrieved' && ['Burns in', until(d.burn_deadline)],
            d.burned_at && ['Destroyed', when(d.burned_at)],
            d.burned_at && ['Method', BURN_METHODS[d.burn_method] ?? d.burn_method],
            ['Fragment seal', d.fingerprint],
          ]} />
          {d.status === 'burned'
            ? <Btn kind="ghost" onClick={() => act(() => api.shredReceipt(session.identity, d.drop_id))}>SHRED THIS RECEIPT</Btn>
            : <Btn kind="danger" onClick={() => act(() => api.recallDrop(session.identity, d.drop_id))}>RECALL &amp; DESTROY</Btn>}
        </article>
      ))}
      {data && <p class="hint">Receipts shred themselves 24 hours after the burn. After that there is no record a drop was ever made.</p>}
      <Btn kind="ghost" onClick={() => go('home')}>BACK TO THE SAFEHOUSE</Btn>
    </section>
  );
}

function Recruit({ session, go, refreshMe }) {
  const { me } = session;
  const admin = me.role === 'admin';
  const [retiring, setRetiring] = useState('');
  const [what, setWhat] = useState('person'); // person | agent | handler
  const [label, setLabel] = useState('');
  const [fresh, setFresh] = useState(null);
  const [pending, setPending] = useState([]);
  const { busy, error, run } = useAction();
  const reload = async () => {
    setPending((await api.listInvites(session.identity)).invites);
    await refreshMe(); // a recruit may have enlisted, or a place in the circle changed
  };
  useEffect(() => { run(reload); }, []);

  const forge = () => run(async () => {
    setFresh(await api.createInvite(session.identity, what === 'handler' ? { grant: 'handler', label } : { kind: what === 'agent' ? 'agent' : 'human', label }));
    setLabel('');
    await reload();
  });
  const retire = (codename) => (retiring === codename
    ? run(async () => { await api.retireOperative(session.identity, codename); setRetiring(''); await refreshMe(); })
    : setRetiring(codename));
  const link = fresh && `${location.origin}/#join=${fresh.code}`;
  const agentSetup = fresh && [
    `curl -fsSO ${location.origin}/agent/d3dr0p.mjs`,
    `export D3DR0P_URL=${location.origin}`,
    'export D3DR0P_CODENAME=<pick-a-codename>',
    "export D3DR0P_PASSPHRASE='<40+ characters, kept secret>'",
    `node d3dr0p.mjs enroll --invite ${fresh.code}`,
  ].join('\n');
  const choices = [['person', 'My contact'], ['agent', 'An AI agent'], ...(admin ? [['handler', 'A new handler']] : [])];
  const left = me.circle ? me.circle.max - me.circle.used : null;
  const wire = what === 'handler'
    ? 'Commission a handler. They get a safehouse of their own and may recruit up to three contacts. You will not exchange drops with them or see who they bring in; you can only retire them.'
    : 'Forge a one-time invitation. It works once, for seven days, and links the recruit to you alone.';

  return (
    <section class="card card-dark">
      <div class="masthead masthead-tight"><Stamp tone="amber">RECRUITMENT</Stamp></div>
      <Wire text={wire} />
      <div class="chips" role="radiogroup" aria-label="Recruit type">
        {choices.map(([k, name]) => (
          <button type="button" role="radio" aria-checked={what === k} class={`chip ${what === k ? 'chip-on' : ''}`} key={k} onClick={() => { setWhat(k); setFresh(null); }}>{name}</button>
        ))}
      </div>
      {left !== null && <p class="hint">{left > 0 ? `${left} of ${me.circle.max} places left in your circle (open invitations count).` : 'Your circle is full. Retire a contact or revoke an invitation to free a place.'}</p>}
      <Field label="Note to self (optional)" value={label} onInput={setLabel} maxLength={40} hint="Only you see this. Avoid real names." />
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={left === 0} onClick={forge}>FORGE INVITATION</Btn>
      {fresh && fresh.kind === 'human' && (
        <div class="forged">
          <p class="hint">{fresh.grant === 'handler' ? 'Text this link to your new handler.' : 'Text this link to your recruit.'} It is shown only once.</p>
          <TextButton text={link}>SEND INVITATION BY TEXT</TextButton>
          <CopyButton text={link} kind="ghost">COPY INVITATION LINK</CopyButton>
          <pre class="package package-small">{link}</pre>
        </div>
      )}
      {fresh && fresh.kind === 'agent' && (
        <div class="forged">
          <p class="hint">Give these commands to the agent's operator. The invitation is shown only once. Full instructions are on the “For AI agents” page.</p>
          <pre class="package">{agentSetup}</pre>
          <CopyButton text={agentSetup}>COPY SETUP COMMANDS</CopyButton>
        </div>
      )}
      {pending.length > 0 && (
        <div class="pending">
          <h2 class="subhead">Open invitations</h2>
          {pending.map((i) => (
            <div class="pending-row" key={i.id}>
              <span>{i.grant === 'handler' ? 'Handler' : i.kind === 'agent' ? 'AI agent' : 'Contact'}{i.label ? ` · ${i.label}` : ''}<br /><small>expires in {until(i.expires_at)}</small></span>
              <button type="button" class="link" onClick={() => run(async () => { await api.revokeInvite(session.identity, i.id); await reload(); })}>REVOKE</button>
            </div>
          ))}
        </div>
      )}
      {me.contacts.length > 0 && (
        <div class="pending">
          <h2 class="subhead">Your contacts</h2>
          {me.contacts.map((c) => (
            <div class="pending-row" key={c.codename}>
              <span>{c.codename}<br /><small>{c.kind === 'agent' ? 'AI agent' : 'operative'}</small></span>
              <button type="button" class="link link-danger" onClick={() => retire(c.codename)}>
                {retiring === c.codename ? 'CONFIRM: ERASE THEM' : 'RETIRE'}
              </button>
            </div>
          ))}
          <p class="hint">Retiring erases an operative's identity, links and pending drops. Use it if their phone is lost or their PIN or cover key is compromised; then send them a new invitation.</p>
        </div>
      )}
      {admin && (me.members ?? []).length > 0 && (
        <div class="pending">
          <h2 class="subhead">Handlers you commissioned</h2>
          {me.members.map((m) => (
            <div class="pending-row" key={m.codename}>
              <span>{m.codename}<br /><small>handler</small></span>
              <button type="button" class="link link-danger" onClick={() => retire(m.codename)}>
                {retiring === m.codename ? 'CONFIRM: ERASE THEM AND THEIR CIRCLE' : 'RETIRE'}
              </button>
            </div>
          ))}
          <p class="hint">Retiring a handler also erases everyone they recruited.</p>
        </div>
      )}
      <Btn kind="ghost" onClick={() => go('home')}>BACK TO THE SAFEHOUSE</Btn>
    </section>
  );
}

/**
 * Change what this operative's keys are made from: move a cover-key identity
 * onto a passkey and PIN, or give a passkey identity a new PIN. Either way the
 * keys themselves change, so the station destroys every package in flight.
 */
function Rekey({ session, go, rekey, alive, proofFailed, proofPassed }) {
  // fixed when the screen opens: after a switch-over the session has a passkey too
  const [changing] = useState(() => Boolean(session.passkey));
  const [current, setCurrent] = useState(''); // the cover key or PIN in force now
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
    if (changing && normalizePin(current) === digits) throw new Error('That is the PIN you already have.');
    // The passkey step comes first: the phone only shows its prompt straight after a tap.
    let credentialId;
    let secret;
    if (changing) {
      ({ credentialId } = session.passkey);
      ({ secret } = await usePasskey({ credentialId }));
    } else {
      if (!made.current) made.current = await createPasskey(name);
      ({ credentialId } = made.current);
      secret = await freshSecret(made.current);
      if (!secret) {
        setConfirm(true);
        throw new Error(`Passkey created. One more glance to finish: tap CONFIRM WITH ${UNLOCK_CAPS}.`);
      }
    }
    let prover = null;
    let next;
    let adopted = false;
    try {
      // An open safehouse is not enough to change the locks: the keys in force
      // are made again from what the operative knows, and must come out the same.
      try {
        prover = changing ? await deriveIdentityFromPasskey(name, secret, current) : await deriveIdentity(name, current);
      } catch { /* not a possible PIN or cover key */ }
      if (!alive(identity)) return; // locked meanwhile: nothing was changed
      if (!prover || !sameKeys(prover, identity)) {
        const refusal = proofFailed(changing ? 'That is not your current PIN.' : 'That is not your cover key.');
        if (refusal) throw refusal;
        return; // third miss: the safehouse has locked
      }
      proofPassed();
      next = await deriveIdentityFromPasskey(name, secret, digits);
      if (!alive(identity)) return;
      let res;
      try {
        res = await api.rotateKeys(prover, next);
      } catch (e) {
        // If the answer was lost on the way back, the station may already have
        // the new keys (the old ones then stop working). Ask with the new ones.
        if (e instanceof ApiError && e.code !== 'unauthorized') throw e;
        try { await api.whoami(next); } catch { throw e; }
        res = { destroyed: 0 };
      }
      adopted = true;
      made.current = null;
      await rekey(next, { credentialId });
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
      <section class="card card-paper">
        <div><Stamp>RE-KEYED</Stamp></div>
        <h1 class="paper-title">{changing ? 'New PIN in force.' : `${UNLOCK} and PIN in force.`}</h1>
        <p class="paper-text">
          {changing ? 'Your old PIN no longer opens anything.' : 'Your cover key no longer opens anything. From now on: your PIN, then a glance.'}
          {' '}Your seal has changed, so tell your contact to expect a new one.
          {done.destroyed > 0 && ` ${done.destroyed === 1 ? 'One package in flight was' : `${done.destroyed} packages in flight were`} destroyed; send again if it mattered.`}
        </p>
        <Btn onClick={() => go('home')}>BACK TO THE SAFEHOUSE</Btn>
      </section>
    );
  }
  return (
    <section class="card card-dark">
      <Wire text={changing
        ? 'A new PIN means new keys. Anything still in flight to or from you will be destroyed.'
        : `Trade the long cover key for a PIN and ${UNLOCK}. Same codename, same contacts, new keys: anything still in flight to or from you will be destroyed.`} />
      {changing
        ? <Field label="Current PIN" value={current} onInput={setCurrent} masked numeric maxLength={MAX_PIN + 4} />
        : <Field label="Current cover key" value={current} onInput={setCurrent} masked maxLength={2000} action={<PasteButton onPaste={setCurrent} />} hint="One last time." />}
      <Field label="New PIN" value={pin} onInput={setPin} masked numeric maxLength={MAX_PIN + 4} hint={`${MIN_PIN} to ${MAX_PIN} digits. Not your phone's passcode.`} />
      <Field label="New PIN, once more" value={again} onInput={setAgain} masked numeric maxLength={MAX_PIN + 4} onEnter={submit} />
      <Notice>{error}</Notice>
      <Btn busy={busy} disabled={!current || !pin || !again} onClick={submit}>
        {confirm ? `CONFIRM WITH ${UNLOCK_CAPS}` : changing ? 'CHANGE PIN' : `SWITCH TO ${UNLOCK_CAPS} + PIN`}
      </Btn>
      <button type="button" class="link link-block" onClick={() => go('home')}>← Back</button>
    </section>
  );
}

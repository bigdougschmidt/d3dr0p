// Small UI kit: hardened inputs, buttons, CONTROL transmissions.
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';

const reducedMotion = () => globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;

// Attributes that tell the browser, the keyboard and password managers to keep
// their hands off. Fields also get a random name and never live inside a
// <form>, so there is nothing for autofill or "save password" to latch onto.
const HARDENED = {
  autocomplete: 'off',
  autocorrect: 'off',
  autocapitalize: 'none',
  spellcheck: false,
  'data-1p-ignore': 'true',
  'data-lpignore': 'true',
  'data-bwignore': 'true',
  'data-form-type': 'other',
};
const randomName = () => `f${crypto.getRandomValues(new Uint32Array(2)).join('')}`;

export function Logo({ small }) {
  return (
    <span class={`logo ${small ? 'logo-small' : ''}`} aria-label="D3Dr0p">
      <svg viewBox="0 0 48 48" aria-hidden="true">
        <circle cx="24" cy="24" r="19" fill="none" stroke="currentColor" stroke-width="2.5" stroke-dasharray="5 4" />
        <path d="M24 9c6 8 9.5 12.5 9.5 17.5a9.5 9.5 0 0 1-19 0C14.5 21.5 18 17 24 9z" fill="currentColor" />
        <path d="M24 2v7M24 39v7M2 24h7M39 24h7" stroke="currentColor" stroke-width="2.5" />
      </svg>
      <span class="logo-word">D3DR<span class="logo-zero">0</span>P</span>
    </span>
  );
}

/** A line from CONTROL, typed out teletype-style. */
export function Wire({ text, from = 'CONTROL' }) {
  const [shown, setShown] = useState(reducedMotion() ? text.length : 0);
  useEffect(() => {
    if (reducedMotion()) { setShown(text.length); return undefined; }
    let n = 0;
    setShown(0);
    const timer = setInterval(() => {
      n += 2;
      setShown(n);
      if (n >= text.length) clearInterval(timer);
    }, 16);
    return () => clearInterval(timer);
  }, [text]);
  return (
    <p class="wire" aria-label={`${from}: ${text}`}>
      <span class="wire-tag" aria-hidden="true">{from}</span>
      <span aria-hidden="true">
        {text.slice(0, shown)}
        <span class="wire-cursor" />
        <span class="wire-rest">{text.slice(shown)}</span>
      </span>
    </p>
  );
}

export function Field({
  label, hint, value, onInput, masked = false, multiline = false, rows = 4, maxLength, prose = false,
  placeholder, action, onEnter, inputRef, mono = false, numeric = false,
}) {
  const name = useMemo(randomName, []);
  const [reveal, setReveal] = useState(false);
  useEffect(() => { if (!value) setReveal(false); }, [value]); // a cleared secret is hidden again
  const cls = `input ${masked && !reveal ? 'masked' : ''} ${mono ? 'mono' : ''}`;
  const common = {
    ...HARDENED,
    // Message text keeps the phone's on-device autocorrect, but never browser
    // spellcheck (some desktop browsers send spellchecked text to a server).
    ...(prose ? { autocorrect: 'on', autocapitalize: 'sentences' } : {}),
    ...(numeric ? { inputmode: 'numeric' } : {}),
    id: name,
    name,
    class: cls,
    value,
    maxLength,
    placeholder,
    ref: inputRef,
    onInput: (e) => onInput(e.currentTarget.value),
  };
  return (
    <div class="field">
      <div class="field-head">
        <label for={name}>{label}</label>
        <span class="field-actions">
          {masked && (
            <button type="button" class="link" onClick={() => setReveal(!reveal)}>{reveal ? 'HIDE' : 'SHOW'}</button>
          )}
          {action}
        </span>
      </div>
      {multiline
        ? <textarea rows={rows} {...common} />
        : <input type="text" {...common} onKeyDown={(e) => { if (e.key === 'Enter' && onEnter) onEnter(); }} />}
      {hint && <p class="hint">{hint}</p>}
    </div>
  );
}

/** Button that pastes from the clipboard where the browser allows it. */
export function PasteButton({ onPaste }) {
  const [failed, setFailed] = useState(false);
  if (!navigator.clipboard?.readText) return null;
  return (
    <button
      type="button"
      class="link"
      onClick={async () => {
        try { onPaste(await navigator.clipboard.readText()); setFailed(false); } catch { setFailed(true); }
      }}
    >
      {failed ? 'PASTE BY HAND' : 'PASTE'}
    </button>
  );
}

export function Btn({ children, kind = 'primary', busy = false, disabled = false, onClick, wide = true }) {
  return (
    <button
      type="button"
      class={`btn btn-${kind} ${wide ? 'btn-wide' : ''}`}
      disabled={disabled || busy}
      aria-busy={busy}
      onClick={onClick}
    >
      {busy ? <span class="redacting">WORKING</span> : children}
    </button>
  );
}

/**
 * Opens the phone's Messages app with `text` already typed in, ready to send.
 * A plain link (not script), so it works under the strict content policy.
 */
export function TextButton({ text, children = 'SEND BY TEXT', kind = 'primary' }) {
  // iOS wants "sms:&body=", everything else "sms:?body=".
  const apple = /iPhone|iPad|iPod|Macintosh/.test(navigator.userAgent);
  return (
    <a class={`btn btn-${kind} btn-wide`} href={`sms:${apple ? '&' : '?'}body=${encodeURIComponent(text)}`}>
      {children}
    </a>
  );
}

export function CopyButton({ text, children = 'COPY', kind = 'primary' }) {
  const [done, setDone] = useState(false);
  const timer = useRef();
  useEffect(() => () => clearTimeout(timer.current), []);
  return (
    <Btn
      kind={kind}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          timer.current = setTimeout(() => setDone(false), 2500);
        } catch { setDone(false); }
      }}
    >
      {done ? 'COPIED ✓' : children}
    </Btn>
  );
}

export function Stamp({ children, tone = 'red' }) {
  return <span class={`stamp stamp-${tone}`}>{children}</span>;
}

export function Notice({ children }) {
  if (!children) return null;
  return <p class="notice" role="alert">{children}</p>;
}

export function Rows({ items }) {
  return (
    <dl class="rows">
      {items.filter(Boolean).map(([k, v]) => (
        <div class="row" key={k}><dt>{k}</dt><dd>{v}</dd></div>
      ))}
    </dl>
  );
}

// Small UI kit: hardened inputs and buttons.
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';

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
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 2c4.6 6 7.2 9.6 7.2 13.2a7.2 7.2 0 0 1-14.4 0C4.8 11.6 7.4 8 12 2z" fill="currentColor" />
      </svg>
      <span class="logo-word" aria-hidden="true">D3Dr0p</span>
    </span>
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
            <button type="button" class="link" onClick={() => setReveal(!reveal)}>{reveal ? 'Hide' : 'Show'}</button>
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
      {failed ? 'Paste by hand' : 'Paste'}
    </button>
  );
}

export function Btn({ children, kind = 'primary', busy = false, disabled = false, onClick, wide = true, compact = false }) {
  return (
    <button
      type="button"
      class={`btn btn-${kind} ${wide ? 'btn-wide' : ''} ${compact ? 'btn-compact' : ''}`}
      disabled={disabled || busy}
      aria-busy={busy}
      onClick={onClick}
    >
      {busy ? 'Working…' : children}
    </button>
  );
}

/**
 * Opens the phone's Messages app with `text` already typed in, ready to send.
 * A plain link (not script), so it works under the strict content policy.
 */
export function TextButton({ text, children = 'Send by text', kind = 'primary', compact = false }) {
  // iOS wants "sms:&body=", everything else "sms:?body=".
  const apple = /iPhone|iPad|iPod|Macintosh/.test(navigator.userAgent);
  return (
    <a class={`btn btn-${kind} btn-wide ${compact ? 'btn-compact' : ''}`} href={`sms:${apple ? '&' : '?'}body=${encodeURIComponent(text)}`}>
      {children}
    </a>
  );
}

export function CopyButton({ text, children = 'Copy', kind = 'primary' }) {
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
      {done ? 'Copied' : children}
    </Btn>
  );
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

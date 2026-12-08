// A small picture for every username, drawn by the app itself: the same
// username always gets the same face, on every device, with nothing fetched
// and nothing stored. It is decoration, not proof of who someone is: two
// usernames can look alike. Security codes are what tell people apart.
import { sha256 } from '@noble/hashes/sha2.js';

// (drawn with attributes only: the page's content policy allows no inline styles)
const BACK = ['#ffd9a8', '#ffe08a', '#c9ecc0', '#b8e6e0', '#bfdcff', '#d7ccff', '#f7c6e6', '#ffc7c2', '#e3e8a8', '#cfe3d9'];
const FUR = ['#f28b50', '#e2a03f', '#6fb86a', '#3fa7a0', '#4f8fe0', '#8a72e0', '#d76aa8', '#e2635c', '#8c9440', '#7d8fa3', '#a9744f', '#5b6577'];
const INK = '#1d1d22';

const HEADS = [
  (f) => <circle cx="32" cy="35" r="19" fill={f} />,
  (f) => <rect x="13" y="17" width="38" height="36" rx="13" fill={f} />,
  (f) => <ellipse cx="32" cy="36" rx="21" ry="17" fill={f} />,
  (f) => <path d="M32 15c13 0 20 9 20 20S44 54 32 54 12 46 12 35s7-20 20-20z" fill={f} />,
  (f) => <path d="M14 30c0-9 8-14 18-14s18 5 18 14v10c0 8-8 14-18 14s-18-6-18-14z" fill={f} />,
];
const EARS = [
  () => null,
  (f) => <g fill={f}><circle cx="17" cy="19" r="7" /><circle cx="47" cy="19" r="7" /></g>,
  (f) => <g fill={f}><path d="M12 26l3-17 12 9z" /><path d="M52 26l-3-17-12 9z" /></g>,
  (f) => <g fill={f}><ellipse cx="22" cy="12" rx="4" ry="10" /><ellipse cx="42" cy="12" rx="4" ry="10" /></g>,
  (f) => <g stroke={f} stroke-width="3" stroke-linecap="round" fill={f}><path d="M24 18l-4-9" /><path d="M40 18l4-9" /><circle cx="20" cy="8" r="2.5" stroke="none" /><circle cx="44" cy="8" r="2.5" stroke="none" /></g>,
  (f) => <g fill={f}><ellipse cx="11" cy="34" rx="5" ry="8" /><ellipse cx="53" cy="34" rx="5" ry="8" /></g>,
];
const EYES = [
  () => <g fill={INK}><circle cx="25" cy="33" r="2.6" /><circle cx="39" cy="33" r="2.6" /></g>,
  () => <g><circle cx="25" cy="33" r="5" fill="#fff" /><circle cx="39" cy="33" r="5" fill="#fff" /><circle cx="26" cy="34" r="2.4" fill={INK} /><circle cx="40" cy="34" r="2.4" fill={INK} /></g>,
  () => <g stroke={INK} stroke-width="2.4" stroke-linecap="round" fill="none"><path d="M21 34q4-4 8 0" /><path d="M35 34q4-4 8 0" /></g>,
  () => <g><circle cx="25" cy="33" r="2.6" fill={INK} /><path d="M35 33h8" stroke={INK} stroke-width="2.4" stroke-linecap="round" /></g>,
  () => <g><circle cx="32" cy="32" r="7" fill="#fff" /><circle cx="32" cy="33" r="3.2" fill={INK} /></g>,
  () => <g fill="none" stroke={INK} stroke-width="2"><circle cx="24.5" cy="33" r="5.5" fill="#fff" /><circle cx="39.5" cy="33" r="5.5" fill="#fff" /><path d="M30 33h4" /><circle cx="24.5" cy="33" r="1.6" fill={INK} stroke="none" /><circle cx="39.5" cy="33" r="1.6" fill={INK} stroke="none" /></g>,
];
const MOUTHS = [
  () => <path d="M26 42q6 6 12 0" stroke={INK} stroke-width="2.4" stroke-linecap="round" fill="none" />,
  () => <path d="M25 41h14q-1 8-7 8t-7-8z" fill={INK} />,
  () => <circle cx="32" cy="44" r="3" fill={INK} />,
  () => <path d="M27 44h10" stroke={INK} stroke-width="2.4" stroke-linecap="round" />,
  () => <g><path d="M26 42q6 5 12 0" stroke={INK} stroke-width="2.4" stroke-linecap="round" fill="none" /><path d="M31 44.5h5v3a2.5 2.5 0 0 1-5 0z" fill="#ff7d8f" /></g>,
  () => <path d="M26 44q3-3 6 0t6 0" stroke={INK} stroke-width="2.4" stroke-linecap="round" fill="none" />,
];
const EXTRAS = [
  () => null,
  () => <g fill="#ff9aa8" opacity="0.75"><circle cx="19" cy="41" r="3.2" /><circle cx="45" cy="41" r="3.2" /></g>,
  () => <g fill={INK} opacity="0.55"><circle cx="19" cy="39" r="1" /><circle cx="22" cy="42" r="1" /><circle cx="45" cy="39" r="1" /><circle cx="42" cy="42" r="1" /></g>,
  () => <g><path d="M32 19q-7-9 1-12q3 6-1 12z" fill="#5fae57" /><path d="M32 19q7-6 10-1q-5 4-10 1z" fill="#7cc46f" /></g>,
  () => <g fill="#fff" opacity="0.85"><circle cx="24" cy="24" r="2.2" /><circle cx="29" cy="21" r="1.3" /></g>,
];

/** The picture for a username. `size` is in CSS pixels. Hidden from screen readers: the name is always shown next to it. */
export function Avatar({ name, size = 40 }) {
  const h = sha256(new TextEncoder().encode(`d3dr0p/avatar/${String(name ?? '').toLowerCase()}`));
  const pick = (list, i) => list[h[i] % list.length];
  const back = pick(BACK, 0);
  let fur = pick(FUR, 1);
  if (h[0] % BACK.length === h[1] % BACK.length) fur = FUR[(h[1] + 5) % FUR.length]; // (matching hues would blur together)
  return (
    <svg class="avatar" width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" focusable="false">
      <rect width="64" height="64" rx="20" fill={back} />
      {pick(EARS, 2)(fur)}
      {pick(HEADS, 3)(fur)}
      {pick(EYES, 4)()}
      {pick(MOUTHS, 5)()}
      {pick(EXTRAS, 6)()}
    </svg>
  );
}

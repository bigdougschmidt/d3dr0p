// Spy-flavoured copy. Kept in one place so the tone stays consistent.
import { ApiError } from '../core/client.js';

const ADJ = ['silent', 'velvet', 'copper', 'midnight', 'paper', 'glass', 'winter', 'crimson', 'hollow', 'amber', 'iron', 'quiet'];
const NOUN = ['heron', 'falcon', 'lantern', 'orchid', 'sparrow', 'cipher', 'badger', 'marlin', 'thistle', 'raven', 'otter', 'compass'];
const pick = (list) => list[crypto.getRandomValues(new Uint32Array(1))[0] % list.length];

// A random number keeps suggested codenames from being a short, guessable list.
export const suggestCodename = () => `${pick(ADJ)}-${pick(NOUN)}-${String(crypto.getRandomValues(new Uint32Array(1))[0] % 9000 + 1000)}`;

export const COUNTERSIGNS = [
  'The geese fly south at dusk.',
  'The tailor in Lisbon is out of grey thread.',
  'Rain is expected over the old bridge.',
  'The clock in the square runs four minutes fast.',
  'Nobody feeds the pigeons on Thursdays.',
  'The second umbrella is always the real one.',
  'The lighthouse keeper prefers decaf.',
];
export const countersign = () => pick(COUNTERSIGNS);

export const BURN_METHODS = {
  burned_by_recipient: 'Burned by the recipient',
  recalled_by_sender: 'Recalled by the sender',
  expired_unread: 'Self-destructed unread (timer ran out)',
  auto_burn_timer: 'Self-destructed 10 minutes after it was read',
  keys_changed: 'Destroyed when one side changed their keys',
};

export function when(isoTime) {
  if (!isoTime) return '—';
  const d = new Date(isoTime);
  const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const day = d.toLocaleDateString([], { day: 'numeric', month: 'short' });
  return `${time}, ${day}`;
}

export function until(isoTime) {
  const mins = Math.round((Date.parse(isoTime) - Date.now()) / 60000);
  if (mins <= 0) return 'any moment';
  if (mins < 90) return `${mins} min`;
  if (mins < 36 * 60) return `${Math.round(mins / 60)} hours`;
  return `${Math.round(mins / 1440)} days`;
}

/** Turn any failure into one sentence an operative can act on. */
export function explain(e) {
  if (e instanceof ApiError) {
    switch (e.code) {
      case 'unauthorized': return 'Control does not recognise that codename and cover key. Check both and try again. After ten wrong tries a codename is refused for 15 minutes, right key or not.';
      case 'clock_skew': return "Your device's clock is too far off. Set it to automatic and try again.";
      case 'invalid_invite': return 'That invitation has been used, revoked, or has expired. Ask for a fresh one.';
      case 'codename_taken': return 'Another operative already answers to that codename. Pick a different one.';
      case 'burned': {
        const how = BURN_METHODS[e.data?.burn_method] ?? 'Destroyed';
        return `Too late. That package is ash. ${how}${e.data?.burned_at ? ` at ${when(e.data.burned_at)}` : ''}.`;
      }
      case 'not_found': return 'No package with that id is addressed to you. It may already be ash.';
      case 'no_such_contact': return 'You have no contact by that codename.';
      case 'stale_contact': return 'Your contact has changed their keys (a new PIN or a new phone). Their seal is different now: check it with them, then send again.';
      case 'conflict': return 'Your keys changed while that was on its way. Lock the safehouse and sign in again.';
      case 'bad_proof': return 'The new key could not be confirmed. Try again.';
      case 'too_many': return e.message;
      case 'replayed': return 'That request was already used. Try again.';
      case 'not_configured': return 'This station is not open yet: it has no master key.';
      case 'forbidden': return 'Your rank does not allow that.';
      case 'circle_full': return 'Your circle is full: three places, open invitations included. Retire a contact or revoke an invitation first.';
      default: return e.status >= 500 ? 'The station is having trouble. Try again in a moment.' : e.message;
    }
  }
  if (e instanceof TypeError) return 'No signal. Check your connection and try again.';
  return e?.message ?? 'Something went wrong.';
}

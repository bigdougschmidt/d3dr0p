// Wording shared by the screens: suggested usernames, times, and what to say when something fails.
import { ApiError } from '../core/client.js';

const ADJ = ['amber', 'brisk', 'calm', 'cedar', 'clever', 'copper', 'gentle', 'maple', 'mellow', 'quiet', 'sunny', 'swift'];
const NOUN = ['badger', 'compass', 'falcon', 'heron', 'lantern', 'marlin', 'orchid', 'otter', 'pebble', 'robin', 'sparrow', 'willow'];
const pick = (list) => list[crypto.getRandomValues(new Uint32Array(1))[0] % list.length];

// A random number keeps suggested usernames from being a short, guessable list.
export const suggestCodename = () => `${pick(ADJ)}-${pick(NOUN)}-${String(crypto.getRandomValues(new Uint32Array(1))[0] % 9000 + 1000)}`;

/** Why a message is gone, in words that fit after "Deleted" or "because". */
export const GONE = {
  burned_by_recipient: 'deleted by the reader',
  recalled_by_sender: 'deleted by the sender',
  expired_unread: 'not read in time',
  auto_burn_timer: 'deleted automatically 10 minutes after it was read',
  keys_changed: 'deleted because one of you changed PIN or phone',
};
const capital = (s) => s.charAt(0).toUpperCase() + s.slice(1);
/** The same reasons as a sentence start; `mine` is true on the sender's own list. */
export const goneReason = (method, mine = false) => (mine && method === 'recalled_by_sender' ? 'Deleted by you' : capital(GONE[method] ?? 'deleted'));

/** "today, 14:02" or "8 Dec, 14:02". */
export function when(isoTime) {
  if (!isoTime) return '';
  const d = new Date(isoTime);
  const time = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const today = d.toDateString() === new Date().toDateString();
  return `${today ? 'today' : d.toLocaleDateString([], { day: 'numeric', month: 'short' })}, ${time}`;
}

export function until(isoTime) {
  const mins = Math.round((Date.parse(isoTime) - Date.now()) / 60000);
  if (mins <= 0) return 'less than a minute';
  if (mins < 90) return `${mins} min`;
  if (mins < 36 * 60) return `${Math.round(mins / 60)} hours`;
  return `${Math.round(mins / 1440)} days`;
}

/** Turn any failure into one sentence that says what went wrong and what to do. */
export function explain(e) {
  if (e instanceof ApiError) {
    switch (e.code) {
      case 'unauthorized': return 'That username and passphrase do not match an account. Check both and try again. After 10 wrong tries, sign-in is blocked for 15 minutes.';
      case 'clock_skew': return "Your device's clock is off. Turn on automatic date and time, then try again.";
      case 'invalid_invite': return 'This invitation was already used, was cancelled, or has expired. Ask for a new one.';
      case 'codename_taken': return 'That username is taken. Choose another.';
      case 'burned': {
        const why = GONE[e.data?.burn_method] ?? 'deleted';
        return `This message can no longer be opened: ${why}${e.data?.burned_at ? ` (${when(e.data.burned_at)})` : ''}.`;
      }
      case 'not_found': return 'This message was not sent to this account, or it has already been deleted.';
      case 'no_such_contact': return 'That person is not one of your contacts.';
      case 'stale_contact': return 'Your contact has a new PIN or a new phone, so their security code changed. Compare codes with them (Security codes, on the home screen), then send again.';
      case 'needs_update': return 'This copy of the app is out of date. Close this page, open D3Dr0p again and retry.';
      case 'key_mismatch': return 'The server holds a different encryption key for this account than your sign-in makes, so you were not signed in. This needs whoever runs D3Dr0p to look at it: tell them your username.';
      case 'conflict': return 'Something changed on the server while this was in progress. Sign out, sign in again and retry.';
      case 'bad_proof': return 'The new PIN could not be confirmed. Try again.';
      case 'too_many': return e.message;
      case 'replayed': return 'That request was sent twice. Try again.';
      case 'bad_stamp': return 'The message could not be sent just now. Try again.';
      case 'not_configured': return 'This service is not set up yet.';
      case 'forbidden': return 'Your account is not allowed to do that.';
      case 'circle_full': return 'You have brought in three new people or AI agents, which is all one account can (open invitations count). Cancel an invitation, or delete an AI agent you set up, first. You can still invite someone who already has an account.';
      case 'not_ready': return e.message;
      case 'deactivated': return 'This account is deactivated. Sign in again to reactivate it.';
      case 'own_invite':
      case 'wrong_invite':
      case 'already_connected':
      case 'contacts_full': return e.message;
      default: return e.status >= 500 ? 'Something went wrong on our side. Try again in a moment.' : e.message;
    }
  }
  // a link with characters missing can fail in the browser's own decoder
  if (e?.name === 'InvalidCharacterError') return 'That link is damaged or incomplete. Copy the whole link from the text you were sent.';
  if (e instanceof TypeError) return 'Cannot reach the server. Check your connection and try again.';
  return e?.message ?? 'Something went wrong.';
}

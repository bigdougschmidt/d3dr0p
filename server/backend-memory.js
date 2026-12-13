// In-memory backend for local development and tests. Like the Supabase
// backend it is deliberately dumb: it stores opaque rows and never sees a key.
const conflict = () => Object.assign(new Error('conflict'), { code: 'conflict' });
const copy = (r) => (r ? { ...r } : null);

export function createMemoryBackend() {
  const operatives = new Map(); // id -> { id, codename_ix, card_ix, sealed }
  const channels = new Map(); // "a|b" (sorted) -> { a, b, sealed } (connections from before 2026-12-11; nothing new is written here)
  const drops = new Map(); // id_ix -> { id_ix, box, rev, sealed }
  const strikes = new Map(); // id -> { id, key_ix, sealed }
  const books = new Map(); // account id -> { id, rev, sealed }
  const marks = new Map(); // ix -> { ix, sealed }
  const pair = (a, b) => [a, b].sort().join('|');

  return {
    _tables: { operatives, channels, drops, strikes, books, marks },

    async insertOperative(row) {
      if (operatives.has(row.id)) throw conflict();
      for (const o of operatives.values()) if (o.codename_ix === row.codename_ix || (row.card_ix != null && o.card_ix === row.card_ix)) throw conflict();
      operatives.set(row.id, { card_ix: null, ...row });
    },
    async operativeByIndex(ix) {
      for (const o of operatives.values()) if (o.codename_ix === ix) return copy(o);
      return null;
    },
    async operativesByIds(ids) {
      return ids.map((id) => copy(operatives.get(id))).filter(Boolean);
    },
    /** The accounts filed under these card indexes (see /cards). */
    async operativesByCards(ixs) {
      return [...operatives.values()].filter((o) => o.card_ix != null && ixs.includes(o.card_ix)).map(copy);
    },
    /**
     * Replace an operative's sealed record if it still holds `expected`; says
     * whether it did. `cardIx`: file it under this card index from now on
     * (refused as a conflict if another account is).
     */
    async updateOperative(id, sealed, expected, cardIx) {
      const o = operatives.get(id);
      if (!o || o.sealed !== expected) return false;
      if (cardIx != null) {
        for (const other of operatives.values()) if (other !== o && other.card_ix === cardIx) throw conflict();
        o.card_ix = cardIx;
      }
      o.sealed = sealed;
      return true;
    },
    /** Remove an operative and everything that refers to them (FK cascade in Postgres). */
    async allOperatives() {
      return [...operatives.values()].map(copy);
    },
    async removeOperative(id) {
      operatives.delete(id);
      for (const [k, c] of channels) if (c.a === id || c.b === id) channels.delete(k);
      books.delete(id);
    },

    async insertChannel(a, b, sealed) {
      const [x, y] = [a, b].sort();
      if (channels.has(pair(a, b))) throw conflict(); // one tie per pair, as the database's primary key has it
      channels.set(pair(a, b), { a: x, b: y, sealed });
    },
    async getChannel(a, b) {
      return copy(channels.get(pair(a, b)));
    },
    async channelsOf(id) {
      return [...channels.values()].filter((c) => c.a === id || c.b === id).map(copy);
    },
    /** Replace a tie's sealed record only if it is still the one that was read. */
    async updateChannel(a, b, sealed, expected) {
      const c = channels.get(pair(a, b));
      if (!c || c.sealed !== expected) return false;
      c.sealed = sealed;
      return true;
    },
    /** Delete the tie between two accounts; says whether a row went away. */
    async removeChannel(a, b) {
      return channels.delete(pair(a, b));
    },
    async removeChannelsOf(id) {
      for (const [k, c] of channels) if (c.a === id || c.b === id) channels.delete(k);
    },

    async insertDrop(row) {
      if (drops.has(row.id_ix)) throw conflict();
      drops.set(row.id_ix, { ...row });
    },
    async getDrop(ix) {
      return copy(drops.get(ix));
    },
    /** Compare-and-swap: replace the sealed record only if nobody else changed it. */
    async casDrop(ix, rev, sealed) {
      const d = drops.get(ix);
      if (!d || d.rev !== rev) return false;
      d.sealed = sealed;
      d.rev = rev + 1;
      return true;
    },
    async dropsByBoxes(boxes) {
      return [...drops.values()].filter((d) => boxes.includes(d.box)).map(copy);
    },
    async allDrops() {
      return [...drops.values()].map(copy);
    },
    async removeDrop(ix, rev) {
      const d = drops.get(ix);
      if (!d || d.rev !== rev) return false;
      drops.delete(ix);
      return true;
    },
    async removeDropsOfBox(box) {
      for (const [k, d] of drops) if (d.box === box) drops.delete(k);
    },

    async getBook(id) {
      return copy(books.get(id));
    },
    /** Replace the contact list only if `rev` is the version on file (0: none yet). */
    async putBook(id, rev, sealed) {
      const have = books.get(id);
      if ((have?.rev ?? 0) !== rev) return false;
      books.set(id, { id, rev: rev + 1, sealed });
      return true;
    },
    async removeBook(id) {
      books.delete(id);
    },

    async insertMark(row) {
      if (marks.has(row.ix)) throw conflict();
      marks.set(row.ix, { ...row });
    },
    async getMark(ix) {
      return copy(marks.get(ix));
    },
    async updateMark(ix, sealed, expected) {
      const m = marks.get(ix);
      if (!m || m.sealed !== expected) return false;
      m.sealed = sealed;
      return true;
    },
    async marksByIndexes(ixs) {
      return ixs.map((ix) => copy(marks.get(ix))).filter(Boolean);
    },
    async allMarks() {
      return [...marks.values()].map(copy);
    },
    /** `expected`: only if the note is still the one the caller read. */
    async removeMark(ix, expected) {
      if (expected !== undefined && marks.get(ix)?.sealed !== expected) return;
      marks.delete(ix);
    },

    async insertStrike(row) {
      strikes.set(row.id, { ...row });
    },
    async strikesByKey(ix) {
      return [...strikes.values()].filter((r) => r.key_ix === ix).slice(0, 200).map(copy);
    },
    async allStrikes() {
      return [...strikes.values()].map(copy);
    },
    async removeStrike(id) {
      strikes.delete(id);
    },
  };
}

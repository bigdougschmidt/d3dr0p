// In-memory backend for local development and tests. Like the Supabase
// backend it is deliberately dumb: it stores opaque rows and never sees a key.
const conflict = () => Object.assign(new Error('conflict'), { code: 'conflict' });
const copy = (r) => (r ? { ...r } : null);

export function createMemoryBackend() {
  const operatives = new Map(); // id -> { id, codename_ix, sealed }
  const invites = new Map(); // id -> { id, code_ix, owner, sealed }
  const channels = new Map(); // "a|b" (sorted) -> { a, b, sealed }
  const drops = new Map(); // id_ix -> { id_ix, box, rev, sealed }
  const strikes = new Map(); // id -> { id, key_ix, sealed }
  const books = new Map(); // account id -> { id, rev, sealed }
  const marks = new Map(); // ix -> { ix, sealed }
  const pair = (a, b) => [a, b].sort().join('|');

  return {
    _tables: { operatives, invites, channels, drops, strikes, books, marks },

    async insertOperative(row) {
      if (operatives.has(row.id)) throw conflict();
      for (const o of operatives.values()) if (o.codename_ix === row.codename_ix) throw conflict();
      operatives.set(row.id, { ...row });
    },
    async operativeByIndex(ix) {
      for (const o of operatives.values()) if (o.codename_ix === ix) return copy(o);
      return null;
    },
    async operativesByIds(ids) {
      return ids.map((id) => copy(operatives.get(id))).filter(Boolean);
    },
    /** Replace an operative's sealed record if it still holds `expected`; says whether it did. */
    async updateOperative(id, sealed, expected) {
      const o = operatives.get(id);
      if (!o || o.sealed !== expected) return false;
      o.sealed = sealed;
      return true;
    },
    /** Remove an operative and everything that refers to them (FK cascade in Postgres). */
    async removeOperative(id) {
      operatives.delete(id);
      for (const [k, i] of invites) if (i.owner === id) invites.delete(k);
      for (const [k, c] of channels) if (c.a === id || c.b === id) channels.delete(k);
      books.delete(id);
    },

    async insertInvite(row) {
      for (const i of invites.values()) if (i.code_ix === row.code_ix) throw conflict();
      invites.set(row.id, { ...row });
    },
    async inviteByIndex(ix) {
      for (const i of invites.values()) if (i.code_ix === ix) return copy(i);
      return null;
    },
    /** Atomically claim an invitation: returns it only to the first caller. */
    async takeInvite(ix) {
      for (const [id, i] of invites) if (i.code_ix === ix) { invites.delete(id); return copy(i); }
      return null;
    },
    async invitesByOwner(owner) {
      return [...invites.values()].filter((i) => i.owner === owner).map(copy);
    },
    async allInvites() {
      return [...invites.values()].map(copy);
    },
    /** Delete an invitation if it belongs to `owner`; says whether a row went away. */
    async removeInvite(id, owner) {
      const i = invites.get(id);
      if (!i || i.owner !== owner) return false;
      invites.delete(id);
      return true;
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
    async allMarks() {
      return [...marks.values()].map(copy);
    },
    async removeMark(ix) {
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

// In-memory backend for local development and tests. Like the Supabase
// backend it is deliberately dumb: it stores opaque rows and never sees a key.
const conflict = () => Object.assign(new Error('conflict'), { code: 'conflict' });
const copy = (r) => (r ? { ...r } : null);

export function createMemoryBackend() {
  const operatives = new Map(); // id -> { id, codename_ix, sealed }
  const invites = new Map(); // id -> { id, code_ix, owner, sealed }
  const channels = new Map(); // "a|b" (sorted) -> { a, b, sealed }
  const drops = new Map(); // id_ix -> { id_ix, sender, recipient, rev, sealed }
  const strikes = new Map(); // id -> { id, key_ix, sealed }
  const pair = (a, b) => [a, b].sort().join('|');

  return {
    _tables: { operatives, invites, channels, drops, strikes },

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
      for (const [k, d] of drops) if (d.sender === id || d.recipient === id) drops.delete(k);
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
    async dropsBySender(id) {
      return [...drops.values()].filter((d) => d.sender === id).map(copy);
    },
    async dropsByRecipient(id) {
      return [...drops.values()].filter((d) => d.recipient === id).map(copy);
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
    /** Delete every message, read or not, that went either way between two accounts. */
    async removeDropsBetween(a, b) {
      for (const [k, d] of drops) if ((d.sender === a && d.recipient === b) || (d.sender === b && d.recipient === a)) drops.delete(k);
    },
    async removeDropsOf(id) {
      for (const [k, d] of drops) if (d.sender === id || d.recipient === id) drops.delete(k);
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

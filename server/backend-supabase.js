// Supabase (PostgREST) backend used by the Edge Function. Plain fetch, no SDK.
// It only ever handles opaque values: random row ids, keyed index digests,
// revision counters and ciphertext produced by vault.js. Every value placed in
// a query string is one of those (never raw user input) and is URL-encoded.
//
// The database host keeps a log of every request's address, query string
// included. Nothing that names a mailbox, a message or a note therefore
// goes into one: the same value asked for on behalf of two accounts would
// show there that they are connected. Those lookups go through database
// functions (supabase/migrations/0003_mailboxes.sql and 0005_connections.sql),
// which take the value in the request body. The same goes for the cards a
// device looks its contacts' keys up by: one request names all of them.
// (An account that signs its own request is looked up by address: that it
// asked is known anyway.)

const PAGE = 500;

export function createSupabaseBackend({ url, serviceKey, fetchImpl = fetch }) {
  const base = `${url.replace(/\/+$/, '')}/rest/v1`;
  const q = encodeURIComponent;

  async function rest(method, path, body, { returning = true, prefer = '' } = {}) {
    const res = await fetchImpl(`${base}${path}`, {
      method,
      headers: {
        apikey: serviceKey,
        authorization: `Bearer ${serviceKey}`,
        'content-type': 'application/json',
        prefer: [returning ? 'return=representation' : 'return=minimal', prefer].filter(Boolean).join(','),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (res.status === 409) throw Object.assign(new Error('conflict'), { code: 'conflict' });
    if (!res.ok) {
      await res.text();
      throw new Error(`database ${method} ${path.split('?')[0]} failed with ${res.status}`);
    }
    const text = await res.text();
    return text ? JSON.parse(text) : [];
  }
  const first = (rows) => rows[0] ?? null;

  /**
   * Read a whole (filtered) table in stably ordered pages. It keeps asking
   * until a page comes back empty, so a server-side row cap smaller than PAGE
   * cannot silently cut the result short.
   */
  async function readAll(path, order) {
    const out = [];
    for (;;) {
      const sep = path.includes('?') ? '&' : '?';
      const page = await rest('GET', `${path}${sep}order=${order}.asc&limit=${PAGE}&offset=${out.length}`);
      if (page.length === 0) return out;
      out.push(...page);
    }
  }

  return {
    async insertOperative(row) {
      await rest('POST', '/operatives', row, { returning: false });
    },
    async operativeByIndex(ix) {
      return first(await rest('GET', `/operatives?codename_ix=eq.${q(ix)}&limit=1`));
    },
    async operativesByIds(ids) {
      const out = [];
      for (let i = 0; i < ids.length; i += 50) {
        out.push(...await rest('GET', `/operatives?id=in.(${ids.slice(i, i + 50).map(q).join(',')})`));
      }
      return out;
    },
    /** The accounts filed under these card indexes. */
    async operativesByCards(ixs) {
      return rest('POST', '/rpc/operatives_by_cards', { ixs });
    },
    // `cardIx`: file the account under this card index from now on (a conflict if another account is).
    async updateOperative(id, sealed, expected, cardIx) {
      const change = cardIx == null ? { sealed } : { sealed, card_ix: cardIx };
      return (await rest('PATCH', `/operatives?id=eq.${q(id)}&sealed=eq.${q(expected)}`, change)).length > 0;
    },
    async allOperatives() {
      return readAll('/operatives', 'id');
    },
    async removeOperative(id) {
      await rest('DELETE', `/operatives?id=eq.${q(id)}`, undefined, { returning: false });
    },

    // Connections from before 2026-12-11, until each is in its two devices' own lists. Nothing new is written here.
    async channelsOf(id) {
      return readAll(`/channels?or=(a.eq.${q(id)},b.eq.${q(id)})`, 'a.asc,b');
    },
    async updateChannel(a, b, sealed, expected) {
      const [x, y] = [a, b].sort();
      return (await rest('PATCH', `/channels?a=eq.${q(x)}&b=eq.${q(y)}&sealed=eq.${q(expected)}`, { sealed })).length > 0;
    },
    async removeChannel(a, b) {
      const [x, y] = [a, b].sort();
      return (await rest('DELETE', `/channels?a=eq.${q(x)}&b=eq.${q(y)}`)).length > 0;
    },
    async removeChannelsOf(id) {
      await rest('DELETE', `/channels?or=(a.eq.${q(id)},b.eq.${q(id)})`, undefined, { returning: false });
    },

    async insertDrop(row) {
      await rest('POST', '/drops', row, { returning: false });
    },
    async getDrop(ix) {
      return first(await rest('POST', '/rpc/drop_by_index', { ix }));
    },
    // One conditional UPDATE: atomic in Postgres, so concurrent open/burn/expire
    // cannot both win.
    async casDrop(ix, rev, sealed) {
      const rows = await rest('POST', '/rpc/cas_drop', { ix, was: Number(rev), sealed });
      return rows.length > 0;
    },
    /** Every message filed under any of these mailboxes. */
    async dropsByBoxes(boxes) {
      const out = [];
      for (let i = 0; i < boxes.length; i += 40) {
        const some = { boxes: boxes.slice(i, i + 40) };
        for (let got = 0; ;) {
          const page = await rest('POST', `/rpc/drops_in_boxes?order=id_ix.asc&limit=${PAGE}&offset=${got}`, some);
          if (page.length === 0) break;
          out.push(...page);
          got += page.length;
        }
      }
      return out;
    },
    async allDrops() {
      return readAll('/drops', 'id_ix');
    },
    async removeDrop(ix, rev) {
      return (await rest('POST', '/rpc/remove_drop', { ix, was: Number(rev) })).length > 0;
    },
    async removeDropsOfBox(box) {
      await rest('POST', '/rpc/remove_drops_in_box', { box }, { returning: false });
    },

    // An account's contact list: one block only its owner can read, replaced
    // as a whole and only by whoever has seen the version it replaces.
    async getBook(id) {
      return first(await rest('GET', `/books?id=eq.${q(id)}&limit=1`));
    },
    async putBook(id, rev, sealed) {
      if (rev === 0) {
        try { await rest('POST', '/books', { id, rev: 1, sealed }, { returning: false }); } catch (e) {
          if (e.code === 'conflict') return false;
          throw e;
        }
        return true;
      }
      return (await rest('PATCH', `/books?id=eq.${q(id)}&rev=eq.${Number(rev)}`, { sealed, rev: rev + 1 })).length > 0;
    },
    async removeBook(id) {
      await rest('DELETE', `/books?id=eq.${q(id)}`, undefined, { returning: false });
    },

    // Small sealed notes filed under a keyed index: used stamps, closed
    // mailboxes, invitations, what waits at a meeting place, an account's
    // counts. Filing one that is already there fails.
    async insertMark(row) {
      await rest('POST', '/marks', row, { returning: false });
    },
    async getMark(ix) {
      return first(await rest('POST', '/rpc/mark_by_index', { ix }));
    },
    async updateMark(ix, sealed, expected) {
      return (await rest('POST', '/rpc/cas_mark', { ix, expected, sealed })).length > 0;
    },
    async marksByIndexes(ixs) {
      const out = [];
      for (let i = 0; i < ixs.length; i += 60) out.push(...await rest('POST', '/rpc/marks_by_indexes', { ixs: ixs.slice(i, i + 60) }));
      return out;
    },
    async allMarks() {
      return readAll('/marks', 'ix');
    },
    /** `expected`: only if the note is still the one the caller read. */
    async removeMark(ix, expected) {
      if (expected === undefined) await rest('POST', '/rpc/remove_mark', { ix }, { returning: false });
      else await rest('POST', '/rpc/remove_mark_if', { ix, expected }, { returning: false });
    },

    async insertStrike(row) {
      await rest('POST', '/strikes', row, { returning: false });
    },
    // Capped: a list this long is far over the limit whatever the rest holds.
    async strikesByKey(ix) {
      return rest('GET', `/strikes?key_ix=eq.${q(ix)}&order=id.asc&limit=200`);
    },
    async allStrikes() {
      return readAll('/strikes', 'id');
    },
    async removeStrike(id) {
      await rest('DELETE', `/strikes?id=eq.${q(id)}`, undefined, { returning: false });
    },
  };
}

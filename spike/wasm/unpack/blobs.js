// The parcels of blobs fetched before, kept in IndexedDB: unlike OPFS and the Cache API, it is
// there on plain http too. Where it is not, or is full, nothing is kept.
const keptLimit = 4 * 2 ** 30;

const done = r => new Promise((ok, bad) => { r.onsuccess = () => ok(r.result); r.onerror = () => bad(r.error); });
const committed = t => new Promise((ok, bad) => { t.oncomplete = ok; t.onabort = t.onerror = () => bad(t.error); });

async function openKept(limit = keptLimit) {
  let db;
  try {
    const r = indexedDB.open('reassemble', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('parcels', { autoIncrement: true });
    db = await done(r);
  } catch (e) { console.warn('blobs are not kept:', e); }
  // f works on the parcels in one transaction; a failure loses only what it kept.
  const run = async (mode, f) => {
    if (!db) return;
    try {
      const t = db.transaction('parcels', mode), end = committed(t);
      const [v] = await Promise.all([f(t.objectStore('parcels')), end]);
      return v;
    } catch (e) { console.warn('kept blobs:', e); }
  };
  const all = async s => {
    const [keys, vals] = await Promise.all([done(s.getAllKeys()), done(s.getAll())]);
    return keys.map((key, i) => ({ key, ...vals[i] }));
  };
  // room deletes the longest unused until n more bytes fit in max, sparing keys.
  const room = (n, spare, max) => run('readwrite', async s => {
    const ps = (await all(s)).sort((a, b) => a.used - b.used);
    let sum = ps.reduce((t, p) => t + p.blob.size, n);
    for (const p of ps) if (sum > max && !spare.has(p.key)) { s.delete(p.key); sum -= p.blob.size; }
  });
  return {
    all: async () => (await run('readonly', all)) ?? [],
    drop: keys => run('readwrite', s => { for (const k of keys) s.delete(k); }),
    touch: keys => run('readwrite', async s => {
      const now = Date.now();
      for (const k of keys) { const p = await done(s.get(k)); if (p) s.put({ ...p, used: now }, k); }
    }),
    // put keeps blob, and gives its key, or undefined if it could not.
    async put(blob, spare) {
      if (blob.size > limit) return;
      await room(blob.size, spare, limit);
      const add = () => run('readwrite', s => done(s.add({ blob, used: Date.now() })));
      let key = await add();
      if (key === undefined && db) { await room(0, spare, 0); key = await add(); } // over the browser's own quota
      return key;
    },
  };
}

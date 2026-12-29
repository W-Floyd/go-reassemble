// Builds an object from its plan and blobs, fetching those not kept from before:
//   postMessage({id, files}) -> {phase, done, total}..., then {blob, report} or {error}
// files are ones the person has that may hold some of it: they are read here, and not sent.
importScripts('wasm_exec.js', 'native.js', 'blobs.js');

const load = async name => {
  const r = await fetch(name);
  if (!r.ok) throw new Error(`${name}: ${r.status}`);
  return WebAssembly.compileStreaming ? WebAssembly.compileStreaming(r) : WebAssembly.compile(await r.arrayBuffer());
};

const started = (async () => {
  const [go, zlib, preflate] = await Promise.all(['unpack.wasm', 'zlib.wasm', 'preflate.wasm'].map(load));
  reassembleNative.init({ zlib, preflate });
  const g = new Go();
  const ready = new Promise(r => { globalThis.reassembleReady = r; });
  g.run(await WebAssembly.instantiate(go, g.importObject));
  await ready;
})();
started.catch(() => {}); // told by who awaits it

// Parts go into Blobs as they come, which the browser may keep on disk, not in memory.
class Parts {
  parts = []; blobs = []; n = 0; held = 0;
  add(b) {
    this.parts.push(b); this.n += b.length; this.held += b.length;
    if (this.held >= 32 << 20) this.flush();
  }
  flush() { if (this.held) this.blobs.push(new Blob(this.parts)); this.parts = []; this.held = 0; }
  blob() { this.flush(); return new Blob(this.blobs); }
}

const source = blob => ({ size: blob.size, read: async (off, n) => new Uint8Array(await blob.slice(off, off + n).arrayBuffer()) });

async function get(url, init) {
  const r = await fetch(url, init);
  if (!r.ok) throw Object.assign(new Error((await r.text()).trim() || r.statusText), { status: r.status });
  return r.blob();
}

const fetching = 3; // batches at once

// attempt builds id from what kept has and what it fetches. Its error's stale says that
// what was kept, or planned, may be why.
async function attempt(id, files, kept) {
  const rep = { fetched: 0, requests: 0 }, keys = new Map(); // a parcel's number: its key
  let t = performance.now();
  const lap = name => { const now = performance.now(); rep[name] = Math.round(now - t); t = now; };
  await reassembleReset();
  for (const p of await kept.all()) {
    try { keys.set(await reassembleAdd(source(p.blob)), p.key); } catch (e) { console.warn('kept blobs:', e); await kept.drop([p.key]); }
  }
  lap('keptMs');
  const head = await get(`/api/objects/${id}/parcel/plan`);
  rep.fetched += head.size;
  const plan = await reassemblePlan(source(head));
  lap('planMs');
  for (const file of files) {
    postMessage({ phase: 'Reading ' + file.name });
    const spill = () => { const p = new Parts(); return { write(b) { p.add(b); }, finish: () => source(p.blob()) }; };
    try { await reassembleBasis({ file: source(file), spill }); } catch (e) { console.warn(file.name + ':', e); }
  }
  lap('basisMs');
  const { batches, bytes: total, ...lacks } = await reassembleLacks();
  Object.assign(rep, plan, lacks, { requests: batches.length });
  let done = 0, next = 0;
  const some = async () => {
    while (next < batches.length) {
      const b = batches[next++];
      const blob = await get('/api/blobs', { method: 'POST', body: b.ids });
      rep.fetched += blob.size;
      const n = await reassembleAdd(source(blob));
      const key = await kept.put(blob, new Set(keys.values()));
      if (key !== undefined) keys.set(n, key);
      postMessage({ phase: 'Fetching', done: done += b.size, total });
    }
  };
  try { await Promise.all(Array.from({ length: fetching }, some)); } catch (e) { next = batches.length; e.stale = e.status === 404; throw e; }
  lap('fetchMs');
  const out = new Parts();
  try {
    Object.assign(rep, await reassembleBuild({ write(b) { out.add(b); postMessage({ phase: 'Rebuilding', done: out.n, total: plan.size }); } }));
  } catch (e) {
    await kept.drop([...keys.values()]); // one of them may be damaged
    e.stale = lacks.heldBlobs > 0;
    throw e;
  }
  await kept.touch(rep.used.map(n => keys.get(n)).filter(k => k !== undefined));
  delete rep.used;
  return { blob: out.blob(), report: rep };
}

onmessage = async ({ data: { id, files = [] } }) => {
  const t = performance.now();
  try {
    await started;
    const kept = await openKept();
    let r;
    try { r = await attempt(id, files, kept); } catch (e) {
      if (!e.stale) throw e;
      console.warn('trying again:', e);
      // A file changed while it was read is as good a reason as a damaged blob: do without.
      r = await attempt(id, e.status === 404 ? files : [], kept);
    }
    r.report.totalMs = Math.round(performance.now() - t);
    postMessage(r);
  } catch (e) { postMessage({ error: e.message || String(e) }); }
};

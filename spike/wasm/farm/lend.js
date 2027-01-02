'use strict';
// Lends this browser's cores to the server whose page started it, as new Worker('lend.js?cores=N').
// It posts {cores, done, busy, sent, got} as that changes, and {error} if it stops. One of these has one
// stream of offers, however many cores: a browser opens six connections to a host, which the page needs too.
importScripts('hdiff.js');
const params = new URL(location).searchParams;

if (params.has('diff')) {
  let m = null, code = null;
  onmessage = ({ data }) => {
    if (data.code) { code = data.code; return; }
    try {
      m ||= load(code);
      const t = performance.now(), patch = m.job(data.job);
      postMessage({ patch, ms: performance.now() - t }, [patch.buffer]);
    } catch (e) {
      m = null; // it trapped, or is out of memory, and is good for nothing more
      postMessage({ error: String(e) });
    }
  };
} else {
  lend(+params.get('cores')).catch(e => postMessage({ error: String(e.message || e) }));
}

async function lend(cores) {
  const code = await WebAssembly.compile(await (await ok(fetch('hdiff.wasm'))).arrayBuffer());
  const state = { cores, done: 0, busy: 0, sent: 0, got: 0, ms: 0 };
  const start = () => { const w = new Worker('lend.js?diff'); w.postMessage({ code }); return w; };
  const idle = Array.from({ length: cores }, start);
  const wanted = new Set(); // ids offered, and not yet answered or taken back
  const ready = []; // jobs fetched, for which no core is free
  const running = new Map(); // id to worker
  const next = () => {
    while (idle.length && ready.length) {
      const w = idle.pop(), { id, job } = ready.shift();
      running.set(id, w);
      w.onmessage = ({ data }) => {
        running.delete(id);
        wanted.delete(id);
        idle.push(w);
        answer(id, data);
        next();
      };
      w.postMessage({ job }, [job.buffer]);
    }
    state.busy = running.size;
    postMessage(state);
  };
  // drop is for a job the server has made itself: a diff under way stops only with its worker.
  const drop = id => {
    wanted.delete(id);
    const at = ready.findIndex(j => j.id === id), w = running.get(id);
    if (at >= 0) ready.splice(at, 1);
    if (w) { w.terminate(); running.delete(id); idle.push(start()); next(); }
  };
  const answer = async (id, { patch, error, ms }) => {
    try {
      // 410: the server no longer waits for it.
      const r = await fetch('job/' + id, error ? { method: 'POST', headers: { 'X-Failed': '1' } } : { method: 'POST', body: patch });
      if (r.ok && !error) { state.done++; state.sent += patch.length; state.ms += ms; postMessage(state); }
    } catch { /* the stream ends too */ }
  };
  const take = async id => {
    wanted.add(id);
    const r = await fetch('job/' + id);
    if (!r.ok) return;
    const job = new Uint8Array(await r.arrayBuffer());
    state.got += job.length;
    if (!wanted.has(id)) return;
    ready.push({ id, job });
    next();
  };
  postMessage(state);
  // Twice the cores, so that one done has its next at hand.
  const r = (await ok(fetch('offers?slots=' + 2 * cores))).body.pipeThrough(new TextDecoderStream()).getReader();
  for (let rest = ''; ;) {
    const { value, done } = await r.read();
    if (done) throw new Error('The server went away.');
    const lines = (rest + value).split('\n');
    rest = lines.pop();
    for (const l of lines) {
      if (l[0] === '!') throw new Error('The server wants no more from here: ' + l.slice(1) + '.');
      if (l[0] === '-') drop(l.slice(1));
      else if (l) take(l).catch(() => {});
    }
  }
}

async function ok(r) {
  r = await r;
  if (!r.ok) throw new Error((await r.text()).trim() || r.statusText);
  return r;
}

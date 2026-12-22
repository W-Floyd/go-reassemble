// Runs ops/preflate/ffi, built for wasm32-unknown-unknown, on a raw deflate stream: analyze
// at 64 MiB chunks, recreate, compare; then feeds it damaged streams.
//   node preflate.mjs preflate_ffi.wasm RAW_DEFLATE [CORRECTIONS_OUT]
import fs from "node:fs";

const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const raw = fs.readFileSync(process.argv[3]);

function load() {
  const x = new WebAssembly.Instance(mod, {}).exports;
  const u8 = () => new Uint8Array(x.memory.buffer);
  const u32 = p => new DataView(x.memory.buffer).getUint32(p, true);
  // The library exports no allocator: grown pages are the host's own.
  const put = b => { const p = x.memory.grow(Math.ceil((b.length || 1) / 65536)) * 65536; u8().set(b, p); return p; };
  const take = p => { const b = u8().slice(u32(p), u32(p) + u32(p + 4)); x.pf_free(p); return b; };
  return { x, u8, u32, put, take, out: put(new Uint8Array(64)) };
}

function analyze(m, data) {
  const { x, out } = m, a = x.pf_analyzer_new(64 << 20, 0, 0), frames = [];
  for (let n = 0; ;) {
    const p = m.put(data.subarray(n));
    // out: corrections, err (8 bytes each), plain, plain_len, consumed, done
    const rc = x.pf_analyzer_feed(a, p, data.length - n, out, out + 16, out + 20, out + 24, out + 28, out + 8);
    if (rc !== 0) throw new Error(`refused (${rc}) ` + (rc === 1 ? new TextDecoder().decode(m.take(out + 8)) : ""));
    const plain = m.u8().slice(m.u32(out + 16), m.u32(out + 16) + m.u32(out + 20));
    n += m.u32(out + 24);
    const done = m.u32(out + 28);
    frames.push({ plain, corr: m.take(out) });
    if (done) { x.pf_analyzer_free(a); return frames; }
  }
}

function recreate(m, frames) {
  const { x, out } = m, r = x.pf_recreator_new(1 << 30, 0), parts = [];
  for (const f of frames) {
    if (x.pf_recreator_feed(r, m.put(f.plain), f.plain.length, m.put(f.corr), f.corr.length, out, out + 8)) throw new Error("feed");
    parts.push(m.take(out));
  }
  if (x.pf_recreator_finish(r, out, out + 8)) throw new Error("finish");
  parts.push(m.take(out));
  x.pf_recreator_free(r);
  return Buffer.concat(parts);
}

const m = load();
let t = performance.now();
const frames = analyze(m, raw), ta = performance.now() - t;
t = performance.now();
const back = recreate(m, frames), tr = performance.now() - t;
const corr = Buffer.concat(frames.map(f => f.corr));
console.log(`${back.equals(raw) ? "ok" : "FAIL"}: ${raw.length} bytes, ${frames.length} frames, corrections ${corr.length}, analyze ${ta | 0} ms, recreate ${tr | 0} ms, memory ${m.x.memory.buffer.byteLength >> 20} MiB`);
if (process.argv[4]) fs.writeFileSync(process.argv[4], corr);

const seen = {};
for (let i = 0; i < 60; i++) {
  const bad = Uint8Array.from(raw.subarray(0, 200_000));
  for (let k = 0; k < 8; k++) bad[(i * 7919 + k * 104729) % bad.length] ^= 1 << (i + k) % 8;
  let kind = "analyzed";
  try { analyze(load(), bad); } catch (e) { kind = e instanceof WebAssembly.RuntimeError ? "trapped: " + e.message : e.message.slice(0, 60); }
  seen[kind] = (seen[kind] ?? 0) + 1;
}
console.log("damaged streams:", seen);
if (!back.equals(raw)) process.exit(1);

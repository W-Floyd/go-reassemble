// The browser's side under node: node node.mjs DIR PARCEL [OUT], DIR what build.sh made.
import fs from 'node:fs';
import vm from 'node:vm';
const [dir, file, dest] = process.argv.slice(2);
for (const f of ['wasm_exec.js', 'native.js']) vm.runInThisContext(fs.readFileSync(`${dir}/${f}`, 'utf8'));
const mod = f => new WebAssembly.Module(fs.readFileSync(`${dir}/${f}`));
reassembleNative.init({ zlib: mod('zlib.wasm'), preflate: mod('preflate.wasm') });
const go = new Go(), ready = new Promise(r => { globalThis.reassembleReady = r; });
go.run(new WebAssembly.Instance(mod('unpack.wasm'), go.importObject));
await ready;
const parcel = await fs.openAsBlob(file), out = dest && fs.openSync(dest, 'w');
const src = { size: parcel.size, read: async (off, n) => new Uint8Array(await parcel.slice(off, off + n).arrayBuffer()) };
await reassembleAdd(src);
const plan = await reassemblePlan(src), { batches } = await reassembleLacks();
if (batches.length) throw new Error('the parcel lacks blobs');
const rep = await reassembleBuild({ write(b) { if (dest) fs.writeSync(out, b); } });
console.log(JSON.stringify({ ...plan, ...rep, parcel: parcel.size, rssMiB: process.resourceUsage().maxRSS >> 10 }));
process.exit(0);

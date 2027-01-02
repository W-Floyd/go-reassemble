// Diffs what `survey chunks` left in DIR with hdiff.wasm, and compares the patches with native's.
//   node node.mjs hdiff.wasm DIR
import { readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
const { load } = createRequire(import.meta.url)('../hdiff.js');
const [wasm, dir] = process.argv.slice(2), m = load(new WebAssembly.Module(readFileSync(wasm)));
let took = 0, same = 0, n = 0, mem = 0;
for (const f of readdirSync(dir).filter(f => f.endsWith('.job')).sort()) {
  const job = readFileSync(`${dir}/${f}`), w = job.readUInt32LE(0), t = performance.now();
  const patch = m.diff(job.subarray(4, 4 + w), job.subarray(4 + w));
  took += performance.now() - t; n++; mem = Math.max(mem, m.memory());
  if (readFileSync(`${dir}/${f.replace('.job', '.patch')}`).equals(patch)) same++;
}
console.log(`${n} chunks: ${(took / 1000).toFixed(2)} s in wasm, ${same} of ${n} patches the same as native's, ${(mem / 2 ** 20).toFixed(0)} MiB`);

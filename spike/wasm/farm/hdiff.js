'use strict';
// load gives what diffs by a compiled hdiff.wasm. Either way of asking throws if the module traps,
// after which it is to be loaded again.
function load(module) {
  const none = () => 8; // EBADF: it writes nowhere
  const x = new WebAssembly.Instance(module, { wasi_snapshot_preview1: { fd_close: none, fd_fdstat_get: none, fd_seek: none, fd_write: none } }).exports;
  x._initialize();
  const room = n => {
    const p = x.alloc(n || 1) >>> 0;
    if (!p) throw new Error('out of memory');
    return p;
  };
  const put = b => {
    const p = room(b.length);
    new Uint8Array(x.memory.buffer).set(b, p);
    return p;
  };
  // at is HDiffPatch's patch of the base and target at b and t, which are freed.
  const at = (b, bn, t, tn) => {
    const n = x.diff(b, bn, t, tn, 9, 23, 4, 1024) >>> 0; // Level, DictBits, MatchScore, FastBlock
    const p = x.result() >>> 0, patch = new Uint8Array(x.memory.buffer).slice(p, p + n);
    x.release(b);
    x.release(t);
    return patch;
  };
  return {
    diff: (base, target) => at(put(base), base.length, put(target), target.length),
    // job is a farm's: the base's length, the target's, and both end to end by zstd.
    job: b => {
      const v = new DataView(b.buffer, b.byteOffset), bn = v.getUint32(0, true), tn = v.getUint32(4, true);
      const z = put(b.subarray(8)), both = room(bn + tn);
      if (!x.unzstd(both, bn + tn, z, b.length - 8)) throw new Error('a job cut short');
      x.release(z);
      const m = () => new Uint8Array(x.memory.buffer), b1 = room(bn), t1 = room(tn);
      m().copyWithin(b1, both, both + bn);
      m().copyWithin(t1, both + bn, both + bn + tn);
      x.release(both);
      return at(b1, bn, t1, tn);
    },
    memory: () => x.memory.buffer.byteLength,
  };
}
if (typeof module !== 'undefined') module.exports = { load };

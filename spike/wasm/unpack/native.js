// The Rust op's module, as Go calls it (preflate.go).
// Views into a module's memory are good only until its next call, which may grow it.
globalThis.reassembleNative = (() => {
  const u8 = m => new Uint8Array(m.memory.buffer);

  function preflate(mod) {
    // A Rust panic traps, and leaves the instance unfit: each stream gets its own, which also
    // gives its memory back.
    class Recreator {
      constructor(limit) {
        this.x = new WebAssembly.Instance(mod, {}).exports;
        this.at = 0; this.cap = 0;
        this.out = this.room(64); // a pf_buf for output at 0, one for an error at 8
        this.at = 0; this.cap = 0;
        this.r = this.x.pf_recreator_new(limit, 0);
      }
      // The library exports no allocator: grown pages are the caller's own.
      room(n) {
        if (this.cap >= n) return this.at;
        this.cap = Math.ceil(n / 65536) * 65536;
        const was = this.x.memory.grow(this.cap / 65536);
        if (was < 0) throw new Error('preflate: out of memory');
        return this.at = was * 65536;
      }
      reserve(plain, corr) {
        const p = this.room(plain + corr);
        this.n = [plain, corr];
        return [u8(this.x).subarray(p, p + plain), u8(this.x).subarray(p + plain, p + plain + corr)];
      }
      buf(p) { const d = new DataView(this.x.memory.buffer), at = d.getUint32(p, true); return u8(this.x).subarray(at, at + d.getUint32(p + 4, true)); }
      // take gives what the last call put out; drop frees it.
      done(rc) {
        if (rc === 0) return this.buf(this.out);
        throw new Error('preflate: ' + new TextDecoder().decode(this.buf(this.out + 8)));
      }
      feed() { return this.done(this.x.pf_recreator_feed(this.r, this.at, this.n[0], this.at + this.n[0], this.n[1], this.out, this.out + 8)); }
      finish() { return this.done(this.x.pf_recreator_finish(this.r, this.out, this.out + 8)); }
      drop() { this.x.pf_free(this.out); }
    }
    return { recreator: limit => new Recreator(limit) };
  }

  return { init(mods) { this.preflate = preflate(mods.preflate); } };
})();

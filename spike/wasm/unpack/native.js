// The C and Rust ops' modules, as Go calls them (internal/zlib/zlib_js.go, preflate.go).
// Views into a module's memory are good only until its next call, which may grow it.
globalThis.reassembleNative = (() => {
  const u8 = m => new Uint8Array(m.memory.buffer);

  function zlib(mod) {
    const wasi = new Proxy({}, { get: (_, name) => () => { throw new Error('zlib called ' + name); } });
    const x = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: wasi }).exports;
    x._initialize?.();
    // One buffer for inputs, one for outputs, grown as needed.
    const bufs = [{ p: 0, n: 0 }, { p: 0, n: 0 }];
    const room = (b, n) => {
      if (b.n >= n) return b.p;
      if (b.p) x.free(b.p);
      b.n = Math.max(n, 2 * b.n, 1 << 16);
      if (!(b.p = x.malloc(b.n))) throw new Error('zlib: out of memory');
      return b.p;
    };
    let ends = 0, ins = 0;
    return {
      deflater: (l, w, m, s) => x.zs_new(l, w, m, s),
      free: s => x.zs_free(s),
      reserve(n, endBytes) {
        const p = room(bufs[0], endBytes + n + 1);
        ends = p; ins = p + endBytes; // the 8-byte ends first, aligned as malloc is
        return [u8(x).subarray(ins, ins + n), u8(x).subarray(ends, ends + endBytes)];
      },
      feed(s, n, finish) {
        let out = new Uint8Array(0);
        for (let at = 0; ;) {
          const cap = 1 << 18, dst = room(bufs[1], cap + 8) + 8, more = dst - 8;
          const k = x.zs_feed(s, ins + at, n - at, dst, cap, finish ? 1 : 0, more);
          if (k < 0) return k;
          const d = new DataView(x.memory.buffer), got = u8(x).subarray(dst, dst + k);
          at = n - d.getUint32(s + 4, true); // avail_in
          if (!d.getInt32(more, true)) {
            if (!out.length) return got;
            const all = new Uint8Array(out.length + k); all.set(out); all.set(got, out.length); return all;
          }
          const all = new Uint8Array(out.length + k); all.set(out); all.set(got, out.length); out = all;
        }
      },
      each(s, n, count) {
        const d = new DataView(x.memory.buffer);
        let cap = 1, at = 0;
        for (let i = 0; i < count; i++) {
          const e = Number(d.getBigInt64(ends + 8 * i, true));
          cap += x.zs_bound(s, e - at) >>> 0; at = e;
        }
        const outs = room(bufs[1], 8 * count + cap), dst = outs + 8 * count;
        const r = x.zs_each(s, dst, cap, ins, ends, outs, count);
        if (r < 0) return r;
        const total = Number(new DataView(x.memory.buffer).getBigInt64(outs + 8 * (count - 1), true));
        return [u8(x).subarray(dst, dst + total), u8(x).subarray(outs, outs + 8 * count)];
      },
    };
  }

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

  return { init(mods) { this.zlib = zlib(mods.zlib); this.preflate = preflate(mods.preflate); } };
})();

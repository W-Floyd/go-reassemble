package hdiffpatch

import (
	"bytes"
	"math/rand/v2"
	"os"
	"slices"
	"syscall"
	"testing"
	"unsafe"
)

// guarded is b in a Buffer that ends flush against an unreadable page, so that a read past
// its end faults.
func guarded(t *testing.T, b []byte) *Buffer {
	if len(b) == 0 {
		return nil
	}
	ps := os.Getpagesize()
	pages := (len(b) + ps - 1) / ps
	m, err := syscall.Mmap(-1, 0, (pages+1)*ps, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mprotect(m[pages*ps:], syscall.PROT_NONE); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Munmap(m) })
	s := m[pages*ps-len(b) : pages*ps]
	copy(s, b)
	return &Buffer{p: unsafe.Pointer(&s[0]), n: len(b)}
}

func noise(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// records is n bytes of fixed-size records holding counters and text, as map and index
// files are: compressible, and changed in small values by a new release.
func records(r *rand.Rand, n int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		b.WriteString("rec")
		b.Write([]byte{byte(i), byte(i >> 8), byte(i >> 16), byte(r.IntN(4))})
		b.WriteString([]string{"north", "south", "east", "west"}[r.IntN(4)])
		b.WriteByte(0)
	}
	return b.Bytes()[:n]
}

// TestRoundTrip diffs pairs both ways (in memory and streamed) and patches each back: every
// patch must rebuild the target byte for byte, and a small edit must make a small patch. The
// in-memory diff must read neither input past its end.
func TestRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	base := noise(r, 1<<20)
	recs := records(r, 1<<20)
	scattered := slices.Clone(recs)
	for i := 0; i < len(scattered); i += 997 {
		scattered[i]++
	}
	// From 2 MiB of old the search runs batched over a 2-byte prefix table, from 64 MiB over a
	// 3-byte one. New is short runs from all over old, too short for the block match and
	// apart in old, so each needs the search: a wrong table would lose them.
	big := noise(r, 65<<20)
	chunks := func(old []byte) []byte {
		var b []byte
		for len(b) < 2<<20 {
			n := 64 + r.IntN(192)
			i := r.IntN(len(old) - n)
			b = append(b, old[i:i+n]...)
		}
		return b
	}
	// The search starts a compare past the bytes a range table keys on, but a bucket ends with
	// the suffix one byte shorter than its key: old's last byte, after (byte-1, 0xff). New is
	// over 3 times old, which the search then takes whole.
	tail := slices.Concat(big[:3<<20-1], []byte{0x80})
	tests := []struct {
		name     string
		old, new []byte
		maxMem   int // the in-memory patch may be at most this, or 0 for no bound
	}{
		{"identical", base, slices.Clone(base), 1 << 10},
		{"one edit", base, func() []byte { b := slices.Clone(base); b[len(b)/2] ^= 0xff; return b }(), 1 << 10},
		{"insertion", base, slices.Concat(base[:1<<19], []byte("inserted"), base[1<<19:]), 1 << 10},
		{"scattered values", recs, scattered, 32 << 10},
		{"unrelated", base, noise(r, 1<<19), 0},
		{"empty old", nil, base[:4096], 0},
		{"empty new", base, nil, 64},
		{"both empty", nil, nil, 64},
		{"step boundary", base[:StepMem], slices.Concat(base[:StepMem-1], []byte{1, 2}), 1 << 10},
		{"window boundary", recs[:1<<DictBits>>4], slices.Concat(recs[:1<<DictBits>>4], recs[:1<<10]), 2 << 10},
		{"one byte", []byte{1}, []byte{2}, 0},
		{"batched search", big[:3<<20], chunks(big[:3<<20]), 128 << 10},
		{"prefix table", big, chunks(big), 128 << 10},
		{"last suffix", tail, bytes.Repeat([]byte{0x7f, 0xff, 0xff, 0xff}, 10<<18), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mem, err := DiffBuffers(guarded(t, tt.old), guarded(t, tt.new), 2)
			if err != nil {
				t.Fatal(err)
			}
			if tt.maxMem > 0 && len(mem) > tt.maxMem {
				t.Errorf("in-memory patch of %d bytes, want at most %d", len(mem), tt.maxMem)
			}
			str, n, err := DiffStream(bytes.NewReader(tt.old), int64(len(tt.old)), bytes.NewReader(tt.new), int64(len(tt.new)), Level, true)
			if err != nil {
				t.Fatal(err)
			}
			if n != int64(len(str)) {
				t.Errorf("stream patch measured %d bytes, made %d", n, len(str))
			}
			if s, err := Screen(bytes.NewReader(tt.old), int64(len(tt.old)), bytes.NewReader(tt.new), int64(len(tt.new))); err != nil || s <= 0 {
				t.Errorf("screen: %d, %v", s, err)
			}
			for _, p := range []struct {
				mode  string
				patch []byte
			}{{"memory", mem}, {"stream", str}} {
				var out bytes.Buffer
				info, err := Patch(bytes.NewReader(tt.old), int64(len(tt.old)), bytes.NewReader(p.patch), int64(len(p.patch)), int64(len(tt.new)), &out)
				if err != nil {
					t.Fatalf("%s: %v", p.mode, err)
				}
				if !bytes.Equal(out.Bytes(), tt.new) {
					t.Fatalf("%s: patched %d bytes, not the %d of the target", p.mode, out.Len(), len(tt.new))
				}
				if info.StepMem > StepMem || (info.CompressedSize > 0 && info.CompressType != "zstd") {
					t.Errorf("%s: header %+v", p.mode, info)
				}
			}
			if Live() != 0 {
				t.Errorf("%d bytes of C memory still counted", Live())
			}
		})
	}
}

// TestPatchRejects checks Patch fails, rather than writing wrong bytes, on a patch that does
// not fit.
func TestPatchRejects(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	old := noise(r, 64<<10)
	new := slices.Concat(old[:1000], []byte("x"), old[1000:])
	p, err := Diff(old, new, 1)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		old, patch []byte
		oldN, newN int64
	}{
		{"truncated", old, p[:len(p)/2], int64(len(old)), int64(len(new))},
		{"wrong new size", old, p, int64(len(old)), int64(len(new)) + 1},
		{"wrong old size", old[:len(old)-1], p, int64(len(old)) - 1, int64(len(new))},
		{"not a patch", old, []byte("HDIFFSF20&garbage"), int64(len(old)), int64(len(new))},
	}
	for _, c := range cases {
		var out bytes.Buffer
		if _, err := Patch(bytes.NewReader(c.old), c.oldN, bytes.NewReader(c.patch), int64(len(c.patch)), c.newN, &out); err == nil {
			t.Errorf("%s: patched %d bytes", c.name, out.Len())
		}
	}
}

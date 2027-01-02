package cerom

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/W-Floyd/go-lzx/ce"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/celzx"
	opcelzx "github.com/W-Floyd/go-reassemble/ops/celzx"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

const load = 0x80300000

// image is a ROM of a module of one section, and two files, one sharing the section's bytes. file is
// as it is there, of size bytes once decompressed.
func image(section, file []byte, size int) []byte {
	le := binary.LittleEndian
	b := make([]byte, 0x1000)
	put := func(p []byte) uint32 {
		at := uint32(len(b))
		b = append(b, p...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return load + at
	}
	words := func(vs ...uint32) (p []byte) {
		for _, v := range vs {
			p = le.AppendUint32(p, v)
		}
		return p
	}
	data, text := put(section), put(file)
	mod, name, shared := put([]byte("nk.exe\x00")), put([]byte("a.txt\x00")), put([]byte("b.txt\x00"))
	e32 := put(words(1))
	o32 := put(words(uint32(len(section)), 0x1000, uint32(len(section)), data, 0, 0x20))
	toc := uint32(len(b))
	h := make([]uint32, headerLen/4)
	h[2], h[4], h[12] = load, 1, 2
	b = append(b, words(h...)...)
	b = append(b, words(7, 0, 0, uint32(len(section)), mod, e32, o32, load)...)
	b = append(b, words(7, 0, 0, uint32(size), uint32(len(file)), name, text)...)
	b = append(b, words(7, 0, 0, uint32(len(section)), uint32(len(section)), shared, data)...)
	le.PutUint32(b[toc+12:], load+uint32(len(b)))
	copy(b[magicAt:], "ECEC")
	le.PutUint32(b[magicAt+4:], load+toc)
	le.PutUint32(b[magicAt+8:], toc)
	return b
}

func TestAnalyze(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	rom := image(rnd(20_000), rnd(30_000), 30_000)
	plain := append(rnd(6000), make([]byte, 6000)...)
	z, err := ce.Compress(t.Context(), nil, plain)
	if err != nil {
		t.Fatal(err)
	}
	packed := image(rnd(20_000), z, len(plain))
	badTOC := bytes.Clone(rom)
	binary.LittleEndian.PutUint32(badTOC[magicAt+4:], 0)
	scanned := func(roms ...[]byte) []byte {
		b := make([]byte, 1<<20)
		for _, r := range roms {
			b = append(b, r...)
			b = append(b, make([]byte, 512-len(b)%512+1024)...)
		}
		return b
	}
	parts := []string{"modules/nk.exe/0", "files/a.txt"}
	for _, tt := range []struct {
		name  string
		image []byte
		want  []string
		holds []byte // a file's, decompressed
	}{
		{"compressed file", packed, parts, plain},
		{"padded", append(bytes.Clone(rom), make([]byte, 1<<20)...), []string{"rom1.nb0"}, nil},
		{"random before it", append(rnd(1<<20), rom...), nil, nil},
		{"rom", rom, parts, nil},
		{"in an image, twice", scanned(rom, rom), []string{"rom1.nb0", "rom2.nb0"}, nil},
		{"bad header", badTOC, nil, nil},
		{"cut short", rom[:len(rom)-1], nil, nil},
		{"bad one in an image", scanned(badTOC), nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			reg := reassemble.NewRegistry()
			for _, op := range []reassemble.Op{splice.Op{}, opcelzx.Op{}} {
				if err := reg.RegisterOp(op); err != nil {
					t.Fatal(err)
				}
			}
			for i, a := range []reassemble.Analyzer{Scan{}, Analyzer{}, celzx.Analyzer{}} {
				if err := reg.RegisterAnalyzer(a, i); err != nil {
					t.Fatal(err)
				}
			}
			st := memstore.New()
			a := reassemble.New(st, reg)
			defer a.Close()
			d, err := a.Ingest(ctx, bytes.NewReader(tt.image), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.Verify(ctx, d.ID, false); err != nil {
				t.Fatal(err)
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range rs {
				for _, e := range r.Meta.Entries {
					got = append(got, e.Path)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("%q, want %q", got, tt.want)
			}
			if tt.holds != nil {
				if b, err := st.OpenBlob(reassemble.DefaultHash.Sum(tt.holds)); err != nil {
					t.Errorf("the file is not there decompressed: %v", err)
				} else {
					b.Close()
				}
			}
		})
	}
}

// TestHostile: no change to the tables makes it panic, or gives a part that is not in the ROM.
func TestHostile(t *testing.T) {
	rom := image(make([]byte, 20_000), make([]byte, 30_000), 30_000)
	toc := int(binary.LittleEndian.Uint32(rom[magicAt+8:])) - 200 // and the names and headers before it
	r := rand.New(rand.NewPCG(11, 12))
	edges := []uint32{0, 1, 0xffff, 0x7fffffff, 0x80000000, 0xffffffff, load, load + uint32(len(rom))}
	taken := 0
	for range 50_000 {
		b := bytes.Clone(rom)
		for range 1 + r.IntN(3) {
			at := toc + r.IntN((len(rom)-toc)/4)*4
			if r.IntN(4) == 0 {
				at = magicAt + 4*r.IntN(3)
			}
			binary.LittleEndian.PutUint32(b[at:], edges[r.IntN(len(edges))]+uint32(r.IntN(9))-4)
		}
		h, err := parse(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			continue
		}
		parts, err := h.parts(b[:h.size])
		if err != nil {
			continue
		}
		taken++
		for _, p := range parts {
			if p.off < 0 || p.n <= 0 || p.off+p.n > int64(h.size) {
				t.Fatalf("a part of %d bytes at %d, of %d", p.n, p.off, h.size)
			}
		}
	}
	if taken == 0 {
		t.Error("none taken")
	}
}

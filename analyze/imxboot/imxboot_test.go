package imxboot

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func table(b []byte, at int, entry, dcd, data, self uint32) {
	copy(b[at:], []byte{0xd1, 0, ivtLen, 0x40})
	for i, v := range []uint32{entry, 0, dcd, data, self, 0, 0} {
		binary.LittleEndian.PutUint32(b[at+4+4*i:], v)
	}
}

func words(b []byte, at int, vs ...uint32) {
	for i, v := range vs {
		binary.LittleEndian.PutUint32(b[at+4*i:], v)
	}
}

// Disks from their start, with a plugin of 1,000 bytes at 0x460 or a DCD, and a bootloader of 30,000
// whose first byte is a zero.
func disks() (plugin, plain, code, boot []byte) {
	r := rand.New(rand.NewPCG(7, 8))
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32()) | 1
		}
		return b
	}
	code, boot = rnd(1000), rnd(30_000)
	boot[0] = 0
	plugin, plain = make([]byte, 0x10000), make([]byte, 0x10000)

	table(plugin, 0x400, 0x907460, 0, 0x907440, 0x907400)
	table(plugin, 0x420, 0x10001400, 0, 0x90744c, 0x907420)
	words(plugin, 0x440, 0x907000, 0x1000, 1, 0x10000000, 0x10000, 0)
	copy(plugin[0x460:], code)
	copy(plugin[0x1400:], boot)

	table(plain, 0x400, 0x10001000, 0x1000042c, 0x10000420, 0x10000400)
	words(plain, 0x420, 0x10000000, 0x10000, 0)
	copy(plain[0x42c:], []byte{0xd2, 0, 12, 0x40, 1, 2, 3, 4, 5, 6, 7, 8})
	copy(plain[0x1000:], boot)
	return
}

func TestAnalyze(t *testing.T) {
	plugin, plain, code, boot := disks()
	edit := func(b []byte, at int, v uint32) []byte {
		b = bytes.Clone(b)
		words(b, at, v)
		return b
	}
	type parts map[string][]byte
	both := parts{"plugin.bin": code, "bootloader.bin": boot}
	after := bytes.Repeat([]byte("after"), 2000)
	for _, tt := range []struct {
		name  string
		image []byte
		want  parts
	}{
		{"plugin", plugin, both},
		{"from sector 1", plugin[0x200:], both},
		{"from the table", plugin[0x400:], both},
		{"cut of its zeros", plugin[0x400 : 0x1400+30_000], both},
		{"dcd", plain, parts{"bootloader.bin": boot}},
		{"more after", slices.Concat(plain, after), parts{"bootloader.bin": boot, "rest.bin": after}},
		{"cut in the plugin", plugin[:0x800], nil},
		{"cut in the table", plugin[:0x410], nil},
		{"entry outside", edit(plain, 0x404, 0x20000000), nil},
		{"entry in the table", edit(plain, 0x404, 0x10000404), nil},
		{"boot data outside", edit(plain, 0x410, 0xffffffff), nil},
		{"dcd outside", edit(plain, 0x40c, 0x1000ffff), nil},
		{"too long", edit(plain, 0x424, 0xffffffff), nil},
		{"no second table", edit(plugin, 0x420, 0), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(splice.Op{}); err != nil {
				t.Fatal(err)
			}
			if err := reg.RegisterAnalyzer(Analyzer{}, 0); err != nil {
				t.Fatal(err)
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
			got := 0
			for _, r := range rs {
				for _, e := range r.Meta.Entries {
					got++
					if in := r.Inputs[e.Input]; in.Ref == nil || in.Ref.ID != reassemble.DefaultHash.Sum(tt.want[e.Path]) {
						t.Errorf("%s is not as it was put there", e.Path)
					}
				}
			}
			if got != len(tt.want) {
				t.Errorf("%d parts, want %d", got, len(tt.want))
			}
		})
	}
}

// TestHostile: no change to the headers makes it panic.
func TestHostile(t *testing.T) {
	plugin, plain, _, _ := disks()
	r := rand.New(rand.NewPCG(9, 10))
	edges := []uint32{0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x10000000, 0x907000}
	for _, b := range [][]byte{plugin, plain} {
		for range 20_000 {
			c := bytes.Clone(b[:0x2000])
			for range 1 + r.IntN(3) {
				v := edges[r.IntN(len(edges))] + uint32(r.IntN(64))
				words(c, 0x404+4*r.IntN(22), v)
			}
			for at := 0x400; at < 0x460; at += 4 {
				m, err := parse(c, at, 0)
				if err == nil && (m.entry < m.headers || m.entry >= m.end || m.end > len(c)) {
					t.Fatalf("taken: %+v", m)
				}
			}
		}
	}
}

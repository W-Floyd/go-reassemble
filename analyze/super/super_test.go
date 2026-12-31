package super_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

const (
	block = 4096
	slot  = 4096
	data  = 3*block + 4*slot // two slots, and their backups
)

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

type extent struct {
	at, n  int // bytes
	kind   uint32
	device uint32
}

type partition struct {
	name    string
	extents []extent
}

func sign(b []byte, at int) {
	clear(b[at : at+32])
	sum := sha256.Sum256(b)
	copy(b[at:], sum[:])
}

func metadata(size, devices int, ps []partition) []byte {
	le := binary.LittleEndian
	var pt, et []byte
	first := 0
	for _, p := range ps {
		pt = append(pt, append([]byte(p.name), make([]byte, 36-len(p.name))...)...)
		for _, v := range []int{1, first, len(p.extents), 0} {
			pt = le.AppendUint32(pt, uint32(v))
		}
		first += len(p.extents)
		for _, e := range p.extents {
			et = le.AppendUint64(et, uint64(e.n/512))
			et = le.AppendUint32(et, e.kind)
			et = le.AppendUint64(et, uint64(e.at/512))
			et = le.AppendUint32(et, e.device)
		}
	}
	dev := make([]byte, 64)
	le.PutUint64(dev[16:], uint64(size))
	dt := bytes.Repeat(dev, devices)
	tables := slices.Concat(pt, et, dt)
	h := make([]byte, 128)
	le.PutUint32(h, 0x414c5030)
	le.PutUint16(h[4:], 10)
	le.PutUint32(h[8:], 128)
	le.PutUint32(h[44:], uint32(len(tables)))
	sum := sha256.Sum256(tables)
	copy(h[48:], sum[:])
	for i, d := range [][3]int{{0, len(ps), 52}, {len(pt), first, 24}, {0, 0, 48}, {len(pt) + len(et), devices, 64}} {
		for k, v := range d {
			le.PutUint32(h[80+12*i+4*k:], uint32(v))
		}
	}
	sign(h, 12)
	return append(h, tables...)
}

// image is noise wherever a partition is, and zeros elsewhere, but for the metadata.
func image(size, devices int, ps ...partition) []byte {
	b := make([]byte, size)
	g := make([]byte, 52)
	for i, v := range []uint32{0x616c4467, 52} {
		binary.LittleEndian.PutUint32(g[4*i:], v)
	}
	for i, v := range []uint32{slot, 2, block} {
		binary.LittleEndian.PutUint32(g[40+4*i:], v)
	}
	sign(g, 8)
	copy(b[block:], g)
	copy(b[2*block:], g)
	for i := range 4 {
		copy(b[3*block+i*slot:], metadata(size, devices, ps))
	}
	for i, p := range ps {
		for k, e := range p.extents {
			if e.kind == 0 && e.at >= data && e.at+e.n <= size {
				copy(b[e.at:], noise(byte(16*i+k+1), e.n))
			}
		}
	}
	return b
}

func with(b []byte, at int, p []byte) []byte {
	b = bytes.Clone(b)
	copy(b[at:], p)
	return b
}

func TestSuper(t *testing.T) {
	const size = 6 << 20
	a := partition{"system_a", []extent{{at: data, n: 80 << 10}, {n: 8 << 10, kind: 1}, {at: 1 << 20, n: 40 << 10}}}
	v := partition{"vendor_a", []extent{{at: 512 << 10, n: 60 << 10}}}
	whole := image(size, 1, a, partition{name: "system_b"}, v)
	want := map[string][]byte{
		"system_a": slices.Concat(noise(1, 80<<10), make([]byte, 8<<10), noise(3, 40<<10)),
		"system_b": nil, "vendor_a": noise(33, 60<<10),
	}
	x := func(e extent) partition { return partition{"x", []extent{e}} }
	for _, tt := range []struct {
		name string
		data []byte
		want map[string][]byte // nil if it is refused
	}{
		{"extents in turn, zeros and an empty partition", whole, want},
		{"its first slot damaged", with(whole, 3*block+130, []byte("?")), want},
		{"both slots damaged, not the backups", with(whole, 3*block, make([]byte, 2*slot)), want},
		{"something after a partition, short", with(whole, 700<<10, noise(9, 5000)), want},
		{"a partition since deleted", with(whole, 2<<20, noise(9, 3<<20)), want},
		{"all copies damaged", with(whole, 3*block, make([]byte, 4*slot)), nil},
		{"its geometry damaged", with(whole, block+41, []byte{9}), nil},
		{"cut short", whole[:1<<20], nil},
		{"over two devices", image(size, 2, a), nil},
		{"on another device", image(size, 1, x(extent{at: 1 << 20, n: block, device: 1})), nil},
		{"of an unknown type", image(size, 1, x(extent{at: 1 << 20, n: block, kind: 2})), nil},
		{"past the end", image(size, 1, x(extent{at: size - block, n: 2 * block})), nil},
		{"far past the end", image(size, 1, x(extent{at: 1 << 62, n: block})), nil},
		{"over its metadata", image(size, 1, x(extent{at: 2 * block, n: block})), nil},
		{"one over another", image(size, 1, a, partition{"y", []extent{{at: 1<<20 + block, n: block}}}), nil},
		{"two of a name", image(size, 1, v, partition{name: "vendor_a"}), nil},
		{"a path for a name", image(size, 1, partition{"../x", v.extents}), nil},
		{"zeros past any size", image(size, 1, v, x(extent{n: 1 << 50, kind: 1})), nil},
		{"none with anything", image(size, 1, partition{name: "x"}), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			defer ar.Close()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "super.img"})
			if err != nil {
				t.Fatal(err)
			}
			l, err := st.MembersIn(ctx, d.ID, "")
			if tt.want == nil {
				if err == nil {
					t.Errorf("listed: %+v", l)
				}
			} else if err != nil || l.Analyzer != "super@1" || len(l.Entries) != len(tt.want) {
				t.Fatalf("lists %+v, %v", l, err)
			}
			for _, e := range l.Entries {
				var got bytes.Buffer
				if !e.Empty {
					if err := ar.Build(ctx, e.Member, &got); err != nil {
						t.Error(err)
					}
				}
				if w, ok := tt.want[e.Name]; !ok || !bytes.Equal(got.Bytes(), w) {
					t.Errorf("%s is %d bytes, not the %d it should be", e.Name, got.Len(), len(w))
				}
			}
			var got bytes.Buffer
			if err := ar.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Errorf("rebuilt otherwise: %v", err)
			}
		})
	}
}

// TestSuperShown: the partitions are shown from the start, each done once it is ingested.
func TestSuperShown(t *testing.T) {
	x := func(name string, at int) partition { return partition{name, []extent{{at: at, n: 64 << 10}}} }
	data := image(1<<20, 1, x("a", 128<<10), x("b", 512<<10), x("c", 576<<10))
	var ar *reassemble.Archive
	var got []string
	ar = reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithProgressMin(1), reassemble.WithConcurrency(1), reassemble.WithObserver(func(e reassemble.Event) {
		if s, ok := e.(reassemble.Stored); ok {
			for _, c := range ar.Chunks(nil) {
				if c.Name == "super@1" {
					got = append(got, fmt.Sprint(s.Path, c.Ends, c.States))
				}
			}
		}
	}))
	defer ar.Close()
	if _, err := ar.Ingest(t.Context(), bytes.NewReader(data), reassemble.Hint{Path: "super.img"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{
		"a[131072 196608 524288 589824 655360 1048576] [0 2 0 0 0 0]",
		"b[131072 196608 524288 589824 655360 1048576] [0 3 0 2 0 0]",
		"c[131072 196608 524288 589824 655360 1048576] [0 3 0 3 2 0]",
		"super.img[131072 196608 524288 589824 655360 1048576] [3 3 3 3 3 3]",
	}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

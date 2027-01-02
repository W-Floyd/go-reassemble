package xz

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/W-Floyd/go-lzma/lzma"
	"github.com/W-Floyd/go-lzma/xz"

	reassemble "github.com/W-Floyd/go-reassemble"
)

type memInput []byte

func (m memInput) Size() int64                    { return int64(len(m)) }
func (m memInput) Open() (io.ReadCloser, error)   { return m.OpenRange(0, m.Size()) }
func (m memInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(m), nil }
func (m memInput) Stored() bool                   { return true }
func (m memInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(bytes.NewReader(m), off, n)), nil
}

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

func file(t *testing.T, plain []byte, block int64) []byte {
	p := xz.New(lzma.XZ5_8_5, 6, false)
	p.Threaded, p.BlockSize = false, block
	b, err := p.Compress(t.Context(), nil, plain)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStreamLen(t *testing.T) {
	one := file(t, noise(1, 5000), 0)
	blocks := file(t, noise(2, 5000), 999)
	empty := file(t, nil, 0)
	set := func(b []byte, at int, v ...byte) []byte {
		b = slices.Clone(b)
		copy(b[len(b)+at:], v)
		return b
	}
	// A footer with its checksum right that leads back to no index.
	stray := make([]byte, 12)
	copy(stray[8:], "\x00\x04YZ")
	binary.LittleEndian.PutUint32(stray, crc32.ChecksumIEEE(stray[4:10]))
	for _, c := range []struct {
		name string
		b    []byte
		want int
	}{
		{"one block", one, len(one)},
		{"several", blocks, len(blocks)},
		{"none", empty, 32},
		{"more after it", slices.Concat(one, []byte("YZYZYZ"), blocks), len(one)},
		{"another after it", slices.Concat(empty, one), 32},
		{"false ends in its data", file(t, slices.Concat(noise(3, 1001), bytes.Repeat([]byte("YZ"), 9), stray, stray[1:], noise(4, 999)), 0), 2104},
		{"nothing", nil, 0},
		{"a header", one[:12], 0},
		{"a header and a stray footer", slices.Concat(one[:12], stray), 0},
		{"cut by a byte", one[:len(one)-1], 0},
		{"no footer", one[:len(one)-12], 0},
		{"its footer's checksum wrong", set(one, -12, one[len(one)-12]^1), 0},
		{"its index's checksum wrong", set(one, -16, one[len(one)-16]^1), 0},
		{"a block missing", slices.Concat(one[:12], one[1012:]), 0},
		{"its header's checksum wrong", slices.Concat(one[:8], []byte{one[8] ^ 1}, one[9:]), 0},
		{"another check in its header", slices.Concat([]byte(Magic), []byte{0, 1, 0x69, 0x22, 0xde, 0x36}, one[12:]), 0},
	} {
		if got := StreamLen(c.b); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	const enc = `{"release":50805,"lc":3,"lp":0,"pb":2,"dict":8388608,"mode":"normal","finder":"bt4","nice":64}`
	with := func(old, new string) string {
		return `{"streams":[{"check":4,"encoder":` + strings.Replace(enc, old, new, 1) + `,"blocks":[{"size":100,"header":12,"dict":8388608}]}]}`
	}
	block := func(b string) string {
		return `{"streams":[{"check":4,"encoder":` + enc + `,"blocks":[` + b + `]}]}`
	}
	for _, c := range []struct {
		name   string
		params string
		inputs []int64
		ok     bool
	}{
		{"one", with("", ""), []int64{100}, true},
		{"an index", with("", ""), []int64{100, 5000}, true},
		{"no inputs", with("", ""), nil, false},
		{"three", with("", ""), []int64{100, 1, 1}, false},
		{"another size", with("", ""), []int64{99}, false},
		{"an index past any", with("", ""), []int64{100, 65 << 20}, false},
		{"no streams", `{}`, []int64{0}, false},
		{"a release not listed", with("50805", "50806"), []int64{100}, false},
		{"release 0", with("50805", "0"), []int64{100}, false},
		{"a dictionary over the limit", with("8388608", "4294967295"), []int64{100}, false},
		{"a dictionary of 0", with("8388608", "0"), []int64{100}, false},
		{"a finder of no name", with("bt4", "bt5"), []int64{100}, false},
		{"a mode of no name", with("normal", ""), []int64{100}, false},
		{"lc and lp over 4", with(`"lp":0`, `"lp":2`), []int64{100}, false},
		{"pb under 0", with(`"pb":2`, `"pb":-1`), []int64{100}, false},
		{"nice 1", with("64", "1"), []int64{100}, false},
		{"nice 274", with("64", "274"), []int64{100}, false},
		{"depth under 0", with("64", `64,"depth":-1`), []int64{100}, false},
		{"a size under 0", block(`{"size":-1,"header":12,"dict":8388608},{"size":101,"header":12,"dict":8388608}`), []int64{100}, false},
		{"sizes that overflow", block(`{"size":9223372036854775807,"header":12,"dict":8388608},{"size":9223372036854775807,"header":12,"dict":8388608}`), []int64{-2}, false},
		{"over what a file may hold", block(`{"size":536870913,"header":12,"dict":8388608}`), []int64{536870913}, false},
		{"a header of 1 MB", block(`{"size":100,"header":1048576,"dict":8388608}`), []int64{100}, false},
		{"a header of 13", block(`{"size":100,"header":13,"dict":8388608}`), []int64{100}, false},
		{"four filters", block(`{"size":100,"header":32,"dict":8388608,"filters":[{"id":4},{"id":4},{"id":4},{"id":4}]}`), []int64{100}, false},
		{"LZMA2 as a filter", block(`{"size":100,"header":12,"dict":8388608,"filters":[{"id":33}]}`), []int64{100}, false},
		{"compressed by nothing", `{"streams":[{"check":4,"blocks":[{"size":100,"header":12,"dict":8388608}]}]}`, []int64{100}, false},
		{"check 16", `{"streams":[{"check":16}]}`, []int64{0}, false},
		{"zeros not by 4", `{"streams":[{"check":4,"padding":3}]}`, []int64{0}, false},
		{"zeros without end", `{"streams":[{"check":4,"padding":4611686018427387904}]}`, []int64{0}, false},
	} {
		if err := (Op{}).Check(json.RawMessage(c.params), c.inputs, 100); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// An index changes nothing that a build writes, whatever is in it.
func TestIndex(t *testing.T) {
	plain := bytes.Repeat(noise(5, 1_000_000), 17)
	other := bytes.Repeat(noise(6, 1_000_000), 17)
	p := Params{Streams: []Stream{{Check: 4, Encoder: &Encoder{Release: 50805, LC: 3, PB: 2, Dict: 8 << 20, Mode: "normal", Finder: "bt4", Nice: 64},
		Blocks: []Block{{Size: 17_000_000, Header: 12, Dict: 8 << 20}}}}}
	params, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := file(t, plain, 0)
	_, index, err := Compress(t.Context(), p, plain)
	if err != nil || index == nil {
		t.Fatal(len(index), err)
	}
	_, others, err := Compress(t.Context(), p, other)
	if err != nil {
		t.Fatal(err)
	}
	flipped := func(at int) []byte {
		b := slices.Clone(index)
		b[at] ^= 0x55
		return b
	}
	for _, c := range []struct {
		name  string
		index []byte
	}{
		{"its own", index}, {"none", nil}, {"empty", []byte{}}, {"noise", noise(7, 9000)}, {"cut short", index[:len(index)/2]},
		{"another file's", others}, {"its first byte wrong", flipped(0)}, {"a byte wrong", flipped(len(index) / 2)}, {"its last byte wrong", flipped(len(index) - 1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in := []reassemble.Input{memInput(plain)}
			if c.index != nil {
				in = append(in, memInput(c.index))
			}
			var b bytes.Buffer
			if err := (Op{}).Build(t.Context(), nil, params, in, int64(len(want)), &b); err != nil || !bytes.Equal(b.Bytes(), want) {
				t.Errorf("%d bytes, %v", b.Len(), err)
			}
		})
	}
}

func TestShapeOf(t *testing.T) {
	program := func(plain int, f func(*xz.Program)) []byte {
		p := xz.New(lzma.XZ5_8_5, 6, false)
		p.Threaded = false
		f(&p)
		b, err := p.Compress(t.Context(), nil, noise(1, plain))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	one := program(5000, func(*xz.Program) {})
	small := program(5000, func(p *xz.Program) { p.LZMA.DictSize = 3 << 19 })
	filters := program(5000, func(p *xz.Program) {
		p.Filters = []xz.Filter{{ID: xz.Delta, Start: 4}, {ID: xz.ARM64}}
	})
	threads := program(5000, func(p *xz.Program) { p.Threaded, p.BlockSize = true, 999 })
	for _, c := range []struct {
		name string
		b    []byte
		want Shape
		ok   bool
	}{
		{"one block", one, Shape{5000, 8 << 20, 1}, true},
		{"a dictionary not a power of 2", small, Shape{5000, 3 << 19, 1}, true},
		{"filters", filters, Shape{5000, 8 << 20, 1}, true},
		{"blocks with sizes", threads, Shape{5000, 8 << 20, 6}, true},
		{"streams, zeros between, the larger dictionary last", slices.Concat(small, []byte{0, 0, 0, 0}, one, []byte{0, 0, 0, 0}), Shape{10_000, 8 << 20, 2}, true},
		{"of nothing", file(t, nil, 0), Shape{}, true},
		{"the largest dictionary", program(5000, func(p *xz.Program) { p.LZMA.DictSize = 256 << 20 }), Shape{5000, 256 << 20, 1}, true},
		{"a dictionary over that", program(5000, func(p *xz.Program) { p.LZMA.DictSize = 384 << 20 }), Shape{}, false},
		{"that, after a stream", slices.Concat(one, program(5000, func(p *xz.Program) { p.LZMA.DictSize = 1 << 30 })), Shape{}, false},
		{"cut short", one[:len(one)-1], Shape{}, false},
		{"bytes after it", append(slices.Clone(one), 1, 2, 3, 4), Shape{}, false},
		{"zeros not by 4 after it", append(slices.Clone(one), 0, 0), Shape{}, false},
	} {
		got, err := ShapeOf(c.b)
		if (err == nil) != c.ok || c.ok && got != c.want {
			t.Errorf("%s: %+v, %v; want %+v", c.name, got, err, c.want)
		}
	}
	for i := range threads { // no byte wrong makes it panic, or claim more than a file may
		for _, v := range []byte{0, 1, 0x7f, 0xff} {
			b := slices.Clone(threads)
			b[i] = v
			if s, err := ShapeOf(b); err == nil && (s.Plain > MaxPlain || s.Dict > maxDict) {
				t.Fatalf("byte %d as %d: %+v", i, v, s)
			}
		}
	}
	// An index with its checksum right that claims what no file may hold.
	x := []byte{0, 2, 16, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 16, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0, 0}
	x = binary.LittleEndian.AppendUint32(x, crc32.ChecksumIEEE(x))
	foot := binary.LittleEndian.AppendUint32(nil, uint32(len(x)/4-1))
	foot = append(foot, one[6:8]...)
	block := one[12:28]
	b := slices.Concat(one[:12], block, block, x, binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(foot)), foot, []byte("YZ"))
	if StreamLen(b) != len(b) {
		t.Fatal("the stream is not one")
	}
	if s, err := ShapeOf(b); err == nil {
		t.Errorf("sizes that overflow: %+v", s)
	}
}

func TestBudget(t *testing.T) {
	b := newBudget(100)
	a, err := b.acquire(t.Context(), 60)
	if err != nil {
		t.Fatal(err)
	}
	if k := b.upTo(9, 15); k != 2 {
		t.Errorf("%d shares of 15 beside 60, want 2", k)
	}
	b.release(30)
	ctx, cancel := context.WithCancel(t.Context())
	gone := make(chan error)
	go func() { _, err := b.acquire(ctx, 50); gone <- err }()
	cancel()
	if err := <-gone; err != context.Canceled {
		t.Errorf("cancelled, waiting: %v", err)
	}
	got := make(chan func())
	go func() { r, _ := b.acquire(t.Context(), 500); got <- r }()
	select {
	case <-got:
		t.Error("one over all of it, beside another")
	case <-time.After(20 * time.Millisecond):
	}
	a()
	r := <-got // alone
	if k := b.upTo(9, 1); k != 0 {
		t.Errorf("%d shares past the limit", k)
	}
	r()
	if b.used != 0 {
		t.Errorf("%d bytes held at the end", b.used)
	}
}

package lzma

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"runtime"
	"testing"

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

// failing is an input whose reads end early, with err or as if it were shorter.
type failing struct {
	memInput
	at  int64
	err error
}

func (f failing) Open() (io.ReadCloser, error) { return f.OpenRange(0, f.Size()) }
func (f failing) OpenRange(off, n int64) (io.ReadCloser, error) {
	r := io.Reader(io.NewSectionReader(bytes.NewReader(f.memInput), off, max(0, min(n, f.at-off))))
	if f.err != nil && off+n > f.at {
		r = io.MultiReader(r, errReader{f.err})
	}
	return io.NopCloser(r), nil
}

type errReader struct{ error }

func (e errReader) Read([]byte) (int, error) { return 0, e.error }

type made struct {
	params        json.RawMessage
	plain, stream []byte
	index         []byte
}

// make1 is a stream of some 600 KB of plain text with a point about every 50 KB.
func make1(t *testing.T) made {
	header, prefix := []byte{0x48, 0, 0, 1, 0}, []byte("a table")
	p, err := ParseProps(header)
	if err != nil {
		t.Fatal(err)
	}
	s := Settings{Finder: "bt4", Nice: 64}
	rnd := rand.New(rand.NewPCG(5, 6))
	m := made{stream: bytes.Clone(header)}
	for len(m.plain) < 600_000 {
		if rnd.IntN(3) == 0 && len(m.plain) > 1000 {
			at := rnd.IntN(len(m.plain) - 500)
			m.plain = append(m.plain, m.plain[at:at+rnd.IntN(500)]...)
		} else {
			m.plain = append(m.plain, byte(rnd.IntN(60)))
		}
	}
	m.index, err = BuildIndex(t.Context(), p, s, bytes.NewReader(append(prefix, m.plain...)), 50_000, writerFunc(func(b []byte) error { m.stream = append(m.stream, b...); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	if n := binary.LittleEndian.Uint32(m.index[5:]); n < 10 {
		t.Fatalf("%d points", n)
	}
	if m.params, err = json.Marshal(NewParams(header, prefix, s)); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m made) build(ctx context.Context, plain reassemble.Input, index []byte, off, n int64) ([]byte, error) {
	inputs := []reassemble.Input{plain}
	if index != nil {
		inputs = append(inputs, memInput(index))
	}
	var b bytes.Buffer
	err := Op{}.BuildRange(ctx, nil, m.params, inputs, int64(len(m.stream)), off, n, &b)
	return b.Bytes(), err
}

func TestBuild(t *testing.T) {
	m := make1(t)
	size := int64(len(m.stream))
	for _, tt := range []struct {
		name   string
		index  []byte
		memory int64
		cores  int
	}{
		{"no index", nil, DefaultMemory, 8},
		{"index", m.index, DefaultMemory, 8},
		{"index, no memory to spare", m.index, 0, 8},
		{"index, memory for one more", m.index, 2 << 20, 8},
		{"index, one core", m.index, DefaultMemory, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(tt.cores))
			SetMemory(tt.memory)
			defer SetMemory(DefaultMemory)
			rgs := [][2]int64{{0, size}, {0, 3}, {0, 5}, {3, 10}, {5, 1}, {size - 1, 1}, {size / 2, size / 3}, {7, 0}}
			for i := range int64(6) {
				rgs = append(rgs, [2]int64{size * i / 7, 1000})
			}
			for _, r := range rgs {
				got, err := m.build(t.Context(), memInput(m.plain), tt.index, r[0], r[1])
				if err != nil || !bytes.Equal(got, m.stream[r[0]:r[0]+r[1]]) {
					t.Errorf("[%d, +%d): %d bytes, %v", r[0], r[1], len(got), err)
				}
				if h := held.Load(); h != 0 {
					t.Fatalf("[%d, +%d): %d bytes still held", r[0], r[1], h)
				}
			}
		})
	}
}

// TestBuildFails: a build that cannot be made says so, promptly, and lets go of its memory.
func TestBuildFails(t *testing.T) {
	m := make1(t)
	stop, cancel := context.WithCancel(t.Context())
	cancel()
	boom, size := errors.New("boom"), int64(len(m.stream))
	stateLen := int(binary.LittleEndian.Uint32(m.index[1:]))
	point := func(i int) int { return indexHead + i*(pointHead+stateLen) }
	with := func(at int, b ...byte) []byte { x := bytes.Clone(m.index); copy(x[at:], b); return x }
	ones := bytes.Repeat([]byte{0xff}, 8)
	for name, tt := range map[string]struct {
		ctx   context.Context
		plain reassemble.Input
		index []byte
		want  error // nil: any
	}{
		"canceled":                       {stop, memInput(m.plain), m.index, context.Canceled},
		"an input that fails":            {t.Context(), failing{m.plain, 300_000, boom}, m.index, boom},
		"an input cut short":             {t.Context(), failing{m.plain, 300_000, nil}, m.index, io.ErrUnexpectedEOF},
		"an input cut short, no index":   {t.Context(), failing{m.plain, 300_000, nil}, nil, io.ErrUnexpectedEOF},
		"an input that is empty":         {t.Context(), failing{m.plain, 0, nil}, nil, io.ErrUnexpectedEOF},
		"an empty index":                 {t.Context(), memInput(m.plain), []byte{}, io.ErrUnexpectedEOF},
		"an index cut short":             {t.Context(), memInput(m.plain), m.index[:len(m.index)-1], nil},
		"another version":                {t.Context(), memInput(m.plain), with(0, 2), nil},
		"states of another length":       {t.Context(), memInput(m.plain), with(1, 0), nil},
		"no length of states":            {t.Context(), memInput(m.plain), with(1, 0, 0, 0, 0), nil},
		"more points than it has":        {t.Context(), memInput(m.plain), with(5, 0xff, 0xff, 0xff, 0xff), nil},
		"a point at the start":           {t.Context(), memInput(m.plain), with(point(0), make([]byte, 8)...), nil},
		"a point before the start":       {t.Context(), memInput(m.plain), with(point(0), ones...), nil},
		"a point past the plain text":    {t.Context(), memInput(m.plain), with(point(9), 0, 0, 0, 1), nil},
		"a point past the stream":        {t.Context(), memInput(m.plain), with(point(9)+8, 0, 0, 0, 1), nil},
		"points out of order":            {t.Context(), memInput(m.plain), with(point(1), m.index[point(0):point(0)+16]...), nil},
		"a state the encoder can't take": {t.Context(), memInput(m.plain), with(point(3)+pointHead+21, 99), nil},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := m.build(tt.ctx, tt.plain, tt.index, 0, size); err == nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("%d bytes, %v, want %v", len(got), err, tt.want)
			}
			if h := held.Load(); h != 0 {
				t.Errorf("%d bytes still held", h)
			}
		})
	}
}

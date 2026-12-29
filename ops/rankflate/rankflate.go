// Package rankflate is the rankflate@1 op: a raw deflate stream rebuilt byte-exact from its
// plain content, go-rankflate's side information and its chunk index. inputs: [plain, side,
// index]; params: {}. A range of the stream is rebuilt from the chunks that own it, each
// needing only the 32 KiB of plain text before it.
//
// rankflate@1 is go-rankflate's format Version 1 as of go-rankflate e52a59e, and the models it
// has gained since: a build from before a model calls a stream coded with it "malformed side
// information". The latest is libdeflate's levels 10 to 12, of c725a19.
package rankflate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"

	rf "github.com/W-Floyd/go-rankflate"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
)

var ID = reassemble.OpID{Name: "rankflate", Version: 1}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compressed again (gzip, zip), from a record of the encoder's choices"
}

func (Op) Encodes() {}

func (Op) Unbuild(_ json.RawMessage, size int64) (int, reassemble.OpID, any, bool) {
	return 0, inflate.ID, inflate.Params{Length: size}, true
}

func (Op) RangeCost() string {
	return "the chunks owning it (1 MiB, ~28 ms each), chunks cached"
}

// Estimate: about 1 GB/s of stream rebuilt on 16 M4 cores for a stored-heavy stream, 250 MB/s
// for gzip -9 text; the lower, until builds are measured.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 250e6} }

// MaxPlain is the most plain text a deflate stream of size bytes may inflate to: far above
// real data (a 16 GB map archive inflates ~2x), far below a deflate bomb (~1000x).
func MaxPlain(size int64) int64 { return max(1<<30, 8*size) }

// maxIndex bounds the index input: a few bytes a chunk, a chunk per MiB of plain text.
const maxIndex = 64 << 20

// windowSize is the plain text before a chunk that rebuilding it reads.
const windowSize = 32 << 10

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" {
		return fmt.Errorf("want no params")
	}
	if len(inputs) != 3 {
		return fmt.Errorf("want inputs [plain, side, index], got %d", len(inputs))
	}
	if inputs[0] > MaxPlain(size) {
		return fmt.Errorf("plain content is %d bytes, over %d", inputs[0], MaxPlain(size))
	}
	if inputs[2] > maxIndex {
		return fmt.Errorf("index is %d bytes, over %d", inputs[2], maxIndex)
	}
	return nil
}

func (Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	return Op{}.BuildRange(ctx, env, params, inputs, size, 0, size, w)
}

// BuildRange rebuilds the chunks owning [off, off+n), after the 32 KiB of plain text before
// the first. With a Cache (a range read through an archive), chunks rebuilt are kept, and
// those kept serve later ranges without a rebuild.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	cache, _ := reassemble.CacheOf(env)
	x, err := cachedIndex(cache, inputs, size)
	if err != nil || n == 0 {
		return err
	}
	cs := x.Chunks
	owner := func(b int64) int { return sort.Search(len(cs), func(i int) bool { return cs[i].Byte > b }) - 1 }
	end := func(i int) int64 {
		if i+1 < len(cs) {
			return cs[i+1].Byte
		}
		return x.End
	}
	from, to := owner(off), owner(off+n-1)+1
	at := off // the next byte the range wants
	for ; cache != nil && from < to; from++ {
		v, ok := cache.Get(chunkKey(from))
		if !ok {
			break
		}
		b := v.([]byte)
		lo, hi := at-cs[from].Byte, min(int64(len(b)), off+n-cs[from].Byte)
		if _, err := w.Write(b[lo:hi]); err != nil {
			return err
		}
		at = cs[from].Byte + hi
	}
	if from == to {
		return nil
	}
	c := cs[from]
	plainEnd, sideEnd := x.Plain, x.Side
	if to < len(cs) {
		plainEnd, sideEnd = cs[to].Plain, cs[to].Side
	}
	var window []byte
	if c.Plain > 0 {
		ws := max(0, c.Plain-windowSize)
		if window, err = readRange(inputs[0], ws, c.Plain-ws); err != nil {
			return err
		}
	}
	plain, err := inputs[0].OpenRange(c.Plain, plainEnd-c.Plain)
	if err != nil {
		return err
	}
	defer plain.Close()
	side, err := inputs[1].OpenRange(c.Side, sideEnd-c.Side)
	if err != nil {
		return err
	}
	defer side.Close()
	win := &clip{w: w, skip: at - c.Byte, n: off + n - at}
	var out io.Writer = win
	if cache != nil {
		out = &chunkKeeper{w: win, cache: cache, chunk: from, last: to - 1, at: c.Byte, end: end}
	}
	if err := rf.RebuildChunks(ctx, &x, from, to, window, plain, side, out, nil); err != nil {
		return err
	}
	if win.n != 0 {
		return fmt.Errorf("rebuilt %d bytes short of [%d, +%d)", win.n, off, n)
	}
	return nil
}

func chunkKey(i int) string { return "chunk/" + strconv.Itoa(i) }

// chunkKeeper passes what a rebuild writes on to w, and keeps each whole chunk in cache as it
// completes.
type chunkKeeper struct {
	w           io.Writer
	cache       reassemble.Cache
	chunk, last int
	at          int64 // the stream's byte the current chunk starts at
	end         func(i int) int64
	buf         []byte
}

func (k *chunkKeeper) Write(p []byte) (int, error) {
	if _, err := k.w.Write(p); err != nil {
		return 0, err
	}
	for q := p; len(q) > 0 && k.chunk <= k.last; {
		size := k.end(k.chunk) - k.at
		take := min(int64(len(q)), size-int64(len(k.buf)))
		k.buf = append(k.buf, q[:take]...)
		q = q[take:]
		if int64(len(k.buf)) == size {
			k.cache.Put(chunkKey(k.chunk), k.buf, size)
			k.buf, k.at = nil, k.at+size
			k.chunk++
		}
	}
	return len(p), nil
}

// cachedIndex is readIndex, kept in cache.
func cachedIndex(cache reassemble.Cache, inputs []reassemble.Input, size int64) (rf.Index, error) {
	if cache != nil {
		if v, ok := cache.Get("index"); ok {
			return v.(rf.Index), nil
		}
	}
	x, err := readIndex(inputs, size)
	if err == nil && cache != nil {
		cache.Put("index", x, int64(len(x.Chunks))*64+64)
	}
	return x, err
}

// readIndex parses the index input of a size-byte stream and checks it against the other
// inputs.
func readIndex(inputs []reassemble.Input, size int64) (rf.Index, error) {
	var x rf.Index
	b, err := readRange(inputs[2], 0, inputs[2].Size())
	if err != nil {
		return x, err
	}
	if err := x.Parse(b); err != nil {
		return x, err
	}
	switch {
	case x.End != size:
		return x, fmt.Errorf("index of a %d-byte stream, want %d", x.End, size)
	case x.Plain != inputs[0].Size() || x.Side != inputs[1].Size():
		return x, fmt.Errorf("index of %d bytes of plain text and %d of side information, inputs are %d and %d",
			x.Plain, x.Side, inputs[0].Size(), inputs[1].Size())
	}
	return x, nil
}

func readRange(in reassemble.Input, off, n int64) ([]byte, error) {
	r, err := in.OpenRange(off, n)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("reading [%d, +%d): %w", off, n, err)
	}
	return b, nil
}

// clip passes on n bytes of what is written to it after the first skip: the chunks a
// range needs start before it and end after it.
type clip struct {
	w       io.Writer
	skip, n int64
}

func (v *clip) Write(p []byte) (int, error) {
	total := len(p)
	if v.skip > 0 {
		k := min(int64(len(p)), v.skip)
		p, v.skip = p[k:], v.skip-k
	}
	if k := min(int64(len(p)), v.n); k > 0 {
		if _, err := v.w.Write(p[:k]); err != nil {
			return 0, err
		}
		v.n -= k
	}
	return total, nil
}

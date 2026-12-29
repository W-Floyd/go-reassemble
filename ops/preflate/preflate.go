// Package preflate is the preflate@1 op: a raw deflate stream rebuilt byte-exact from its
// plain content, preflate-rs corrections, and the stream's frame index (Index), so that a
// range of the stream is rebuilt from the frames that own it. inputs: [plain, corrections,
// index]; params: {}. The corrections are framed (see Rebuild), so a stream is rebuilt a
// chunk at a time.
//
// preflate@1 is preflate-rs at the commit pinned in ffi/Cargo.toml, linked statically
// through cgo. Corrections from one preflate-rs version are only promised to rebuild with
// that version, so moving the pin is a new op version. Build the library before Go code
// that imports this package: go generate ./ops/preflate (needs Rust, see ffi/).
package preflate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
)

var ID = reassemble.OpID{Name: "preflate", Version: 1}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Compressed again (gzip, zip), with corrections"
}

func (Op) Encodes() {}

func (Op) Unbuild(_ json.RawMessage, size int64) (int, reassemble.OpID, any, bool) {
	return 0, inflate.ID, inflate.Params{Length: size}, true
}

func (Op) RangeCost() string {
	return "the frames owning it (4 MiB, ~18-20 ms each), resumed from the first, frames cached; a stream not position-determined, from its start"
}

// Estimate: about 70 MB/s of stream rebuilt on 16 cores (the parallel fork, every frame),
// and nothing of a frame comes out until it is done.
func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 60e6} }

// maxIndex bounds the index input: a few bytes a frame, and a frame per chunk of plain text.
const maxIndex = 64 << 20

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if string(params) != "{}" {
		return fmt.Errorf("want no params")
	}
	if len(inputs) != 3 {
		return fmt.Errorf("want inputs [plain, corrections, index], got %d", len(inputs))
	}
	if inputs[0] > MaxPlain(size) {
		return fmt.Errorf("plain content is %d bytes, over %d", inputs[0], MaxPlain(size))
	}
	if inputs[2] > maxIndex {
		return fmt.Errorf("index is %d bytes, over %d", inputs[2], maxIndex)
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	if _, err := readIndex(inputs[2], size); err != nil {
		return err
	}
	plain, err := inputs[0].Open()
	if err != nil {
		return err
	}
	defer plain.Close()
	corr, err := inputs[1].Open()
	if err != nil {
		return err
	}
	defer corr.Close()
	// The stream must be exactly size bytes; a longer one is cut off rather than written.
	lw := &limitWriter{w: w, n: size}
	n, err := Rebuild(plain, corr, lw)
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("rebuilt %d bytes, want %d", n, size)
	}
	return nil
}

type limitWriter struct {
	w io.Writer
	n int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.n {
		return 0, fmt.Errorf("rebuilt more than %d bytes", l.n)
	}
	k, err := l.w.Write(p)
	l.n -= int64(k)
	return k, err
}

// BuildRange rebuilds the frames owning [off, off+n), from the one owning off resumed after
// the 32 KiB of plain text before it; a stream that is not position-determined is rebuilt
// from its start, still only through the last frame the range needs. With a Cache (a range
// read through an archive), frames rebuilt are kept, and those kept serve later ranges
// without a rebuild.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, _ json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	cache, _ := reassemble.CacheOf(env)
	x, err := cachedIndex(cache, inputs[2], size)
	if err != nil || n == 0 {
		return err
	}
	fs := x.Frames
	owner := func(b int64) int { return sort.Search(len(fs), func(i int) bool { return fs[i].Byte > b }) - 1 }
	end := func(i int) int64 {
		if i+1 < len(fs) {
			return fs[i+1].Byte
		}
		return size
	}
	k, m := owner(off), owner(off+n-1)
	at := off // the next byte the range wants
	for ; cache != nil && k <= m; k++ {
		v, ok := cache.Get(frameKey(k))
		if !ok {
			break
		}
		b := v.([]byte)
		from, to := at-fs[k].Byte, min(int64(len(b)), off+n-fs[k].Byte)
		if _, err := w.Write(b[from:to]); err != nil {
			return err
		}
		at = fs[k].Byte + to
	}
	if k > m {
		return nil
	}
	if !x.Resumable {
		k = 0
	}
	plainEnd, corrEnd := inputs[0].Size(), inputs[1].Size()
	if m+1 < len(fs) {
		plainEnd, corrEnd = fs[m+1].Plain, fs[m+1].Corr
	}
	f := fs[k]
	if plainEnd > inputs[0].Size() || corrEnd > inputs[1].Size() || f.Plain > plainEnd || f.Corr > corrEnd {
		return fmt.Errorf("frame index reaches past its inputs")
	}
	first, err := cachedFirst(cache, inputs[1], fs)
	if err != nil {
		return err
	}
	var lead []byte
	if f.Plain > 0 {
		from := max(0, f.Plain-dictionary)
		if lead, err = readRange(inputs[0], from, f.Plain-from); err != nil {
			return err
		}
	}
	plain, err := inputs[0].OpenRange(f.Plain, plainEnd-f.Plain)
	if err != nil {
		return err
	}
	defer plain.Close()
	corr, err := inputs[1].OpenRange(f.Corr, corrEnd-f.Corr)
	if err != nil {
		return err
	}
	defer corr.Close()
	left := off + n - at
	var out io.Writer = &window{w: w, skip: at - f.Byte, n: left}
	win := out.(*window)
	if cache != nil {
		out = &frameKeeper{w: win, cache: cache, frame: k, last: m, at: f.Byte, end: end}
	}
	if _, err := RebuildFrom(first, lead, f, plain, corr, out); err != nil {
		return err
	}
	if win.n != 0 {
		return fmt.Errorf("rebuilt %d bytes short of [%d, +%d)", win.n, off, n)
	}
	return nil
}

func frameKey(i int) string { return "frame/" + strconv.Itoa(i) }

// maxKeptFrame bounds the frames a range read keeps: one is held whole while it is rebuilt.
const maxKeptFrame = 2 * ChunkPlain

// frameKeeper passes what a rebuild writes on to w, and keeps each whole frame in cache as
// it completes.
type frameKeeper struct {
	w           io.Writer
	cache       reassemble.Cache
	frame, last int
	at          int64 // the stream's byte the current frame starts at
	got         int64 // of the current frame
	end         func(i int) int64
	buf         []byte
}

func (k *frameKeeper) Write(p []byte) (int, error) {
	if _, err := k.w.Write(p); err != nil {
		return 0, err
	}
	for q := p; len(q) > 0 && k.frame <= k.last; {
		size := k.end(k.frame) - k.at
		take := min(int64(len(q)), size-k.got)
		if size <= maxKeptFrame {
			k.buf = append(k.buf, q[:take]...)
		}
		k.got += take
		q = q[take:]
		if k.got == size {
			if size <= maxKeptFrame {
				k.cache.Put(frameKey(k.frame), k.buf, size)
			}
			k.buf, k.at, k.got = nil, k.at+size, 0
			k.frame++
		}
	}
	return len(p), nil
}

// cachedIndex is readIndex, kept in cache.
func cachedIndex(cache reassemble.Cache, in reassemble.Input, size int64) (Index, error) {
	if cache != nil {
		if v, ok := cache.Get("index"); ok {
			return v.(Index), nil
		}
	}
	x, err := readIndex(in, size)
	if err == nil && cache != nil {
		cache.Put("index", x, int64(len(x.Frames))*64+64)
	}
	return x, err
}

// cachedFirst is readFirstRecord, kept in cache.
func cachedFirst(cache reassemble.Cache, in reassemble.Input, fs []Frame) ([]byte, error) {
	if cache != nil {
		if v, ok := cache.Get("first"); ok {
			return v.([]byte), nil
		}
	}
	b, err := readFirstRecord(in, fs)
	if err == nil && cache != nil {
		cache.Put("first", b, int64(len(b)))
	}
	return b, err
}

// readIndex parses the index input of a size-byte stream.
func readIndex(in reassemble.Input, size int64) (Index, error) {
	b, err := readRange(in, 0, in.Size())
	if err != nil {
		return Index{}, err
	}
	x, err := ParseIndex(b)
	if err != nil {
		return x, err
	}
	if x.Size != size {
		return x, fmt.Errorf("frame index of a %d-byte stream, want %d", x.Size, size)
	}
	return x, nil
}

// readFirstRecord is the first frame's corrections record, which carries the stream's
// parameters.
func readFirstRecord(in reassemble.Input, fs []Frame) ([]byte, error) {
	end := in.Size()
	if len(fs) > 1 {
		end = fs[1].Corr
	}
	b, err := readRange(in, 0, end)
	if err != nil {
		return nil, err
	}
	return record(b, 0)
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

// window passes on n bytes of what is written to it after the first skip, and drops the
// rest: the frames a range needs go on to the end of the last one.
type window struct {
	w       io.Writer
	skip, n int64
}

func (v *window) Write(p []byte) (int, error) {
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

//go:build js

// unpack builds an object from parcels (reassemble.Parcel), in a browser: worker.js runs it.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"syscall/js"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
	"github.com/W-Floyd/go-reassemble/ops/dtb"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
	"github.com/W-Floyd/go-reassemble/ops/lz4"
	"github.com/W-Floyd/go-reassemble/ops/lz4blocks"
	"github.com/W-Floyd/go-reassemble/ops/lzma"
	"github.com/W-Floyd/go-reassemble/ops/lzoblocks"
	"github.com/W-Floyd/go-reassemble/ops/partclone"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/ops/sqliteblob"
	"github.com/W-Floyd/go-reassemble/ops/zipvfs"
	"github.com/W-Floyd/go-reassemble/ops/zlib"
	"github.com/W-Floyd/go-reassemble/ops/zlibblocks"
	"github.com/W-Floyd/go-reassemble/ops/zlibseq"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// ops are builtin's but the keyed ones, which no parcel has.
func ops() []reassemble.Op {
	return []reassemble.Op{splice.Op{}, blockmap.Op{}, inflate.Op{}, preflateOp{}, rankflate.Op{}, hdiffOp{}, zipvfs.Op{}, zipvfs.Op2{}, zlib.Op{}, sqliteblob.Op{}, partclone.Op{}, lzoblocks.Op{}, lzoblocks.Op2{}, lz4.Op{}, lz4blocks.Op{}, zlibblocks.Op{}, lzma.Op{}, zlibseq.Op{}, dtb.Op{}}
}

// session is the parcels the page has given, and the object it wants of them.
type session struct {
	pages   lru
	sources []*source
	hash    reassemble.HashAlgo
	blobs   map[reassemble.Hash]placed
	want    *reassemble.ParcelHead
}

func newSession() *session {
	return &session{pages: lru{max: 48}, blobs: map[reassemble.Hash]placed{}}
}

func (s *session) source(v js.Value) *source {
	src := &source{v: v, n: len(s.sources) + 1, size: int64(v.Get("size").Float()), pages: &s.pages}
	s.sources = append(s.sources, src)
	return src
}

func (src *source) head() (*reassemble.ParcelHead, int64, error) {
	return reassemble.ReadParcelHead(bufio.NewReaderSize(io.NewSectionReader(src, 0, src.size), pageSize))
}

// add notes where the blobs of a parcel lie, and returns its number, what build's used says.
func (s *session) add(v js.Value) (any, error) {
	src := s.source(v)
	hd, off, err := src.head()
	if err != nil {
		return nil, err
	}
	if hd.Plan {
		return nil, errors.New("a plan holds no blobs")
	}
	end := off
	for _, b := range hd.Blobs {
		if b.Size < 0 || b.Stored < 0 || b.Stored > src.size-end {
			return nil, fmt.Errorf("parcel is cut short: %s", b.ID)
		}
		end += b.Stored
	}
	if end != src.size {
		return nil, fmt.Errorf("parcel is %d bytes, not %d", src.size, end)
	}
	if s.hash == "" {
		s.hash = hd.Hash
	}
	if hd.Hash != s.hash {
		return nil, fmt.Errorf("parcel names blobs by %s, not %s", hd.Hash, s.hash)
	}
	for _, b := range hd.Blobs {
		if _, ok := s.blobs[b.ID]; !ok {
			s.blobs[b.ID] = placed{b, src, off}
		}
		off += b.Stored
	}
	return src.n, nil
}

// A batch is what one request asks for: at most batchBlobs, and past batchBytes no more.
const (
	batchBlobs = 2048 // browse's maxBlobs is 4096
	batchBytes = 64 << 20
)

// plan takes the parcel whose recipes build what the page wants, and says which blobs are
// still to be fetched, in batches.
func (s *session) plan(v js.Value) (any, error) {
	hd, _, err := s.source(v).head()
	if err != nil {
		return nil, err
	}
	if hd.Target == nil {
		return nil, errors.New("parcel builds nothing")
	}
	s.want = hd
	var blobs, held int
	var bytes, heldBytes int64
	batches := []any{}
	var ids []byte
	var size int64
	flush := func() {
		if len(ids) > 0 {
			u := js.Global().Get("Uint8Array").New(len(ids))
			js.CopyBytesToJS(u, ids)
			batches = append(batches, map[string]any{"ids": u, "size": size})
		}
		ids, size = nil, 0
	}
	for _, b := range hd.Blobs {
		blobs++
		bytes += b.Size
		if _, ok := s.blobs[b.ID]; ok {
			held++
			heldBytes += b.Size
			continue
		}
		if len(ids) >= batchBlobs*len(b.ID) || size >= batchBytes {
			flush()
		}
		ids, size = append(ids, b.ID[:]...), size+b.Size
	}
	flush()
	return map[string]any{"id": hd.Target.ID.String(), "size": hd.Target.Size, "recipes": len(hd.Recipes), "batches": batches,
		"blobs": blobs, "bytes": bytes, "heldBlobs": held, "heldBytes": heldBytes}, nil
}

// archive is one that builds what the page wants.
func (s *session) archive() (*reassemble.Archive, error) {
	if s.want == nil {
		return nil, errors.New("nothing planned")
	}
	st := &store{Store: memstore.NewWith(s.want.Hash), blobs: s.blobs, frames: lru{max: 48}}
	for _, enc := range s.want.Recipes {
		r, err := reassemble.DecodeStoredRecipe(enc)
		if err != nil {
			return nil, err
		}
		if _, err := st.PutRecipe(r); err != nil {
			return nil, err
		}
	}
	reg := reassemble.NewRegistry()
	for _, op := range ops() {
		if err := reg.RegisterOp(op); err != nil {
			return nil, err
		}
	}
	return reassemble.New(st, reg), nil
}

// sink writes to the page: write(Uint8Array), a promise if it wants to be waited for.
type sink struct {
	v js.Value
	n int64
}

func (s *sink) Write(p []byte) (int, error) {
	b := js.Global().Get("Uint8Array").New(len(p))
	js.CopyBytesToJS(b, p)
	if _, err := await(s.v.Call("write", b)); err != nil {
		return 0, err
	}
	s.n += int64(len(p))
	return len(p), nil
}

// build writes what the page wants to out, checked against its hash, and reports how it went.
func (s *session) build(outV js.Value) (any, error) {
	t := time.Now()
	a, err := s.archive()
	if err != nil {
		return nil, err
	}
	for _, src := range s.sources {
		src.used = false
	}
	out := &sink{v: outV}
	w := bufio.NewWriterSize(out, pageSize)
	if err := a.Build(context.Background(), s.want.Target.ID, w); err != nil {
		return nil, err
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	used := []any{}
	for _, src := range s.sources {
		if src.used {
			used = append(used, src.n)
		}
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return map[string]any{"size": out.n, "used": used, "buildMs": time.Since(t).Milliseconds(), "goMiB": int(m.Sys >> 20)}, nil
}

// export gives the page f as name, returning a promise.
func export(name string, f func(js.Value) (any, error)) {
	js.Global().Set(name, js.FuncOf(func(_ js.Value, args []js.Value) any {
		arg := js.Undefined()
		if len(args) > 0 {
			arg = args[0]
		}
		run := js.FuncOf(func(_ js.Value, p []js.Value) any {
			go func() {
				v, err := func() (v any, err error) {
					defer caught(&err)
					return f(arg)
				}()
				if err != nil {
					p[1].Invoke(js.Global().Get("Error").New(err.Error()))
					return
				}
				p[0].Invoke(v)
			}()
			return nil
		})
		defer run.Release() // the promise calls it at once
		return js.Global().Get("Promise").New(run)
	}))
}

func main() {
	debug.SetMemoryLimit(3 << 30) // wasm32 ends at 4 GiB
	s := newSession()
	export("reassembleReset", func(js.Value) (any, error) { s = newSession(); return nil, nil })
	export("reassembleAdd", func(v js.Value) (any, error) { return s.add(v) })
	export("reassemblePlan", func(v js.Value) (any, error) { return s.plan(v) })
	export("reassembleBuild", func(v js.Value) (any, error) { return s.build(v) })
	js.Global().Call("reassembleReady")
	select {}
}

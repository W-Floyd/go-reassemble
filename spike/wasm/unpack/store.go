//go:build js

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"syscall/js"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// source is a parcel as the page has it: an object of size, and read(off, n), a promise of
// a Uint8Array. It is read in pages, the last few kept: each read is a turn of the event loop.
type source struct {
	v     js.Value
	n     int // among the session's
	size  int64
	pages *lru // every source's
	used  bool // built from
}

const pageSize = 1 << 20

func (s *source) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		if off >= s.size {
			return n, io.EOF
		}
		at := off / pageSize * pageSize
		b, err := s.pages.get(pageKey{src: s.n, at: at}, func() ([]byte, error) {
			b := make([]byte, min(pageSize, s.size-at))
			v, err := await(s.v.Call("read", at, len(b)))
			if err != nil {
				return nil, err
			}
			if v.Length() != len(b) {
				return nil, io.ErrUnexpectedEOF
			}
			js.CopyBytesToGo(b, v)
			return b, nil
		})
		if err != nil {
			return n, err
		}
		k := copy(p[n:], b[off-at:])
		n, off = n+k, off+int64(k)
	}
	return n, nil
}

// await waits for a promise; not from a js.Func, which would stop the event loop it needs.
func await(p js.Value) (js.Value, error) {
	if p.Type() != js.TypeObject || p.Get("then").Type() != js.TypeFunction {
		return p, nil
	}
	type result struct {
		v   js.Value
		err error
	}
	c := make(chan result, 1)
	ok := js.FuncOf(func(_ js.Value, a []js.Value) any {
		if len(a) == 0 {
			a = []js.Value{js.Undefined()}
		}
		c <- result{v: a[0]}
		return nil
	})
	defer ok.Release()
	bad := js.FuncOf(func(_ js.Value, a []js.Value) any { c <- result{err: js.Error{Value: a[0]}}; return nil })
	defer bad.Release()
	p.Call("then", ok, bad)
	r := <-c
	return r.v, r.err
}

type pageKey struct {
	src  int             // a source's page
	blob reassemble.Hash // or a blob's frame
	at   int64
}

// lru keeps the last max byte slices got.
type lru struct {
	max  int
	mu   sync.Mutex
	keys []pageKey // the latest last
	m    map[pageKey][]byte
}

func (c *lru) get(k pageKey, load func() ([]byte, error)) ([]byte, error) {
	c.mu.Lock()
	b, ok := c.m[k]
	if ok {
		for i, x := range c.keys {
			if x == k {
				c.keys = append(append(c.keys[:i], c.keys[i+1:]...), k)
				break
			}
		}
	}
	c.mu.Unlock()
	if ok {
		return b, nil
	}
	b, err := load()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[pageKey][]byte{}
	}
	if _, ok := c.m[k]; !ok {
		if len(c.keys) >= c.max {
			delete(c.m, c.keys[0])
			c.keys = c.keys[1:]
		}
		c.m[k], c.keys = b, append(c.keys, k)
	}
	return b, nil
}

// store is a memstore whose blobs are the parcels', read where they lie.
type store struct {
	*memstore.Store
	blobs  map[reassemble.Hash]placed
	frames lru
}

type placed struct {
	reassemble.ParcelBlob
	src *source
	off int64
}

func (s *store) BlobSize(h reassemble.Hash) (int64, error) {
	if b, ok := s.blobs[h]; ok {
		return b.Size, nil
	}
	return s.Store.BlobSize(h)
}

func (s *store) LookupForPlan(hs []reassemble.Hash) (map[reassemble.Hash]int64, map[reassemble.Hash][]*reassemble.Recipe, error) {
	sizes, recipes, err := s.Store.LookupForPlan(hs)
	for _, h := range hs {
		if b, ok := s.blobs[h]; ok {
			sizes[h] = b.Size
		}
	}
	return sizes, recipes, err
}

func (s *store) OpenBlob(h reassemble.Hash) (reassemble.Blob, error) {
	b, ok := s.blobs[h]
	if !ok {
		return s.Store.OpenBlob(h)
	}
	b.src.used = true
	raw := io.NewSectionReader(b.src, b.off, b.Stored)
	if !b.Zstd {
		return blob{raw}, nil
	}
	if !b.Seekable { // small: decoded whole
		d, err := s.frames.get(pageKey{blob: h}, func() ([]byte, error) {
			z := make([]byte, b.Stored)
			if _, err := raw.ReadAt(z, 0); err != nil {
				return nil, err
			}
			return zdec.DecodeAll(z, make([]byte, 0, min(b.Size, pageSize)))
		})
		if err != nil || int64(len(d)) != b.Size {
			return nil, fmt.Errorf("blob %s: %d bytes, want %d: %w", h, len(d), b.Size, errors.Join(err, io.ErrUnexpectedEOF))
		}
		return blob{io.NewSectionReader(bytes.NewReader(d), 0, b.Size)}, nil
	}
	f, err := s.seekable(raw, b)
	if err != nil {
		return nil, fmt.Errorf("blob %s: %w", h, err)
	}
	return blob{io.NewSectionReader(f, 0, b.Size)}, nil
}

type blob struct{ *io.SectionReader }

func (blob) Close() error { return nil }

// framed reads a blob in zstd's seekable format (store/fsstore/seekable.go).
type framed struct {
	s             *store
	id            reassemble.Hash
	r             io.ReaderAt
	starts, froms []int64 // of each frame, decompressed and as stored, then their ends
}

var zdec, _ = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))

func (s *store) seekable(r *io.SectionReader, b placed) (*framed, error) {
	bad := errors.New("not a seekable zstd blob")
	var foot [9]byte
	if r.Size() < 17 {
		return nil, bad
	}
	if _, err := r.ReadAt(foot[:], r.Size()-9); err != nil {
		return nil, err
	}
	n := int64(binary.LittleEndian.Uint32(foot[:]))
	at := r.Size() - 9 - 8*n
	if binary.LittleEndian.Uint32(foot[5:]) != 0x8F92EAB1 || foot[4] != 0 || at < 8 {
		return nil, bad
	}
	table := make([]byte, 8*n)
	if _, err := r.ReadAt(table, at); err != nil {
		return nil, err
	}
	f := &framed{s, b.ID, r, make([]int64, n+1), make([]int64, n+1)}
	for i := range n {
		f.froms[i+1] = f.froms[i] + int64(binary.LittleEndian.Uint32(table[8*i:]))
		f.starts[i+1] = f.starts[i] + int64(binary.LittleEndian.Uint32(table[8*i+4:]))
	}
	if f.froms[n] != at-8 || f.starts[n] != b.Size {
		return nil, bad
	}
	return f, nil
}

func (f *framed) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		if off >= f.starts[len(f.starts)-1] {
			return n, io.EOF
		}
		i := sort.Search(len(f.starts)-1, func(i int) bool { return f.starts[i+1] > off })
		b, err := f.s.frames.get(pageKey{blob: f.id, at: f.starts[i]}, func() ([]byte, error) {
			z := make([]byte, f.froms[i+1]-f.froms[i])
			if _, err := f.r.ReadAt(z, f.froms[i]); err != nil {
				return nil, err
			}
			b, err := zdec.DecodeAll(z, make([]byte, 0, f.starts[i+1]-f.starts[i]))
			if err == nil && int64(len(b)) != f.starts[i+1]-f.starts[i] {
				err = errors.New("a frame of another length than its table's")
			}
			return b, err
		})
		if err != nil {
			return n, err
		}
		k := copy(p[n:], b[off-f.starts[i]:])
		n, off = n+k, off+int64(k)
	}
	return n, nil
}

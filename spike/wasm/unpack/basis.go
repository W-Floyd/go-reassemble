package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"fmt"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// wanted is what a plan builds: a target, the recipes for it, and the blobs they need.
type wanted struct {
	target  reassemble.Ref
	recipes map[reassemble.Hash]*reassemble.Recipe
	blobs   []reassemble.ParcelBlob
	leaves  map[reassemble.Hash]bool // the blobs
}

func newWanted(hd *reassemble.ParcelHead) (*wanted, error) {
	if hd.Target == nil {
		return nil, fmt.Errorf("parcel builds nothing")
	}
	w := &wanted{target: *hd.Target, recipes: make(map[reassemble.Hash]*reassemble.Recipe, len(hd.Recipes)), blobs: hd.Blobs, leaves: make(map[reassemble.Hash]bool, len(hd.Blobs))}
	for _, b := range hd.Blobs {
		w.leaves[b.ID] = true
	}
	for _, enc := range hd.Recipes {
		r, err := reassemble.DecodeStoredRecipe(enc)
		if err != nil {
			return nil, err
		}
		w.recipes[r.Target.ID] = r
	}
	return w, nil
}

// names says whether h is an object of the plan.
func (w *wanted) names(h reassemble.Hash) bool {
	return w.recipes[h] != nil || w.leaves[h]
}

// lacks is what building the target takes that held does not have: the blobs to fetch, in
// the plan's order, and the sizes of all, built or fetched, that would be of use if found.
// What builds only something held is not wanted.
func (w *wanted) lacks(held func(reassemble.Hash) bool) (blobs []reassemble.ParcelBlob, sizes map[int64]bool) {
	seen, leaf := map[reassemble.Hash]bool{}, map[reassemble.Hash]bool{}
	sizes = map[int64]bool{}
	todo := []reassemble.Ref{w.target}
	for len(todo) > 0 {
		o := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if seen[o.ID] || held(o.ID) {
			continue
		}
		seen[o.ID] = true
		sizes[o.Size] = true
		r := w.recipes[o.ID]
		if r == nil {
			leaf[o.ID] = true
			continue
		}
		for _, in := range r.Inputs {
			if in.Ref != nil {
				todo = append(todo, *in.Ref)
			}
		}
	}
	for _, b := range w.blobs {
		if leaf[b.ID] {
			blobs = append(blobs, b)
		}
	}
	return blobs, sizes
}

// spill keeps bytes written, to be read once finished.
type spill interface {
	io.Writer
	Finish() (io.ReaderAt, error)
}

// basis looks in a file the receiver has for what a plan wants: the file, the members of
// zips, tars and gzips however deep, and zips' and gzips' compressed streams, as decomposing
// them names them. It hashes only what is of a size wanted, and inflates only what may be.
type basis struct {
	algo  reassemble.HashAlgo
	names func(reassemble.Hash) bool // whether the plan has it
	sizes func() map[int64]bool      // still wanted
	spill func() spill
	found func(id reassemble.Hash, in io.ReaderAt, off, n int64)
}

// maxBasisDepth is how deep archives are opened in archives; maxInflated what one stream may
// inflate to, and at most maxInflation times its size.
const (
	maxBasisDepth = 6
	maxInflated   = 16 << 30
	maxInflation  = 1100 // deflate's most is about 1032
)

// look looks at the n bytes at off in r, given what sizes are wanted.
func (b *basis) look(ctx context.Context, r io.ReaderAt, off, n int64, depth int) error {
	if err := ctx.Err(); err != nil || n == 0 {
		return err
	}
	if err := b.take(r, off, n, b.sizes()); err != nil || depth >= maxBasisDepth {
		return err
	}
	s := io.NewSectionReader(r, off, n)
	head := make([]byte, min(n, 512))
	if _, err := io.ReadFull(s, head); err != nil {
		return err
	}
	switch sniff(head) {
	case "zip":
		return b.zip(ctx, r, off, n, depth)
	case "gzip":
		return b.gzip(ctx, r, off, n, depth)
	case "tar":
		return b.tar(ctx, r, off, n, depth)
	}
	return nil
}

func sniff(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		return "zip"
	case bytes.HasPrefix(head, []byte("\x1f\x8b\x08")):
		return "gzip"
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return "tar"
	}
	return ""
}

// take hashes the n bytes at off in r, if of a size wanted, and says they were found.
func (b *basis) take(r io.ReaderAt, off, n int64, sizes map[int64]bool) error {
	if !sizes[n] {
		return nil
	}
	h := b.algo.New()
	if _, err := io.Copy(h, io.NewSectionReader(r, off, n)); err != nil {
		return err
	}
	if id := reassemble.Hash(h.Sum(nil)); b.names(id) {
		b.found(id, r, off, n)
	}
	return nil
}

func (b *basis) zip(ctx context.Context, r io.ReaderAt, off, n int64, depth int) error {
	z, err := zip.NewReader(io.NewSectionReader(r, off, n), n)
	if err != nil {
		return nil // not one after all, or damaged: it only finds less
	}
	type member struct {
		f      *zip.File
		off, n int64
	}
	var ms []member
	sizes := b.sizes()
	for _, f := range z.File {
		at, err := f.DataOffset()
		m := member{f, off + at, int64(f.CompressedSize64)}
		if err != nil || m.n <= 0 || at < 0 || m.n > n-at || f.Flags&1 != 0 {
			continue
		}
		if f.Method == zip.Store {
			if err := b.look(ctx, r, m.off, m.n, depth+1); err != nil {
				return err
			}
			continue
		}
		if err := b.take(r, m.off, m.n, sizes); err != nil {
			return err
		}
		if f.Method == zip.Deflate {
			ms = append(ms, m)
		}
	}
	// Streams found spare what builds only them, so content is looked for after them all.
	sizes = b.sizes()
	var flat spill // content that is no archive, end to end
	type placed struct{ off, n int64 }
	var in []placed
	var at int64
	for _, m := range ms {
		size := int64(m.f.UncompressedSize64)
		fr := bufio.NewReaderSize(flate.NewReader(io.NewSectionReader(r, m.off, m.n)), 32<<10)
		head, _ := fr.Peek(512)
		if sniff(head) != "" {
			if err := b.inflated(ctx, fr, m.n, depth); err != nil {
				return err
			}
			continue
		}
		if !sizes[size] {
			continue
		}
		if flat == nil {
			flat = b.spill()
		}
		k, err := io.Copy(flat, io.LimitReader(fr, size))
		if isSpill(err) {
			return err
		}
		if err == nil && k == size {
			in = append(in, placed{at, k})
		}
		at += k
	}
	if flat == nil {
		return nil
	}
	fl, err := flat.Finish()
	if err != nil {
		return err
	}
	for _, p := range in {
		if err := b.take(fl, p.off, p.n, sizes); err != nil {
			return err
		}
	}
	return nil
}

// gzip looks in the first member of a gzip, and takes its deflate stream if it is the only.
func (b *basis) gzip(ctx context.Context, r io.ReaderAt, off, n int64, depth int) error {
	br := &counting{r: bufio.NewReaderSize(io.NewSectionReader(r, off, n), 64<<10)}
	if !gzipHeader(br) {
		return nil
	}
	if from := br.n; n-8 > from {
		if err := b.take(r, off+from, n-8-from, b.sizes()); err != nil {
			return err
		}
	}
	if len(b.sizes()) == 0 {
		return nil
	}
	return b.inflated(ctx, flate.NewReader(br), n, depth)
}

// inflated spills what fr inflates from a stream of n bytes, and looks in it.
func (b *basis) inflated(ctx context.Context, fr io.Reader, n int64, depth int) error {
	sp := b.spill()
	limit := min(maxInflated, maxInflation*n)
	k, err := io.Copy(sp, io.LimitReader(fr, limit))
	if isSpill(err) {
		return err
	}
	in, ferr := sp.Finish()
	if ferr != nil {
		return ferr
	}
	if err != nil { // damaged: what came before is as good as any
		return b.tar(ctx, in, 0, k, depth+1)
	}
	return b.look(ctx, in, 0, k, depth+1)
}

func (b *basis) tar(ctx context.Context, r io.ReaderAt, off, n int64, depth int) error {
	s := io.NewSectionReader(r, off, n)
	t := tar.NewReader(s) // seeks past what is not read
	sizes := b.sizes()
	for {
		h, err := t.Next()
		if err != nil {
			return nil // its end, or damage
		}
		at, err := s.Seek(0, io.SeekCurrent)
		if err != nil || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > n-at {
			continue
		}
		head := make([]byte, min(h.Size, 512))
		if _, err := s.ReadAt(head, at); err != nil {
			return err
		}
		if sniff(head) != "" {
			err = b.look(ctx, r, off+at, h.Size, depth+1)
		} else {
			err = b.take(r, off+at, h.Size, sizes)
		}
		if err != nil {
			return err
		}
	}
}

// gzipHeader reads a gzip member's header, and whether it is one.
func gzipHeader(r *counting) bool {
	var h [10]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || h[0] != 0x1f || h[1] != 0x8b || h[2] != 8 {
		return false
	}
	flags := h[3]
	if flags&4 != 0 { // extra
		var l [2]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return false
		}
		if _, err := io.CopyN(io.Discard, r, int64(l[0])|int64(l[1])<<8); err != nil {
			return false
		}
	}
	for _, f := range []byte{8, 16} { // name, comment
		for flags&f != 0 {
			c, err := r.ReadByte()
			if err != nil {
				return false
			}
			if c == 0 {
				break
			}
		}
	}
	if flags&2 != 0 {
		if _, err := io.CopyN(io.Discard, r, 2); err != nil {
			return false
		}
	}
	return true
}

type counting struct {
	r *bufio.Reader
	n int64
}

func (c *counting) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += int64(k)
	return k, err
}

func (c *counting) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// spillError is a spill's failure, which ends the search, where a damaged stream does not.
type spillError struct{ error }

func isSpill(err error) bool { _, ok := err.(spillError); return ok }

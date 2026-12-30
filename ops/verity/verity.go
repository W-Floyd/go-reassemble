// Package verity is the verity@1 op: a partition image followed by its dm-verity hash tree, the
// forward error correction (FEC) of both, and whatever comes after. inputs [image, tail]; params:
//
//	{"salt": hex, "fec_roots": 0 or 2}
//
// The tree is of SHA-256 over the salt and each 4096-byte block, its levels top first. The FEC, if
// there are roots, is of the image and tree as one, padded with zeros to whole rounds: byte i of
// each of 253 equal rows makes a codeword of RS(255, 253) over GF(256), 0x11d, whose two parity
// bytes are at 2i.
package verity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "verity", Version: 1}

const (
	Block = 4096
	Roots = 2 // the only number of parity bytes a codeword may have, if any
	rows  = 255 - Roots

	// maxImage keeps sizes made from an image's from overflowing.
	maxImage = 1 << 50
	window   = 4 << 20 // of the image, at a time: whole blocks
)

type Params struct {
	Salt     string `json:"salt"`
	FECRoots int    `json:"fec_roots"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Partition images, their verity hashes and error correction computed again"
}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 2e9} }

func (Op) Parallel() string { return "Build: blocks hashed, and codewords encoded, on every core" }

func (Op) RangeCost() string {
	return "the range of the image or tail; any of the tree or FEC reads the whole image, once while they stay cached"
}

// Encodes: browsing shows the image in the output's place.
func (Op) Encodes() {}

// Sizes is how long the hash tree and FEC of an image of n bytes are.
func Sizes(n int64, roots int) (tree, fec int64) {
	for _, l := range levels(n) {
		tree += l
	}
	if roots != 0 {
		fec = rowLen(n+tree) * int64(roots)
	}
	return tree, fec
}

// levels are the sizes of the tree's, the leaves' first. An image of one block has none.
func levels(n int64) (out []int64) {
	for n > Block {
		n = (n/Block*sha256.Size + Block - 1) / Block * Block
		out = append(out, n)
	}
	return out
}

func rowLen(data int64) int64 { return (data/Block + rows - 1) / rows * Block }

type layout struct {
	salt             []byte
	image, tree, fec int64
}

func plan(params json.RawMessage, inputs []int64, size int64) (layout, error) {
	var p Params
	if err := json.Unmarshal(params, &p); err != nil {
		return layout{}, err
	}
	if len(inputs) != 2 {
		return layout{}, fmt.Errorf("want inputs [image, tail], got %d", len(inputs))
	}
	l, err := newLayout(p, inputs[0])
	if err == nil && l.image+l.tree+l.fec+inputs[1] != size {
		err = fmt.Errorf("%d bytes with a tree of %d, FEC of %d and tail of %d are not %d", l.image, l.tree, l.fec, inputs[1], size)
	}
	return l, err
}

func newLayout(p Params, image int64) (l layout, err error) {
	if l.salt, err = hex.DecodeString(p.Salt); err != nil {
		return l, fmt.Errorf("salt: %w", err)
	}
	if p.FECRoots != 0 && p.FECRoots != Roots {
		return l, fmt.Errorf("%d FEC roots", p.FECRoots)
	}
	if image <= 0 || image%Block != 0 || image > maxImage {
		return l, fmt.Errorf("an image of %d bytes", image)
	}
	l.image = image
	l.tree, l.fec = Sizes(image, p.FECRoots)
	return l, nil
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	_, err := plan(params, inputs, size)
	return err
}

// Trailer is the hash tree and FEC of the image of size bytes that r reads.
func Trailer(ctx context.Context, p Params, r io.Reader, size int64) ([]byte, error) {
	l, err := newLayout(p, size)
	if err != nil {
		return nil, err
	}
	return l.trailer(ctx, r, io.Discard)
}

// trailer reads the image from r, copying it to w, and returns what follows it.
func (l layout) trailer(ctx context.Context, r io.Reader, w io.Writer) ([]byte, error) {
	out := make([]byte, l.tree+l.fec)
	tree, parity := out[:l.tree], out[l.tree:]
	row := rowLen(l.image + l.tree)
	ls := levels(l.image)
	at := l.tree // of the level being written
	if len(ls) > 0 {
		at -= ls[0]
	}
	buf := make([]byte, min(window, l.image))
	for off := int64(0); off < l.image; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := buf[:min(window, l.image-off)]
		if _, err := io.ReadFull(r, b); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if len(ls) > 0 {
			l.hash(tree[at+off/Block*sha256.Size:], b)
		}
		encode(parity, row, off, b)
		if _, err := w.Write(b); err != nil {
			return nil, err
		}
		off += int64(len(b))
	}
	for i := 1; i < len(ls); i++ {
		below := tree[at : at+ls[i-1]]
		at -= ls[i]
		l.hash(tree[at:], below)
	}
	if l.fec > 0 {
		encode(parity, row, l.image, tree)
		encode(parity, row, l.image+l.tree, make([]byte, rows*row-l.image-l.tree))
	}
	return out, ctx.Err()
}

// hash writes the digest of each block of b to dst.
func (l layout) hash(dst, b []byte) {
	split(int64(len(b)/Block), func(from, to int64) {
		h := sha256.New()
		for i := from; i < to; i++ {
			h.Reset()
			h.Write(l.salt)
			h.Write(b[i*Block : (i+1)*Block])
			h.Sum(dst[i*sha256.Size : i*sha256.Size : (i+1)*sha256.Size])
		}
	})
}

// encode takes b, at off of what the FEC is of, into parity. Each codeword's bytes come in order
// if b does, so its parity so far is all the state there is.
func encode(parity []byte, row, off int64, b []byte) {
	if len(parity) == 0 || len(b) == 0 {
		return
	}
	end := off + int64(len(b))
	split(row, func(from, to int64) {
		for at := off / row * row; at < end; at += row {
			i, j := max(off, at+from), min(end, at+to)
			if i >= j {
				continue
			}
			d := b[i-off : j-off]
			p := parity[2*(i-at):][:2*len(d)]
			for k, v := range d {
				f := v ^ p[2*k]
				p[2*k], p[2*k+1] = p[2*k+1]^times3[f], times2[f]
			}
		}
	})
}

// times2 and times3 are the products by the coefficients of the generator, (x+1)(x+2) = x²+3x+2.
var times2, times3 = func() (t2, t3 [256]byte) {
	for i := range 256 {
		v := i << 1
		if v > 0xff {
			v ^= 0x11d
		}
		t2[i], t3[i] = byte(v), byte(v^i)
	}
	return t2, t3
}()

// split runs fn on parts of [0, n), one a core.
func split(n int64, fn func(from, to int64)) {
	parts := min(int64(runtime.GOMAXPROCS(0)), n)
	var wg sync.WaitGroup
	for i := range parts {
		wg.Go(func() { fn(n*i/parts, n*(i+1)/parts) })
	}
	wg.Wait()
}

func planOf(params json.RawMessage, inputs []reassemble.Input, size int64) (layout, error) {
	sizes := make([]int64, len(inputs))
	for i, in := range inputs {
		sizes[i] = in.Size()
	}
	return plan(params, sizes, size)
}

// Build streams the image once.
func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	l, err := planOf(params, inputs, size)
	if err != nil {
		return err
	}
	r, err := inputs[0].Open()
	if err != nil {
		return err
	}
	b, err := l.trailer(ctx, r, w)
	if err = errors.Join(err, r.Close()); err != nil {
		return err
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	return copyRange(w, inputs[1], 0, inputs[1].Size())
}

// BuildRange copies what is of the image or tail; the rest it makes whole, for the Cache.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	l, err := planOf(params, inputs, size)
	if err != nil {
		return err
	}
	if off < 0 || n < 0 {
		return fmt.Errorf("verity: range [%d, +%d)", off, n)
	}
	off = min(off, size)
	end := off + min(n, size-off)
	tail := l.image + l.tree + l.fec
	if off < min(end, l.image) {
		if err := copyRange(w, inputs[0], off, min(end, l.image)-off); err != nil {
			return err
		}
	}
	if from, to := max(off, l.image), min(end, tail); from < to {
		b, err := l.cached(ctx, env, inputs[0])
		if err != nil {
			return err
		}
		if _, err := w.Write(b[from-l.image : to-l.image]); err != nil {
			return err
		}
	}
	if from := max(off, tail); from < end {
		return copyRange(w, inputs[1], from-tail, end-from)
	}
	return nil
}

func copyRange(w io.Writer, in reassemble.Input, off, n int64) error {
	r, err := in.OpenRange(off, n)
	if err != nil {
		return err
	}
	_, err = io.CopyN(w, r, n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return errors.Join(err, r.Close())
}

// kept is a trailer in the Cache, put there before it is made: ranges read at once wait for one
// pass over the image instead of each making its own.
type kept struct {
	making chan struct{} // holds one
	b      []byte
}

func (l layout) cached(ctx context.Context, env reassemble.Env, image reassemble.Input) ([]byte, error) {
	k := &kept{making: make(chan struct{}, 1)}
	if c, ok := reassemble.CacheOf(env); ok {
		if v, ok := c.Get("trailer"); ok {
			k = v.(*kept)
		} else {
			c.Put("trailer", k, l.tree+l.fec)
		}
	}
	select {
	case k.making <- struct{}{}:
		defer func() { <-k.making }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if k.b != nil {
		return k.b, nil
	}
	r, err := image.Open()
	if err != nil {
		return nil, err
	}
	b, err := l.trailer(ctx, r, io.Discard)
	if err = errors.Join(err, r.Close()); err != nil {
		return nil, err
	}
	k.b = b
	return b, nil
}

package reassemble

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
)

// Piece is Len bytes of a source from Off, or Len zeros if Off is negative.
type Piece struct{ Off, Len int64 }

// Pieces reads bytes made of pieces of a source: a filesystem's file through its block runs,
// say. A child emitted from one, or from a section of one or of the object being analyzed,
// is known to hold those bytes of the object, so a Layout op's recipe of such children is
// proven from where they lie instead of built.
type Pieces struct {
	src    io.ReaderAt
	pieces []Piece
	starts []int64 // each piece's offset, then the size
}

func NewPieces(src io.ReaderAt, pieces []Piece) *Pieces {
	p := &Pieces{src: src, starts: make([]int64, 0, len(pieces)+1)}
	var off int64
	for _, pc := range pieces {
		if pc.Len <= 0 {
			continue
		}
		if k := len(p.pieces) - 1; k >= 0 && contiguous(p.pieces[k], pc) {
			p.pieces[k].Len += pc.Len
		} else {
			p.pieces = append(p.pieces, pc)
			p.starts = append(p.starts, off)
		}
		off += pc.Len
	}
	p.starts = append(p.starts, off)
	return p
}

func contiguous(a, b Piece) bool {
	return a.Off < 0 && b.Off < 0 || a.Off >= 0 && b.Off == a.Off+a.Len
}

func (p *Pieces) Size() int64 { return p.starts[len(p.starts)-1] }

func (p *Pieces) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("reassemble: negative offset")
	}
	n := 0
	for _, pc := range p.slice(off, int64(len(b))) {
		chunk := b[n : n+int(pc.Len)]
		if pc.Off < 0 {
			clear(chunk)
		} else if k, err := p.src.ReadAt(chunk, pc.Off); k < len(chunk) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return n + k, err
		}
		n += len(chunk)
	}
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

// slice is the pieces holding [off, off+n), trimmed to it and to the end.
func (p *Pieces) slice(off, n int64) []Piece {
	end := min(off+n, p.Size())
	i, found := slices.BinarySearch(p.starts, off)
	if !found {
		i--
	}
	var out []Piece
	for ; off < end && i < len(p.pieces); i++ {
		pc, start := p.pieces[i], p.starts[i]
		skip := off - start
		k := min(pc.Len-skip, end-off)
		if pc.Off >= 0 {
			out = append(out, Piece{pc.Off + skip, k})
		} else {
			out = append(out, Piece{-1, k})
		}
		off += k
	}
	return out
}

// Segment is Len bytes of a recipe's output: of input Input from Off, or zeros if Input is
// negative.
type Segment struct{ Input, Off, Len int64 }

// Layout is an op whose output is ranges of its inputs and zeros: splice, blockmap. Layout
// returns them in output order, as Build would write them.
type Layout interface {
	Layout(params json.RawMessage, inputs []Input, size int64) ([]Segment, error)
}

// Inverse is a reader of an op's input made from its output by the op itself: Invertible's
// promise holds for the input Inverse names.
type Inverse interface {
	io.ReaderAt
	Size() int64
	Inverse() (op OpID, params any, of io.ReaderAt)
}

// Invertible is an op whose Build of the bytes its Inverse reads gives back what they were
// read from, as its tests check: decryption, which a key, IV and framing fix.
type Invertible interface{ Invertible() }

// Framed is an Invertible op whose output is its inverse's input framed by a head and a tail
// of the object read: its recipe's second input, which a proof compares with the object's.
type Framed interface {
	Framed(params json.RawMessage) (head, tail int64, err error)
}

// origin is where a child's bytes came from: pieces of a reader, or an op's inverse of one.
type origin struct {
	from   io.ReaderAt
	pieces []Piece
	op     OpID
	params any // set for an inverse
}

// originOf is where r's bytes come from, if r says.
func originOf(r io.Reader) (origin, bool) {
	ra, off, n := io.ReaderAt(nil), int64(0), int64(-1)
	switch x := r.(type) {
	case *io.SectionReader:
		ra, off, n = x.Outer()
	case io.ReaderAt:
		ra = x
	default:
		return origin{}, false
	}
	switch x := ra.(type) {
	case *Pieces:
		if n < 0 {
			n = x.Size()
		}
		return origin{from: x.src, pieces: x.slice(off, n)}, true
	case Inverse:
		if off != 0 || n >= 0 && n != x.Size() {
			return origin{}, false
		}
		op, params, of := x.Inverse()
		return origin{from: of, op: op, params: params}, true
	}
	if n < 0 {
		return origin{}, false
	}
	return origin{from: ra, pieces: []Piece{{off, n}}}, true
}

// recordOrigin notes that child h was read from r.
func (e *emitter) recordOrigin(h Hash, r io.Reader) {
	o, ok := originOf(r)
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.origins == nil {
		e.origins = map[Hash][]origin{}
	}
	e.origins[h] = append(e.origins[h], o)
}

func (e *emitter) originsOf(h Hash) []origin {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.origins[h]
}

// prove checks rec builds obj from where its inputs were read, and reports whether it could
// judge: a Layout op's output must lie where it was read from, its other bytes compared;
// an Invertible op's input must be its own inverse of obj. A recipe it cannot judge is
// built instead.
func (a *Archive) prove(ctx context.Context, rec *Recipe, op Op, obj Object, em *emitter) (bool, error) {
	if _, ok := op.(Invertible); ok && len(rec.Inputs) >= 1 && rec.Inputs[0].Ref != nil {
		if len(rec.Inputs) > 1 && !framedAsRead(rec, op, obj) {
			return false, nil
		}
		for _, o := range em.originsOf(rec.Inputs[0].Ref.ID) {
			if o.params == nil || !same(o.from, obj) || o.op != op.ID() {
				continue
			}
			p, err := json.Marshal(o.params)
			if err == nil {
				p, err = Canonical(p)
			}
			if err == nil && bytes.Equal(p, rec.Params) {
				return true, nil
			}
		}
		return false, nil
	}
	lo, ok := op.(Layout)
	if !ok {
		return false, nil
	}
	n, err := a.planner().planRecipe(rec)
	if err != nil {
		return true, err
	}
	inputs := make([]Input, len(n.inputs))
	for i, c := range n.inputs {
		if c == nil {
			inputs[i] = inlineInput(rec.Inputs[i].Data)
		} else {
			ni := &nodeInput{a: a, ctx: withPath(ctx), n: c}
			defer ni.close()
			inputs[i] = ni
		}
	}
	segs, err := lo.Layout(rec.Params, inputs, rec.Target.Size)
	if err != nil {
		return true, err
	}
	_, t := a.withTask(ctx, "check", rec.Op, rec.Target.Size) // as a rebuild's
	defer t.End()
	var x int64
	for _, s := range segs {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		t.Set(x, 0)
		if s.Len <= 0 {
			return true, fmt.Errorf("reassemble: %s segment of %d bytes", rec.Op, s.Len)
		}
		if err := a.proveSegment(rec, s, x, obj, inputs, em); err != nil {
			return true, fmt.Errorf("reassemble: %s: output at %d: %w", rec.Op, x, err)
		}
		x += s.Len
	}
	if x != rec.Target.Size {
		return true, fmt.Errorf("reassemble: %s lays out %d bytes, want %d", rec.Op, x, rec.Target.Size)
	}
	return true, nil
}

// framedAsRead reports whether rec, of a Framed op, has an inline frame that is obj's own
// head and tail: then, its first input being the op's inverse of obj, it builds obj.
func framedAsRead(rec *Recipe, op Op, obj Object) bool {
	f, ok := op.(Framed)
	if !ok || len(rec.Inputs) != 2 || rec.Inputs[1].Ref != nil {
		return false
	}
	head, tail, err := f.Framed(rec.Params)
	frame := rec.Inputs[1].Data
	if err != nil || head+tail != int64(len(frame)) || head+tail > obj.Size() {
		return false
	}
	return sameAt(bytes.NewReader(frame), 0, obj, 0, head) == nil &&
		sameAt(bytes.NewReader(frame), head, obj, obj.Size()-tail, tail) == nil
}

// proveSegment checks s, at output offset x, holds obj's bytes there.
func (a *Archive) proveSegment(rec *Recipe, s Segment, x int64, obj Object, inputs []Input, em *emitter) error {
	if s.Input < 0 {
		return zeroAt(obj, x, s.Len)
	}
	if ref := rec.Inputs[s.Input].Ref; ref != nil {
		for _, o := range em.originsOf(ref.ID) {
			if o.params != nil || !same(o.from, obj) {
				continue
			}
			if err := proveOrigin(o, s, x, obj); err == nil {
				return nil
			}
		}
	}
	ra, err := inputs[s.Input].ReaderAt()
	if err != nil {
		return err
	}
	return sameAt(ra, s.Off, obj, x, s.Len)
}

// proveOrigin checks input bytes [s.Off, +s.Len), read from obj as o says, lie at x, holes
// where obj is zero.
func proveOrigin(o origin, s Segment, x int64, obj io.ReaderAt) error {
	ps := NewPieces(nil, o.pieces)
	if s.Off+s.Len > ps.Size() {
		return errors.New("past the input's end")
	}
	for _, pc := range ps.slice(s.Off, s.Len) {
		if pc.Off < 0 {
			if err := zeroAt(obj, x, pc.Len); err != nil {
				return err
			}
		} else if pc.Off != x {
			return fmt.Errorf("input read from %d", pc.Off)
		}
		x += pc.Len
	}
	return nil
}

const proveChunk = 1 << 20

func zeroAt(r io.ReaderAt, off, n int64) error {
	buf := make([]byte, min(n, proveChunk))
	for n > 0 {
		b := buf[:min(n, int64(len(buf)))]
		if err := readFull(r, b, off); err != nil {
			return err
		}
		if slices.ContainsFunc(b, func(c byte) bool { return c != 0 }) {
			return fmt.Errorf("not zero at %d", off)
		}
		off, n = off+int64(len(b)), n-int64(len(b))
	}
	return nil
}

func sameAt(a io.ReaderAt, aOff int64, b io.ReaderAt, bOff, n int64) error {
	x, y := make([]byte, min(n, proveChunk)), make([]byte, min(n, proveChunk))
	for n > 0 {
		k := min(n, int64(len(x)))
		if err := readFull(a, x[:k], aOff); err != nil {
			return err
		}
		if err := readFull(b, y[:k], bOff); err != nil {
			return err
		}
		if !bytes.Equal(x[:k], y[:k]) {
			return fmt.Errorf("differs at %d", bOff)
		}
		aOff, bOff, n = aOff+k, bOff+k, n-k
	}
	return nil
}

func readFull(r io.ReaderAt, b []byte, off int64) error {
	k, err := r.ReadAt(b, off)
	if k == len(b) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// same reports whether a and b are one reader; a reader whose type cannot be compared is
// never the same.
func same(a, b io.ReaderAt) bool {
	return a != nil && b != nil && reflect.TypeOf(a) == reflect.TypeOf(b) && reflect.TypeOf(a).Comparable() && a == b
}

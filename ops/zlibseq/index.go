package zlibseq

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"

	reassemble "github.com/W-Floyd/go-reassemble"
)

const (
	// MaxStream is the most plain text a stream of the index may have: it is compressed in
	// memory, on every core at once.
	MaxStream = 4 << 20
	// MaxIndex bounds the index, in bytes, which a build holds: 5 or 6 a stream.
	MaxIndex = 1 << 28

	minStream = 8 // a zlib stream of nothing: header, one empty block, Adler-32
	stride    = 256
)

// Stream is a stream's entry in the index.
type Stream struct {
	Gap   int64 // residue bytes before it
	Plain int64
	Len   int64 // its own, compressed; 0 if it is in the residue, its plain text built to nothing
}

// AppendStream adds s to an index, which is its streams' entries and nothing else.
func AppendStream(index []byte, s Stream) []byte {
	index = binary.AppendUvarint(index, uint64(s.Gap))
	index = binary.AppendUvarint(index, uint64(s.Plain))
	return binary.AppendUvarint(index, uint64(s.Len))
}

// place is where something starts: in the output, the plain text, the residue and the index.
type place struct{ out, plain, res, at int64 }

// plan is an index checked, held as it is written, with every stride'th stream's place: as
// structs, a million streams were 48 MB for each file whose ranges are read.
type plan struct {
	index []byte
	marks []place
	end   place // after the last stream, before the residue that follows it
	size  int64
	res   int64
}

// next decodes the stream at p, which it moves past it.
func (pl *plan) next(p *place) (Stream, error) {
	var v [3]int64
	for i := range v {
		x, k := binary.Uvarint(pl.index[p.at:])
		if k <= 0 || x > 1<<62 {
			return Stream{}, errors.New("zlibseq: index cut short")
		}
		v[i] = int64(x)
		p.at += int64(k)
	}
	s := Stream{v[0], v[1], v[2]}
	p.out += s.Gap + s.Len
	p.plain += s.Plain
	p.res += s.Gap
	return s, nil
}

// newPlan checks index against the sizes of the file and of its other inputs.
func newPlan(index []byte, plain, residue, size int64) (*plan, error) {
	pl := &plan{index: index, size: size, res: residue}
	p := place{}
	for i := 0; p.at < int64(len(index)); i++ {
		if i%stride == 0 {
			pl.marks = append(pl.marks, p)
		}
		s, err := pl.next(&p)
		switch {
		case err != nil:
			return nil, err
		case s.Len != 0 && s.Len < minStream:
			return nil, fmt.Errorf("zlibseq: stream %d of %d bytes", i, s.Len)
		case s.Plain > MaxStream:
			return nil, fmt.Errorf("zlibseq: stream %d of %d bytes of plain text", i, s.Plain)
		// Each time, so that no sum of them overflows.
		case s.Gap > size || s.Len > size || p.out > size || p.plain > plain || p.res > residue:
			return nil, fmt.Errorf("zlibseq: stream %d is past the end", i)
		}
	}
	if p.plain != plain {
		return nil, fmt.Errorf("zlibseq: streams of %d bytes of plain text, the input is %d", p.plain, plain)
	}
	if p.out+residue-p.res != size {
		return nil, fmt.Errorf("zlibseq: lays out %d bytes, not %d", p.out+residue-p.res, size)
	}
	pl.end = p
	return pl, nil
}

// before is the place of the last stream that starts, its gap included, at or before off.
func (pl *plan) before(off int64) (place, error) {
	i := sort.Search(len(pl.marks), func(i int) bool { return pl.marks[i].out > off })
	if i == 0 {
		return pl.end, nil // no streams
	}
	p := pl.marks[i-1]
	for p.at < int64(len(pl.index)) {
		q := p
		if _, err := pl.next(&q); err != nil {
			return p, err
		}
		if q.out > off {
			break
		}
		p = q
	}
	return p, nil
}

// planOf reads the plan of inputs, kept in env's Cache if it has one.
func planOf(env reassemble.Env, inputs []reassemble.Input, size int64) (*plan, error) {
	cache, _ := reassemble.CacheOf(env)
	if cache != nil {
		if v, ok := cache.Get("plan"); ok {
			return v.(*plan), nil
		}
	}
	r, err := inputs[2].Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, inputs[2].Size()) // Check bounds it
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("zlibseq: index: %w", err)
	}
	pl, err := newPlan(b, inputs[0].Size(), inputs[1].Size(), size)
	if err == nil && cache != nil {
		cache.Put("plan", pl, int64(len(b)+32*len(pl.marks)))
	}
	return pl, err
}

// Package super decomposes images of an Android super partition into the logical partitions
// it holds, each its extents in order, as a splice@1 of them and the rest of the image: its
// metadata, and what no partition holds; a partition's analyzer decomposes it in turn.
//
// The partitions are those of the first sound copy of the metadata. Slots that differ, as on a
// device since updated, leave the others' extents in the rest.
package super

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "super", Version: 1}

const (
	geometryMagic = 0x616c4467
	headerMagic   = 0x414c5030
	sector        = 512

	geometryAt  = 4096 // and again a block later
	geometryLen = 52
	metadataAt  = 3 * 4096

	headerLen    = 128 // version 1.0's; 1.2 has 256
	maxHeader    = 4096
	partitionLen = 52
	extentLen    = 24
	deviceLen    = 64
	nameLen      = 36

	linear = 0
	zero   = 1

	maxMetadata = 16 << 20
	maxSlots    = 32
	// maxPartition bounds a partition's size, which zero extents may declare.
	maxPartition = 64 << 30

	window = 1 << 20
	// maxLiteral bounds what is held in memory of what no partition holds.
	maxLiteral = 64 << 20
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "partitions analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	if len(head) < geometryAt+geometryLen || size <= metadataAt {
		return false
	}
	_, err := parseGeometry(head[geometryAt:])
	return err == nil
}

type geometry struct{ max, slots int64 }

func parseGeometry(b []byte) (geometry, error) {
	le := binary.LittleEndian
	b = b[:geometryLen]
	g := geometry{int64(le.Uint32(b[40:])), int64(le.Uint32(b[44:]))}
	switch {
	case le.Uint32(b) != geometryMagic || le.Uint32(b[4:]) != geometryLen || !sound(b, 8):
		return g, errors.New("no geometry")
	case g.max < headerLen || g.max > maxMetadata || g.max%sector != 0 || g.slots < 1 || g.slots > maxSlots:
		return g, fmt.Errorf("%d slots of %d bytes", g.slots, g.max)
	}
	return g, nil
}

// sound reports whether the 32 bytes at at are the SHA-256 of b with them zeros.
func sound(b []byte, at int) bool {
	c := bytes.Clone(b)
	clear(c[at : at+32])
	sum := sha256.Sum256(c)
	return bytes.Equal(sum[:], b[at:at+32])
}

// extent is n bytes of a partition, at at in the image, or zeros if at is negative.
type extent struct{ at, n int64 }

type partition struct {
	name    string
	extents []extent
	size    int64
}

// parse reads the metadata b starts with, of an image of size bytes.
func parse(b []byte, size int64) ([]partition, error) {
	le := binary.LittleEndian
	if len(b) < headerLen || le.Uint32(b) != headerMagic || le.Uint16(b[4:]) != 10 {
		return nil, errors.New("no metadata header")
	}
	n := int64(le.Uint32(b[8:]))
	if n < headerLen || n > min(maxHeader, int64(len(b))) || !sound(b[:n], 12) {
		return nil, errors.New("an unsound header")
	}
	tables := b[n:]
	if n := int64(le.Uint32(b[44:])); n <= int64(len(tables)) {
		tables = tables[:n]
	} else {
		return nil, fmt.Errorf("tables of %d bytes", n)
	}
	if sum := sha256.Sum256(tables); !bytes.Equal(sum[:], b[48:80]) {
		return nil, errors.New("unsound tables")
	}
	var rows [4][][]byte // partitions, extents, groups, block devices
	for i, least := range []int64{partitionLen, extentLen, 0, deviceLen} {
		d := b[80+12*i:]
		off, n, each := int64(le.Uint32(d)), int64(le.Uint32(d[4:])), int64(le.Uint32(d[8:]))
		if least == 0 {
			continue
		}
		if n > 0 && each < least || off > int64(len(tables)) || n > 0 && n > (int64(len(tables))-off)/each {
			return nil, fmt.Errorf("a table of %d entries of %d bytes at %d", n, each, off)
		}
		for k := range n {
			rows[i] = append(rows[i], tables[off+k*each:][:each])
		}
	}
	if len(rows[3]) != 1 {
		return nil, fmt.Errorf("over %d block devices", len(rows[3]))
	}
	names := map[string]bool{}
	taken := make([]bool, len(rows[1]))
	var out []partition
	for _, r := range rows[0] {
		raw, _, _ := bytes.Cut(r[:nameLen], []byte{0})
		p := partition{name: string(raw)}
		if p.name == "" || p.name == "." || p.name == ".." || names[p.name] ||
			bytes.ContainsFunc(raw, func(c rune) bool { return c <= ' ' || c > '~' || c == '/' }) {
			return nil, fmt.Errorf("a partition named %q", p.name)
		}
		names[p.name] = true
		first, n := int64(le.Uint32(r[40:])), int64(le.Uint32(r[44:]))
		if first+n > int64(len(rows[1])) {
			return nil, fmt.Errorf("partition %s has extents %d to %d, of %d", p.name, first, first+n, len(rows[1]))
		}
		for k := first; k < first+n; k++ {
			if taken[k] {
				return nil, fmt.Errorf("extent %d is in two partitions", k)
			}
			taken[k] = true
			x := rows[1][k]
			sectors, kind, at := le.Uint64(x), le.Uint32(x[8:]), le.Uint64(x[12:])
			if sectors > uint64(maxPartition-p.size)/sector {
				return nil, fmt.Errorf("partition %s is over %d bytes", p.name, int64(maxPartition))
			}
			e := extent{-1, int64(sectors) * sector}
			switch {
			case kind == linear && le.Uint32(x[20:]) == 0:
				if at > uint64(size)/sector || int64(at)*sector > size-e.n {
					return nil, fmt.Errorf("partition %s runs past the end", p.name)
				}
				e.at = int64(at) * sector
			case kind != zero:
				return nil, fmt.Errorf("extent %d is of type %d, on device %d", k, kind, le.Uint32(x[20:]))
			}
			if e.n > 0 {
				p.extents = append(p.extents, e)
				p.size += e.n
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// read finds the first sound copy of the metadata: each slot's, then each one's backup.
func read(obj io.ReaderAt, size int64) ([]partition, error) {
	b := make([]byte, geometryLen)
	if _, err := obj.ReadAt(b, geometryAt); err != nil && err != io.EOF {
		return nil, err
	}
	g, err := parseGeometry(b)
	if err != nil {
		return nil, err
	}
	var why error
	b = make([]byte, g.max)
	for i := range 2 * g.slots {
		at := metadataAt + i*g.max
		if at+g.max > size {
			break
		}
		if _, err := obj.ReadAt(b, at); err != nil && err != io.EOF {
			return nil, err
		}
		ps, err := parse(b, size)
		if err == nil {
			return ps, nil
		}
		why = cmp.Or(why, err)
	}
	return nil, cmp.Or(why, errors.New("no metadata"))
}

// placed is an extent, and where it is in its partition's content.
type placed struct {
	extent
	of  int
	off int64
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	ps, err := read(obj, size)
	if err != nil {
		return nil, err
	}
	var at []placed
	for i, p := range ps {
		off := int64(0)
		for _, e := range p.extents {
			if e.at >= 0 {
				at = append(at, placed{e, i, off})
			}
			off += e.n
		}
	}
	if len(at) == 0 {
		return nil, errors.New("no partition holds anything")
	}
	slices.SortFunc(at, func(x, y placed) int { return cmp.Compare(x.at, y.at) })
	end := int64(metadataAt)
	for _, e := range at {
		if e.at < end {
			return nil, fmt.Errorf("partition %s has the bytes at %d, which are not its alone", ps[e.of].name, e.at)
		}
		end = e.at + e.n
	}
	files := make([]reassemble.Piece, len(at))
	for i, e := range at {
		files[i] = reassemble.Piece{Off: e.at, Len: e.n}
	}
	between := reassemble.ShowFiles(ctx, size, files)

	children := make([]func() (reassemble.InputSpec, error), len(ps))
	for i, p := range ps {
		if p.size == 0 {
			continue
		}
		pieces := make([]reassemble.Piece, len(p.extents))
		for k, e := range p.extents {
			pieces[k] = reassemble.Piece{Off: e.at, Len: e.n}
		}
		children[i] = emit.ChildAsync(io.NewSectionReader(reassemble.NewPieces(obj, pieces), 0, p.size), reassemble.Hint{Path: p.name})
	}
	var b splice.Builder
	ins := make([]reassemble.InputSpec, len(ps))
	for i, p := range ps {
		if children[i] == nil {
			b.Empty(p.name, "")
			continue
		}
		if ins[i], err = children[i](); err != nil {
			return nil, err
		}
		b.Entry(b.Input(ins[i], 0, 0), reassemble.Entry{Path: p.name})
	}
	r := rest{obj: obj, emit: emit, b: &b}
	done := int64(0)
	for _, e := range at {
		if err := r.add(ctx, done, e.at); err != nil {
			return nil, err
		}
		between(done, e.at)
		b.Input(ins[e.of], e.off, e.n)
		done = e.at + e.n
	}
	if err := r.add(ctx, done, size); err != nil {
		return nil, err
	}
	between(done, size)
	return b.Finish(emit)
}

// rest lays out what no partition holds.
type rest struct {
	obj     io.ReaderAt
	emit    reassemble.Emitter
	b       *splice.Builder
	literal int64
	buf     []byte
}

// add lays out the image from from to to: zeros as such, short runs of the rest in the
// residue, and long ones, a partition since deleted, each as an object.
func (r *rest) add(ctx context.Context, from, to int64) error {
	if r.buf == nil {
		r.buf = make([]byte, window)
	}
	run := from // the start of what is not zeros and not laid out yet
	flush := func(end int64) error {
		n := end - run
		if n == 0 {
			return nil
		}
		if n <= window && r.literal+n <= maxLiteral {
			p := make([]byte, n)
			if _, err := r.obj.ReadAt(p, run); err != nil && err != io.EOF {
				return err
			}
			r.b.Literal(p)
			r.literal += n
			return nil
		}
		in, err := r.emit.Raw(io.NewSectionReader(r.obj, run, n))
		if err != nil {
			return err
		}
		r.b.Input(in, 0, n)
		return nil
	}
	for off := from; off < to; {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := r.buf[:min(window, to-off)]
		if _, err := r.obj.ReadAt(p, off); err != nil && err != io.EOF {
			return err
		}
		next := off + int64(len(p))
		if len(bytes.TrimLeft(p, "\x00")) == 0 {
			if err := flush(off); err != nil {
				return err
			}
			r.b.Zeros(next - off)
			run = next
		}
		off = next
	}
	return flush(to)
}

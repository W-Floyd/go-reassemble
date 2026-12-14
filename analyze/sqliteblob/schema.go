package sqliteblob

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"

	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	sop "github.com/W-Floyd/go-reassemble/ops/sqliteblob"
)

// scan calls fn with each row's payload of the table b-tree at root, in key order, until
// it returns false.
func (d *db) scan(root uint32, fn func([]byte) bool) error {
	_, err := d.scanPage(root, 0, fn)
	return err
}

func (d *db) scanPage(p uint32, depth int, fn func([]byte) bool) (bool, error) {
	if depth > 40 {
		return false, fmt.Errorf("b-tree deeper than %d at page %d", depth, p)
	}
	b := make([]byte, d.ps)
	if err := d.page(p, b); err != nil {
		return false, err
	}
	h := 0
	if p == 1 {
		h = 100
	}
	be := binary.BigEndian
	n := int(be.Uint16(b[h+3:]))
	switch b[h] {
	case 0x05:
		if h+12+2*n > d.u {
			return false, fmt.Errorf("page %d: %d cells", p, n)
		}
		for i := range n + 1 {
			off := h + 8 // the right child, last
			if i < n {
				off = int(be.Uint16(b[h+12+2*i:]))
			}
			if off+4 > d.u {
				return false, fmt.Errorf("page %d: cell at %d", p, off)
			}
			if more, err := d.scanPage(be.Uint32(b[off:]), depth+1, fn); !more || err != nil {
				return false, err
			}
		}
		return true, nil
	case 0x0d:
		if h+8+2*n > d.u {
			return false, fmt.Errorf("page %d: %d cells", p, n)
		}
		for i := range n {
			off := int(be.Uint16(b[h+8+2*i:]))
			pl, err := d.payload(b, off)
			if err != nil {
				return false, fmt.Errorf("page %d cell %d: %w", p, i, err)
			}
			if !fn(pl) {
				return false, nil
			}
		}
		return true, nil
	}
	return false, fmt.Errorf("page %d of a table b-tree has type %#x", p, b[h])
}

// payload reads the payload of the table leaf cell at off in page b.
func (d *db) payload(b []byte, off int) ([]byte, error) {
	if off >= d.u {
		return nil, fmt.Errorf("cell at %d", off)
	}
	pl, k1 := sop.Varint(b[off:d.u])
	_, k2 := sop.Varint(b[off+k1 : d.u])
	if k1 == 0 || k2 == 0 || pl > uint64(d.pages)*uint64(d.u) {
		return nil, errors.New("cell header")
	}
	P := int(pl)
	L := sop.Local(P, d.u)
	head := off + k1 + k2
	if head+L+4 > d.u && (P > L || head+L > d.u) {
		return nil, errors.New("cell past the page")
	}
	out := append([]byte(nil), b[head:head+L]...)
	if P == L {
		return out, nil
	}
	q := binary.BigEndian.Uint32(b[head+L:])
	ob := make([]byte, d.ps)
	for len(out) < P {
		if err := d.page(q, ob); err != nil {
			return nil, err
		}
		out = append(out, ob[4:4+min(P-len(out), d.u-4)]...)
		q = binary.BigEndian.Uint32(ob)
	}
	return out, nil
}

// value is a record value: its serial type, and its bytes.
type value struct {
	typ uint64
	b   []byte
}

// record splits a record into its values.
func record(pl []byte) ([]value, bool) {
	h, k := sop.Varint(pl)
	if k == 0 || h < uint64(k) || h > uint64(len(pl)) {
		return nil, false
	}
	var vs []value
	off := h
	for pos := k; pos < int(h); {
		t, n := sop.Varint(pl[pos:h])
		sz, ok := sop.SerialSize(t)
		if n == 0 || !ok || off+sz > uint64(len(pl)) {
			return nil, false
		}
		vs = append(vs, value{t, pl[off : off+sz]})
		pos += n
		off += sz
	}
	return vs, off == uint64(len(pl))
}

func (v value) blob() bool { return v.typ >= 12 && v.typ%2 == 0 }

func (v value) int() (int64, bool) {
	switch {
	case v.typ >= 1 && v.typ <= 6:
		x := int64(int8(v.b[0]))
		for _, c := range v.b[1:] {
			x = x<<8 | int64(c)
		}
		return x, true
	case v.typ == 8:
		return 0, true
	case v.typ == 9:
		return 1, true
	}
	return 0, false
}

// tables are the schema's rowid tables' root pages.
func (d *db) tables() ([]uint32, error) {
	var roots []uint32
	err := d.scan(1, func(pl []byte) bool {
		vs, ok := record(pl)
		if !ok || len(vs) < 4 || string(vs[0].b) != "table" {
			return true
		}
		if r, ok := vs[3].int(); ok && r > 1 && r <= d.pages {
			roots = append(roots, uint32(r))
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	// A WITHOUT ROWID table is an index b-tree: not this op's.
	b := make([]byte, d.ps)
	var out []uint32
	for _, r := range roots {
		if err := d.page(r, b); err != nil {
			return nil, err
		}
		if b[0] == 0x05 || b[0] == 0x0d {
			out = append(out, r)
		}
	}
	return out, nil
}

// columns decides a table's columns from its first rows, returning nil if none holds
// zlib blobs, and (stream, plain) pairs to find the settings by.
func (d *db) columns(root uint32) (*sop.Table, [][2][]byte, error) {
	var rows [][]value
	if err := d.scan(root, func(pl []byte) bool {
		if vs, ok := record(pl); ok {
			rows = append(rows, vs)
		}
		return len(rows) < sample
	}); err != nil {
		return nil, nil, err
	}
	var f inflater
	defer f.close()
	hits := map[int]int{}
	plains := map[[2]int][]byte{} // (row, column)
	for r, vs := range rows {
		for c, v := range vs {
			if !v.blob() || len(v.b) <= 4 {
				continue
			}
			if plain, ok := f.inflate(v.b, nil); ok {
				hits[c]++
				plains[[2]int{r, c}] = plain
			}
		}
	}
	blob, best := -1, 0
	for c, n := range hits {
		if n > best || n == best && c < blob {
			blob, best = c, n
		}
	}
	if blob < 0 || 2*best <= len(rows) {
		return nil, nil, nil
	}
	t := &sop.Table{Root: root, Blob: blob, MD5: -1}
	sums := map[int]int{}
	var pairs [][2][]byte
	for r, vs := range rows {
		plain, ok := plains[[2]int{r, blob}]
		if !ok {
			continue
		}
		if len(pairs) < 16 {
			pairs = append(pairs, [2][]byte{vs[blob].b[4:], plain})
		}
		sum := md5.Sum(vs[blob].b)
		for c, v := range vs {
			if c != blob && v.typ == 12+2*md5.Size && bytes.Equal(v.b, sum[:]) {
				sums[c]++
			}
		}
	}
	for c, n := range sums {
		if 2*n > best && (t.MD5 < 0 || c < t.MD5) {
			t.MD5 = c
		}
	}
	return t, pairs, nil
}

// settings finds the zlib settings that reproduce most samples.
func settings(samples [][2][]byte) (izlib.Params, error) {
	votes := map[izlib.Params]int{}
	var best izlib.Params
	for _, s := range samples {
		stream, plain := s[0], s[1]
		zp, ok, err := izlib.Identify(stream, plain, izlib.Candidates(int(stream[0]>>4)+8))
		if err != nil {
			return zp, err
		}
		if !ok {
			continue
		}
		votes[zp]++
		if votes[zp] > votes[best] {
			best = zp
		}
	}
	if votes[best] == 0 {
		return best, errors.New("no zlib settings reproduce its blobs")
	}
	return best, nil
}

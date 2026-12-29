package reassemble

import (
	"bytes"
	"context"
	"errors"
	"hash/crc32"
	"io"
	"slices"
	"sync"
	"sync/atomic"
)

// Concatenator is an Analyzer of a format whose files may hold one file in members, each
// encoded on its own, as a gzip's may: of what they decode to, end to end, the archive makes a
// view of the file (membersBy), analyzed in turn, once it has the file's recipe, on ingest or
// a later rescan.
type Concatenator interface {
	// Concatenates returns the members of the file r, a recipe any version of the analyzer
	// gave, builds: nil if there are not two, or it says that some are missing. input opens
	// r's inputs, as Rechecker's does.
	Concatenates(r *Recipe, input func(i int) (io.ReaderAt, int64, error)) (*Concatenation, error)
}

// Concatenation is a file held in members, in order, and its name.
type Concatenation struct {
	Name    string
	Members []ConcatMember
}

// ConcatMember is a recipe's input that is a member encoded, and what the file says of its
// content: its CRC-32 (IEEE), and its size modulo 2^32.
type ConcatMember struct {
	Input       int
	CRC32, Size uint32
}

const (
	// membersBy is View.By of what a file's members decode to, end to end.
	membersBy = "members@1"
	// triedMembers is the hint kind files are recorded under, by membersBy, once their members
	// are joined or known not to make a file: no analyzer's.
	triedMembers = "#members"
	// metaMember is Meta.Analyzer of the recipe of a member's content decoded from a member no
	// analyzer decomposes.
	metaMember = "member"
	// maxMembers bounds the members joined. A read of one, once a range of the joined file, reads
	// that file's whole recipe: with 4,000 members of 64 KiB, a tar of 60 KB files, ingest took 10 s
	// for 3 s and the gzip's rebuild 2.1 s for 0.6; with 16,000, 90 s for 13 and over 60 s for 2.
	maxMembers = 4096
)

var inflateOp = OpID{Name: "inflate", Version: 1}

// concatenatorOf is the analyzer of ans that may join the members r lists, nil for a recipe of
// none, or of one member: known without reading more of the store.
func concatenatorOf(ans analyzers, m *Meta) Concatenator {
	if m == nil || len(m.Entries) < 2 {
		return nil
	}
	id, err := ParseOpID(m.Analyzer)
	if err != nil {
		return nil
	}
	for _, an := range ans.list {
		if c, ok := an.(Concatenator); ok && an.ID().Name == id.Name {
			return c
		}
	}
	return nil
}

// joinMembers makes the view of what the members of rec's target decode to, end to end, as a
// splice of their contents, and has the analyzers decompose it. If one does, the contents are
// then ranges of it, and their bytes go. It reports whether it made the view, and the bytes let
// go. Members whose content does not match its checksum make none. A failure leaves rec's
// target as it is, to be tried again by a rescan.
func (a *Archive) joinMembers(ctx context.Context, c Concatenator, rec *Recipe, hint Hint, depth int, s *session, anc *ancestors) (joined bool, freed int64, err error) {
	of := rec.Target.ID
	if _, ok := a.reg.Op(spliceOp); !ok {
		return false, 0, nil
	}
	if tried, err := a.store.Tried(of, triedMembers); err != nil || slices.Contains(tried, membersBy) {
		return false, 0, err
	}
	settled := func() error { return a.store.AddTried(of, triedMembers, []string{membersBy}) }
	input, done := a.recipeInputs(ctx, rec, nil)
	cat, err := c.Concatenates(rec, input)
	done()
	if err != nil {
		return false, 0, err
	}
	if cat == nil || len(cat.Members) < 2 {
		return false, 0, settled()
	}
	if len(cat.Members) > maxMembers {
		a.logf("%s %s: %d members not joined: over %d", of, hint.Path, len(cat.Members), maxMembers)
		return false, 0, settled()
	}
	jctx, t := a.withTask(ctx, "join", cat.Name, 0)
	defer t.End()
	parts := make([]Digests, len(cat.Members))
	contents := map[Hash]Digests{} // by member
	for i, m := range cat.Members {
		ref := rec.Inputs[m.Input].Ref
		if ref == nil {
			return false, 0, nil
		}
		d, ok := contents[ref.ID]
		if !ok {
			if d, ok, err = a.memberContent(jctx, *ref, cat.Name, depth, s, anc); err != nil || !ok {
				return false, 0, err
			}
			contents[ref.ID] = d
		}
		parts[i] = d
	}
	j, bad, err := a.joinContents(jctx, parts, cat.Members)
	if err != nil {
		return false, 0, err
	}
	if bad >= 0 {
		a.logf("%s %s: members not joined: the content of member %d does not match its checksum", of, hint.Path, bad)
		return false, 0, settled()
	}
	d := j.d
	if d.Size == 0 || d.ID == of || anc.has(d) {
		return false, 0, settled()
	}
	if _, err := a.pin(d.ID); err != nil { // before Exists: see pin
		return false, 0, err
	}
	had, err := a.Exists(d.ID)
	if err == nil && had {
		had, err = a.buildsNow(ctx, d.ID)
	}
	if err != nil {
		return false, 0, err
	}
	rec, err = a.joinRecipe(d, j.segs, j.ins, metaJoin)
	if err != nil {
		return false, 0, err
	}
	id, err := rec.ID()
	if err != nil {
		return false, 0, err
	}
	if !had {
		if _, err := a.putRecipe(rec); err != nil {
			return false, 0, err
		}
		if err := a.store.AddHead(a.id.Sum(j.head), d.Size, d.ID); err != nil {
			return false, 0, err
		}
	}
	if _, err := a.foundReal(d.ID); err != nil { // the only member with content is it
		return false, 0, err
	}
	name := Hint{Path: cat.Name}
	if err := a.record(s, name, d.ID); err != nil {
		return false, 0, err
	}
	if err := a.store.AddView(View{Of: of, ID: d.ID, Name: cat.Name, By: membersBy}); err != nil {
		return false, 0, err
	}
	s.idle.add(d, nil, nil)
	if !had && depth < a.maxDepth {
		obj := &partsObject{a: a, ctx: ctx, parts: parts, starts: j.starts, zero: j.zero, d: d, hint: name}
		_, err := a.decompose(ctx, obj, depth, s, &ancestors{h: d.ID, size: d.Size, up: anc, parts: true})
		obj.close()
		if err != nil {
			return true, 0, err
		}
	}
	a.logf("%s %s: joined from %d members of %s", d.ID, cat.Name, len(parts), of)
	if !a.keepBlobs {
		if freed, err = a.freeParts(ctx, parts, cat.Name, d, id, nil); err != nil {
			return true, freed, err
		}
	}
	return true, freed, settled()
}

// memberContent is what member ref decodes to: what its recipe encodes, or, no analyzer having
// one for it, decoded from it, by a recipe that does so again.
func (a *Archive) memberContent(ctx context.Context, ref Ref, name string, depth int, s *session, anc *ancestors) (Digests, bool, error) {
	rs, err := a.store.Recipes(ref.ID)
	if err != nil {
		return Digests{}, false, err
	}
	for _, r := range rs {
		if h, ok := a.reg.Encoded(r); ok {
			if _, err := a.pin(h); err != nil {
				return Digests{}, false, err
			}
			return Digests{h, r.Inputs[0].Ref.Size}, true, nil
		}
	}
	if _, ok := a.reg.Op(inflateOp); !ok {
		return Digests{}, false, nil
	}
	obj := &builtObject{a: a, ctx: ctx, h: ref.ID, d: Digests{ref.ID, ref.Size}, hint: Hint{Path: name}}
	defer obj.discard()
	em := &emitter{a: a, ctx: ctx, depth: depth, s: s, by: metaMember, obj: obj,
		anc: &ancestors{h: ref.ID, size: ref.Size, up: anc}}
	defer em.release()
	d, err := em.decode(Hint{Path: name, Synthetic: true}, inflateOp, map[string]int64{"offset": 0, "length": ref.Size})
	if err != nil {
		return d, false, err
	}
	em.decoded = []Hash{d.ID}
	return d, true, em.dropDecoded(nil)
}

// joinedContents is contents end to end: where each starts, and those all zeros, which segs
// lays out as such.
type joinedContents struct {
	d      Digests
	head   []byte
	starts []int64
	zero   map[Hash]bool
	segs   [][3]int64
	ins    []InputSpec
}

// joinContents reads parts, each once if it is all zeros, and checks each against what ms says
// of it, giving the first that fails, or -1.
func (a *Archive) joinContents(ctx context.Context, parts []Digests, ms []ConcatMember) (j joinedContents, bad int, err error) {
	size := sizeOf(parts)
	dg := a.newDigester(size)
	defer func() { j.d = dg.Sum() }()
	head := &headWriter{}
	w := io.MultiWriter(dg, head)
	j.zero = map[Hash]bool{}
	crcs, index := map[Hash]uint32{}, map[Hash]int64{}
	var at int64
	for i, p := range parts {
		if err := ctx.Err(); err != nil {
			return j, -1, err
		}
		j.starts = append(j.starts, at)
		at += p.Size
		_, seen := crcs[p.ID]
		if seen && j.zero[p.ID] {
			err = writeZeroes(w, p.Size)
		} else {
			sum := &contentSum{zero: true}
			err = a.Build(ctx, p.ID, io.MultiWriter(w, sum))
			crcs[p.ID], j.zero[p.ID] = sum.crc, sum.zero
		}
		if err != nil {
			return j, -1, err
		}
		if crcs[p.ID] != ms[i].CRC32 || uint32(p.Size) != ms[i].Size {
			return j, i, nil
		}
		if p.Size == 0 {
			continue
		}
		in := int64(-1)
		if !j.zero[p.ID] {
			var ok bool
			if in, ok = index[p.ID]; !ok {
				in = int64(len(j.ins))
				index[p.ID] = in
				j.ins = append(j.ins, RefTo(p.ID, p.Size))
			}
		} else if k := len(j.segs) - 1; k >= 0 && j.segs[k][0] < 0 {
			j.segs[k][2] += p.Size
			continue
		}
		j.segs = append(j.segs, [3]int64{in, 0, p.Size})
	}
	if j.ins == nil {
		j.ins = []InputSpec{}
	}
	j.head = head.b
	return j, -1, nil
}

// contentSum is the CRC-32 of what is written to it, and whether that is all zeros.
type contentSum struct {
	crc  uint32
	zero bool
}

func (s *contentSum) Write(p []byte) (int, error) {
	s.crc = crc32.Update(s.crc, crc32.IEEETable, p)
	for b := p; s.zero && len(b) > 0; {
		k := min(len(b), len(zeroes))
		s.zero = bytes.Equal(b[:k], zeroes[:k])
		b = b[k:]
	}
	return len(p), nil
}

// partsObject is stored objects end to end, being analyzed: each is opened when first read, so
// that nothing is built of the whole, which may be far larger than what is stored of it.
type partsObject struct {
	a      *Archive
	ctx    context.Context
	parts  []Digests
	starts []int64
	zero   map[Hash]bool
	d      Digests
	hint   Hint
	// again is the key of an analyzer that is to try it though it has: it lacked the parts.
	again string

	mu     sync.Mutex
	open   map[Hash]*openPart
	clock  int64
	failed atomic.Int64
}

// maxOpenParts bounds the parts a partsObject keeps open.
const maxOpenParts = 64

type openPart struct {
	refs int
	used int64
	obj  *builtObject
}

func (o *partsObject) Size() int64         { return o.d.Size }
func (o *partsObject) Digests() Digests    { return o.d }
func (o *partsObject) Hint() Hint          { return o.hint }
func (o *partsObject) Parts() [][]int64    { return [][]int64{partSizes(o.parts)} }
func (o *partsObject) readFailures() int64 { return o.failed.Load() }

func (o *partsObject) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("reassemble: negative offset")
	}
	i, found := slices.BinarySearch(o.starts, off)
	if !found {
		i--
	}
	n := 0
	for ; n < len(p) && i < len(o.parts); i++ {
		d, at := o.parts[i], off+int64(n)-o.starts[i]
		if at >= d.Size {
			continue
		}
		b := p[n : n+int(min(int64(len(p)-n), d.Size-at))]
		if o.zero[d.ID] {
			clear(b)
		} else if err := o.readPart(d, b, at); err != nil {
			o.failed.Add(1)
			return n, err
		}
		n += len(b)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (o *partsObject) readPart(d Digests, b []byte, off int64) error {
	o.mu.Lock()
	x := o.open[d.ID]
	var old *openPart
	if x == nil {
		if o.open == nil {
			o.open = map[Hash]*openPart{}
		}
		if len(o.open) >= maxOpenParts {
			var h Hash
			for k, y := range o.open {
				if y.refs == 0 && (old == nil || y.used < old.used) {
					h, old = k, y
				}
			}
			delete(o.open, h)
		}
		x = &openPart{obj: &builtObject{a: o.a, ctx: o.ctx, h: d.ID, d: d}}
		o.open[d.ID] = x
	}
	x.refs++
	o.clock++
	x.used = o.clock
	o.mu.Unlock()
	if old != nil {
		old.obj.discard()
	}
	defer func() {
		o.mu.Lock()
		x.refs--
		o.mu.Unlock()
	}()
	return readFull(x.obj, b, off)
}

func (o *partsObject) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, x := range o.open {
		x.obj.discard()
	}
	o.open = nil
}

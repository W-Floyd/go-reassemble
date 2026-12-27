package reassemble

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/klauspost/compress/zstd"
)

// A bundle is what builds some objects, for a receiver without the store they are in: the
// recipe chosen for each object on the way to them, and each blob those need, once. After
// the magic, one zstd stream: the header, then the recipes, each after its inputs', then the
// blobs, in the order builds first need them, so that like files compress together.
//
//	header  uvarint length, bundleHeader as JSON
//	recipe  flags byte, uvarint length, canonical JSON
//	blob    flags byte, 32-byte identity hash, uvarint size, bytes
const bundleMagic = "reassemble bundle 1\n"

const (
	bundleSynthetic = 1 // flag: made up by decomposing, not a file (synthetic.go)

	// bundleWindow is how far back a bundle's compression reaches; readers allow as much.
	bundleWindow = 128 << 20
	// bundleRecipeCost is about what a recipe adds to a bundle besides its params and inputs,
	// and bundleInputCost each input: a hash, which does not compress.
	bundleRecipeCost = 100
	bundleInputCost  = 40
	// bundleCheap is a cost not worth looking for less than.
	bundleCheap = 4 << 10
)

// BundleItem names an object a bundle builds, or one its receiver must have.
type BundleItem struct {
	Name string `json:"name"`
	ID   Hash   `json:"id"`
	Size int64  `json:"size"`
}

type bundleHeader struct {
	Hash    HashAlgo     `json:"hash"`
	Targets []BundleItem `json:"targets"`
	Have    []BundleItem `json:"have,omitempty"`
	Ops     []string     `json:"ops"`
	Recipes int          `json:"recipes"`
	Blobs   int          `json:"blobs"`
	Bytes   int64        `json:"bytes"` // the blobs'
}

// Keyed is an op whose params hold a secret: a key, a password. Export leaves its recipes
// out, unless told otherwise.
type Keyed interface{ Keyed() }

// Unbuilder is an op whose output gives back one of its inputs, by a recipe over the output
// alone: a compressor's, decompressing.
type Unbuilder interface {
	// Unbuild returns the input so built, and the op and params building it from an output of
	// size bytes; ok is false if these params' output does not give it back.
	Unbuild(params json.RawMessage, size int64) (input int, op OpID, unparams any, ok bool)
}

// ExportOptions say what Export leaves out.
type ExportOptions struct {
	// Have are objects the receiver has, as bytes: what can be cut or decompressed out of
	// them is, by recipes in the bundle, rather than sent. Only their ID and Name are read.
	Have []BundleItem
	// Keys lets recipes holding secrets (Keyed) into the bundle. Without, what only they
	// build is sent as it is, still encrypted.
	Keys bool
}

// ExportReport is what Export wrote.
type ExportReport struct {
	Targets []BundleItem // with their sizes
	Recipes int
	Blobs   int
	Bytes   int64 // the blobs'
	// Locked are the objects sent as they are for want of ExportOptions.Keys, LockedBytes theirs.
	Locked      int
	LockedBytes int64
	Whole       int // deltas sent whole, being smaller than their bases
	Deltas      int // made against what the receiver has, of what the store has the other way round
}

// pick is how a bundle's receiver gets an object: it has it, is sent its bytes (a blob, or
// built here), or builds it by recipe from in.
type pick struct {
	hash   Hash
	size   int64
	have   bool
	built  bool   // its bytes are built, not read from its blob
	locked bool   // for want of keys
	patch  []byte // its bytes, made by this export
	recipe *Recipe
	in     []*pick // recipe's referenced inputs
	cost   float64 // about the bytes it adds to the bundle
	refs   int
}

// derivation is a recipe for an object from one the receiver has.
type derivation struct {
	recipe *Recipe
	check  bool // not known to build it until it has
}

type exporter struct {
	a       *Archive
	ctx     context.Context
	keys    bool
	p       *planner // for its lookups, and to plan what derivations read
	memo    map[Hash]*pick
	path    map[Hash]bool
	derived map[Hash]derivation
	// kin are the bases, however deep, of deltas the receiver can build: to it, the base is
	// what has a delta of the other.
	kin map[Hash]*Ref
	rep ExportReport
}

// Export writes a bundle of targets to w (OpenBundle, Import). A target's Name is the name
// the receiver gives it. Its size is not read. A delta's base comes with it, whatever file it is.
func (a *Archive) Export(ctx context.Context, w io.Writer, targets []BundleItem, o ExportOptions) (ExportReport, error) {
	if len(targets) == 0 {
		return ExportReport{}, errors.New("reassemble: export: no targets")
	}
	if err := checkBundleNames(targets); err != nil {
		return ExportReport{}, err
	}
	ctx, cancel := context.WithCancel(ctx) // ends the pins
	defer cancel()
	e := &exporter{a: a, ctx: ctx, keys: o.Keys, p: a.planner(), memo: map[Hash]*pick{}, path: map[Hash]bool{},
		derived: map[Hash]derivation{}, kin: map[Hash]*Ref{}}
	e.p.begin()
	hd := bundleHeader{Hash: a.id}
	// size plans it too, so what cannot be built fails here, saying why.
	size := func(items []BundleItem) ([]BundleItem, error) {
		items = slices.Clone(items)
		for i, it := range items {
			release, err := a.pinRead(it.ID)
			if err != nil {
				return nil, err
			}
			context.AfterFunc(ctx, release)
			n, err := e.p.plan(it.ID)
			if err != nil {
				return nil, err
			}
			items[i].Size = n.size
		}
		return items, nil
	}
	var err error
	if hd.Have, err = size(o.Have); err != nil {
		return ExportReport{}, err
	}
	if hd.Targets, err = size(targets); err != nil {
		return ExportReport{}, err
	}
	e.rep.Targets = hd.Targets
	if err := e.unpack(hd.Have); err != nil {
		return ExportReport{}, err
	}
	var roots []*pick
	for _, t := range hd.Targets {
		n, err := e.choose(t.ID)
		if err != nil {
			return ExportReport{}, err
		}
		roots = append(roots, n)
	}
	if err := e.flatten(roots); err != nil {
		return ExportReport{}, err
	}
	return e.rep, e.write(w, hd, inputsFirst(roots))
}

// checkBundleNames refuses names a receiver could not write as files beside each other.
func checkBundleNames(items []BundleItem) error {
	names := map[string]Hash{}
	for _, t := range items {
		if err := ValidRefName(t.Name); err != nil {
			return fmt.Errorf("reassemble: bundle: %w", err)
		}
		if _, dup := names[t.Name]; dup {
			return fmt.Errorf("reassemble: bundle: %q is named twice", t.Name)
		}
		names[t.Name] = t.ID
	}
	for n := range names {
		for i := range len(n) {
			if n[i] == '/' {
				if _, both := names[n[:i]]; both {
					return fmt.Errorf("reassemble: bundle: %q is both a file and the directory of %q", n[:i], n)
				}
			}
		}
	}
	return nil
}

// unpack finds what can be cut or decompressed out of have, however deep.
func (e *exporter) unpack(have []BundleItem) error {
	var queue []Ref
	for _, h := range have {
		if e.memo[h.ID] == nil {
			e.memo[h.ID] = &pick{hash: h.ID, size: h.Size, have: true}
			queue = append(queue, Ref{h.ID, h.Size})
		}
	}
	add := func(in *Ref, check bool, from Ref, op OpID, params any) error {
		if _, ok := e.derived[in.ID]; ok || in.Size == 0 || e.memo[in.ID] != nil {
			return nil
		}
		b, err := canonicalJSON(params)
		if err != nil {
			return err
		}
		e.derived[in.ID] = derivation{&Recipe{Schema: SchemaVersion, Target: Target{in.ID, in.Size}, Op: op.String(), Params: b,
			Inputs: []InputSpec{RefTo(from.ID, from.Size)}, Meta: &Meta{Analyzer: "export", Tool: e.a.tool}}, check}
		queue = append(queue, *in)
		return nil
	}
	_, canSplice := e.a.reg.Op(spliceOp)
	for len(queue) > 0 {
		if err := e.ctx.Err(); err != nil {
			return err
		}
		c := queue[0]
		queue = queue[1:]
		size, recipes, err := e.p.lookup(c.ID)
		if err != nil {
			return err
		}
		for _, r := range recipes {
			op := e.op(r)
			if op == nil || e.a.isProvisional(r, size >= 0) {
				continue
			}
			if _, ok := op.(DeltaOp); ok || r.Meta != nil && r.Meta.Analyzer == metaChunks {
				if err := e.addKin(c); err != nil {
					return err
				}
			}
			if u, ok := op.(Unbuilder); ok {
				i, by, params, ok := u.Unbuild(r.Params, c.Size)
				if _, has := e.a.reg.Op(by); ok && has && r.Inputs[i].Ref != nil {
					if err := add(r.Inputs[i].Ref, true, c, by, params); err != nil {
						return err
					}
				}
			}
			l, ok := op.(Layout)
			if !ok || !canSplice {
				continue
			}
			n, err := e.p.planRecipe(r)
			if err != nil {
				continue // it had another recipe to be planned by
			}
			inputs := e.a.inputsOf(e.ctx, n)
			segs, err := l.Layout(r.Params, inputs, c.Size)
			if err := errors.Join(err, closeInputs(inputs)); err != nil {
				return err
			}
			for i, cut := range cuts(segs, r.Inputs) {
				if cut.segs == nil {
					continue
				}
				if err := add(r.Inputs[i].Ref, cut.holes, c, spliceOp, map[string]any{"segments": cut.segs}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// addKin notes that c, which the receiver can get, is a delta of its bases.
func (e *exporter) addKin(c Ref) error {
	for h, i := c.ID, 0; i < maxDeltaChain; i++ {
		b, ok, err := e.a.deltaBase(h)
		if err != nil || !ok {
			return err
		}
		if e.kin[b] == nil {
			e.kin[b] = &c
		}
		h = b
	}
	return nil
}

func (e *exporter) op(r *Recipe) Op {
	id, err := r.OpID()
	if err != nil {
		return nil
	}
	op, _ := e.a.reg.Op(id)
	return op
}

// cut is where in a recipe's output one of its inputs lies, as splice@1 segments of it.
type cut struct {
	segs  [][3]int64
	holes bool // some of it is nowhere in the output, taken for zeros
}

// cuts are where each referenced input lies in an output laid out as segs. An input with
// none of its bytes there has no segments.
func cuts(segs []Segment, inputs []InputSpec) []cut {
	type span struct{ in, out, n int64 }
	spans := make([][]span, len(inputs))
	var out int64
	for _, s := range segs {
		if s.Input >= 0 && s.Len > 0 && inputs[s.Input].Ref != nil {
			spans[s.Input] = append(spans[s.Input], span{s.Off, out, s.Len})
		}
		out += s.Len
	}
	cs := make([]cut, len(inputs))
	for i, ss := range spans {
		if len(ss) == 0 {
			continue
		}
		slices.SortFunc(ss, func(a, b span) int { return cmp.Compare(a.in, b.in) })
		c := &cs[i]
		put := func(input, off, n int64) {
			if k := len(c.segs) - 1; k >= 0 && c.segs[k][0] == input && (input < 0 || c.segs[k][1]+c.segs[k][2] == off) {
				c.segs[k][2] += n
				return
			}
			c.segs = append(c.segs, [3]int64{input, off, n})
		}
		var at int64
		hole := func(to int64) {
			if to > at {
				put(-1, 0, to-at)
				at, c.holes = to, true
			}
		}
		for _, s := range ss {
			hole(s.in)
			if skip := at - s.in; skip < s.n {
				put(0, s.out+skip, s.n-skip)
				at = s.in + s.n
			}
		}
		hole(inputs[i].Ref.Size)
	}
	return cs
}

// choose is how the receiver gets h for the fewest bytes sent, near enough: what several
// objects share is counted in each. As planner.plan, it skips options leading back to an
// object on the path, and memoizes only what it finds.
func (e *exporter) choose(h Hash) (*pick, error) {
	if n, ok := e.memo[h]; ok {
		return n, nil
	}
	if err := e.ctx.Err(); err != nil {
		return nil, err
	}
	if e.path[h] {
		return nil, &UnbuildableError{h, []string{"cycle"}}
	}
	e.path[h] = true
	defer delete(e.path, h)

	var best *pick
	if d, ok := e.derived[h]; ok {
		if d.check {
			got, err := e.a.BuildRecipe(e.ctx, d.recipe, io.Discard)
			if cerr := e.ctx.Err(); cerr != nil {
				return nil, cerr
			}
			ok = err == nil && got == d.recipe.Target.Digests()
		}
		if ok {
			best, _ = e.viaRecipe(d.recipe)
		} else {
			delete(e.derived, h)
		}
	}
	if best != nil && best.cost <= bundleCheap {
		e.memo[h] = best
		return best, nil
	}
	size, recipes, err := e.p.lookup(h)
	if err != nil {
		return nil, err
	}
	if size >= 0 {
		if b := (&pick{hash: h, size: size, cost: float64(size) + bundleInputCost}); best == nil || b.cost < best.cost {
			best = b
		}
	}
	var locked *Recipe
	var reasons []string
	for _, r := range recipes {
		op := e.op(r)
		if op == nil {
			reasons = append(reasons, r.Op+": not registered")
			continue
		}
		if e.a.isProvisional(r, size >= 0) {
			reasons = append(reasons, r.Op+": provisional")
			continue
		}
		if _, ok := op.(Keyed); ok && !e.keys {
			locked = r
			continue
		}
		n, err := e.viaRecipe(r)
		if err != nil {
			if cerr := e.ctx.Err(); cerr != nil {
				return nil, cerr
			}
			reasons = append(reasons, err.Error())
			continue
		}
		if best == nil || n.cost < best.cost {
			best = n
		}
	}
	if best == nil && locked != nil {
		best = &pick{hash: h, size: locked.Target.Size, built: true, locked: true, cost: float64(locked.Target.Size)}
	}
	if best == nil {
		if len(recipes) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, h)
		}
		return nil, &UnbuildableError{h, reasons}
	}
	if y := e.kin[h]; y != nil && best.cost > bundleCheap {
		n, err := e.reverse(Ref{h, best.size}, *y)
		if err != nil {
			return nil, err
		}
		if n != nil && n.cost < best.cost {
			best = n
			e.rep.Deltas++
		}
	}
	e.memo[h] = best
	return best, nil
}

func (e *exporter) viaRecipe(r *Recipe) (*pick, error) {
	n := &pick{hash: r.Target.ID, size: r.Target.Size, recipe: r, cost: bundleRecipeCost + float64(len(r.Params))}
	for _, in := range r.Inputs {
		if in.Ref == nil {
			n.cost += float64(len(in.Data))
			continue
		}
		c, err := e.choose(in.Ref.ID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.Op, err)
		}
		n.in = append(n.in, c)
		n.cost += bundleInputCost + c.cost
	}
	return n, nil
}

// reverse makes x a delta of y, which the store has as a delta of x and the receiver has;
// nil if it is not worth it.
func (e *exporter) reverse(x, y Ref) (*pick, error) {
	differ := e.a.reg.Differ()
	if differ == nil {
		return nil, nil
	}
	open := func(h Hash) (TempFile, error) {
		f, err := e.a.CreateTemp()
		if err == nil {
			if err = e.a.Build(e.ctx, h, f); err != nil {
				f.Discard()
			}
		}
		return f, err
	}
	base, err := open(y.ID)
	if err != nil {
		return nil, err
	}
	defer base.Discard()
	target, err := open(x.ID)
	if err != nil {
		return nil, err
	}
	defer target.Discard()
	// y as bytes: as the store builds it, it is made from x.
	p := e.a.planner()
	p.memo[y.ID] = &node{hash: y.ID, size: y.Size, held: io.NewSectionReader(base, 0, y.Size)}
	s, err := e.a.searchDelta(e.ctx, &tempObject{target, Digests(x)}, []Hash{y.ID}, nil, nil, nil, p, e.a.packing())
	if err != nil {
		if cerr := e.ctx.Err(); cerr != nil {
			return nil, cerr
		}
		e.a.logf("%s: delta against %s for a bundle: %v", x.ID, y.ID, err) // a read-only store takes no signature
		return nil, nil
	}
	if s.found == nil {
		return nil, nil
	}
	for _, pt := range s.found.patches {
		if e.memo[pt.id] == nil {
			e.memo[pt.id] = &pick{hash: pt.id, size: int64(len(pt.b)), patch: pt.b, cost: float64(len(pt.b)) + bundleInputCost}
		}
	}
	for _, r := range s.found.parts { // each after those it reads
		if e.memo[r.Target.ID] != nil {
			continue
		}
		n, err := e.viaRecipe(r)
		if err != nil {
			return nil, nil
		}
		e.memo[r.Target.ID] = n
	}
	n, err := e.viaRecipe(s.found.rec)
	if err != nil {
		return nil, nil
	}
	return n, nil
}

type tempObject struct {
	io.ReaderAt
	d Digests
}

func (o *tempObject) Size() int64      { return o.d.Size }
func (o *tempObject) Digests() Digests { return o.d }
func (o *tempObject) Hint() Hint       { return Hint{} }

// inputsFirst is every pick under roots once, each after its inputs, in the order builds
// first need them.
func inputsFirst(roots []*pick) []*pick {
	var out []*pick
	seen := map[*pick]bool{}
	var walk func(n *pick)
	walk = func(n *pick) {
		if seen[n] {
			return
		}
		seen[n] = true
		for _, c := range n.in {
			walk(c)
		}
		out = append(out, n)
	}
	for _, n := range roots {
		walk(n)
	}
	return out
}

// flatten sends whole each delta that is smaller so than what is sent for it alone: its
// patch, and a base nothing else here is built from.
func (e *exporter) flatten(roots []*pick) error {
	all := inputsFirst(roots)
	for _, n := range all {
		for _, c := range n.in {
			c.refs++
		}
	}
	for _, n := range roots {
		n.refs++
	}
	for _, n := range slices.Backward(all) { // before their bases, which may go with them
		if n.recipe == nil || n.refs == 0 {
			continue
		}
		if _, ok := e.op(n.recipe).(DeltaOp); !ok && (n.recipe.Meta == nil || n.recipe.Meta.Analyzer != metaChunks) {
			continue
		}
		// What goes if n is sent whole.
		var gone []*pick
		dec := map[*pick]int{}
		var bytes int64
		for stack := []*pick{n}; len(stack) > 0; {
			m := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, c := range m.in {
				if dec[c]++; dec[c] == c.refs {
					stack = append(stack, c)
					if c.sent() {
						gone = append(gone, c)
						bytes += c.size
					}
				}
			}
		}
		// Like bytes compress alike: far fewer of them are not worth measuring.
		if bytes < n.size/2 {
			continue
		}
		whole, err := e.compressed(&pick{hash: n.hash, size: n.size, built: true})
		if err != nil {
			return err
		}
		parts, err := e.compressed(gone...)
		if err != nil {
			return err
		}
		if whole >= parts {
			continue
		}
		for c, k := range dec {
			c.refs -= k
		}
		n.recipe, n.in, n.built = nil, nil, true
		e.rep.Whole++
	}
	return nil
}

// sent is whether n's bytes are in the bundle.
func (n *pick) sent() bool { return !n.have && n.recipe == nil }

func (e *exporter) open(n *pick) (io.ReadCloser, error) {
	if n.patch != nil {
		return io.NopCloser(bytes.NewReader(n.patch)), nil
	}
	if !n.built {
		b, err := e.a.store.OpenBlob(n.hash)
		if !errors.Is(err, ErrNotFound) {
			return b, err
		} // packed since
	}
	r, _, err := e.a.Open(e.ctx, n.hash)
	return r, err
}

func bundleEncoder(w io.Writer) (*zstd.Encoder, error) {
	return zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedBetterCompression), zstd.WithWindowSize(bundleWindow))
}

func (e *exporter) compressed(ns ...*pick) (int64, error) {
	var size sizeWriter
	z, err := bundleEncoder(&size)
	if err != nil {
		return 0, err
	}
	defer z.Close()
	for _, n := range ns {
		if err := e.copy(z, n); err != nil {
			return 0, err
		}
	}
	err = z.Close()
	return size.n, err
}

// copy writes n's bytes to w, checked.
func (e *exporter) copy(w io.Writer, n *pick) error {
	r, err := e.open(n)
	if err != nil {
		return err
	}
	defer r.Close()
	dg := e.a.newDigester(n.size)
	if _, err := io.Copy(io.MultiWriter(w, dg), &ctxReader{e.ctx, r}); err != nil {
		return err
	}
	if d := dg.Sum(); d.ID != n.hash || d.Size != n.size {
		return fmt.Errorf("reassemble: %s reads as %s (%d bytes, want %d)", n.hash, d.ID, d.Size, n.size)
	}
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func (e *exporter) write(w io.Writer, hd bundleHeader, all []*pick) error {
	synthetic, err := e.a.syntheticSet()
	if err != nil {
		return err
	}
	ops := map[string]bool{}
	for _, n := range all {
		switch {
		case n.sent():
			hd.Blobs++
			hd.Bytes += n.size
			if n.locked {
				e.rep.Locked++
				e.rep.LockedBytes += n.size
			}
		case n.recipe != nil:
			hd.Recipes++
			ops[n.recipe.Op] = true
		}
	}
	hd.Ops = slices.Sorted(maps.Keys(ops))
	e.rep.Recipes, e.rep.Blobs, e.rep.Bytes = hd.Recipes, hd.Blobs, hd.Bytes

	if _, err := io.WriteString(w, bundleMagic); err != nil {
		return err
	}
	z, err := bundleEncoder(w)
	if err != nil {
		return err
	}
	defer z.Close()
	bw := bufio.NewWriterSize(z, 1<<20)
	sized := func(b []byte) error {
		bw.Write(binary.AppendUvarint(nil, uint64(len(b))))
		_, err := bw.Write(b)
		return err
	}
	flags := func(n *pick) error {
		var f byte
		if n.patch != nil || synthetic[n.hash] {
			f |= bundleSynthetic
		}
		return bw.WriteByte(f)
	}
	b, err := json.Marshal(hd)
	if err != nil {
		return err
	}
	if err := sized(b); err != nil {
		return err
	}
	for _, n := range all {
		if n.recipe == nil {
			continue
		}
		b, err := n.recipe.Encode()
		if err != nil {
			return err
		}
		if err := errors.Join(flags(n), sized(b)); err != nil {
			return err
		}
	}
	ctx, t := e.a.withTask(e.ctx, "export", hd.Targets[0].Name, hd.Bytes)
	defer t.End()
	e.ctx = ctx
	tw := &taskWriter{bw, t}
	for _, n := range all {
		if !n.sent() {
			continue
		}
		if err := flags(n); err != nil {
			return err
		}
		bw.Write(n.hash[:])
		bw.Write(binary.AppendUvarint(nil, uint64(n.size)))
		if err := e.copy(tw, n); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return z.Close()
}

package reassemble

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A copy is an object's bytes kept beside the recipe that builds them, where the recipe is too
// slow to read through (an LZMA stream: about 1 MB/s a core). It is a convenience, never what
// an object rests on: only reads for a caller (Build, Open, OpenRange) plan with copies, by their
// context (reading). A check that an object builds, a verify, a pack or a purge does
// not, or it would let go of what the object is built from, and an eviction then lose it. A proof or
// a pack may take bytes from one, of an object the store builds without it (spare.go).

// CopyStore is a Store that can keep copies, apart from its blobs: no other method of a Store
// tells of them.
type CopyStore interface {
	// PutCopy makes f, from CreateTemp, whose identity hash and size are d, d.ID's copy, durably.
	// f is gone afterwards.
	PutCopy(f TempFile, d Digests) error
	// OpenCopy returns ErrNotFound if there is none.
	OpenCopy(h Hash) (Blob, error)
	// DropCopy deletes h's copy, if there is one.
	DropCopy(h Hash) error
	// TouchCopy records that h's copy was read at at.
	TouchCopy(h Hash, at time.Time) error
	// Copies calls fn for every copy, in no particular order.
	Copies(fn func(c StoredCopy) error) error
	// DiskSpace is what the volume copies are kept on has free, and in all.
	DiskSpace() (free, total int64, err error)
	// CopyState is the store's one, the same at every call and for every view of it: its zero
	// value, for archives of it to share.
	CopyState() *CopyState
}

// StoredCopy is a copy as a CopyStore has it.
type StoredCopy struct {
	ID   Hash
	Size int64
	Read time.Time // last, or when it was made
}

// Retention is what a Retainer wants of a built object's bytes.
type Retention int

const (
	RetainDrop Retention = iota // its recipe will do
	RetainKeep                  // a copy, while there is room
	RetainPin                   // a copy never evicted
)

// Built is an object that a recipe builds.
type Built struct {
	ID     Hash
	Size   int64
	Path   string // in its container, if known
	Recipe *Recipe
	// Rate is the output bytes a second its op is estimated to make, its inputs at hand: what
	// is slow beneath it is asked about by itself.
	Rate float64
	// FirstByte is how long a range read may wait for its first byte, 0 if its op does not
	// say (FirstByter).
	FirstByte time.Duration
}

// Retainer says which objects to keep copies of. It is asked as an ingest, a rescan or a proof
// has an object's bytes and a recipe for them, and as a read builds it, which pins nothing. It must be safe for
// concurrent use, and quick.
type Retainer interface {
	Retain(b Built) (r Retention, reason string)
}

// FirstByter is an op that can say how long a range of its output may take to begin.
type FirstByter interface {
	FirstByte(params json.RawMessage, inputs []int64, size int64) time.Duration
}

// SlowRetainer keeps what is built slower than MinRate bytes a second, or whose ranges may take
// longer than MaxFirstByte to begin.
type SlowRetainer struct {
	MinRate      float64
	MaxFirstByte time.Duration
}

// DefaultRetainer is the archive's without WithRetainer: what a reader over a network would
// wait on.
var DefaultRetainer = SlowRetainer{MinRate: 20e6, MaxFirstByte: time.Second}

func (s SlowRetainer) Retain(b Built) (Retention, string) {
	switch {
	case b.Rate < s.MinRate:
		return RetainKeep, fmt.Sprintf("%s builds %.1f MB/s", b.Recipe.Op, b.Rate/1e6)
	case b.FirstByte > s.MaxFirstByte:
		return RetainKeep, fmt.Sprintf("a range by %s may take %s to begin", b.Recipe.Op, b.FirstByte.Round(time.Second/10))
	}
	return RetainDrop, ""
}

// WithRetainer sets what copies are kept of, in place of DefaultRetainer: name that too to add
// to it. The strongest answer of several holds.
func WithRetainer(rs ...Retainer) Option { return func(a *Archive) { a.copies.retainers = rs } }

// WithCopies bounds the bytes of copies kept: negative, by the disk alone (the default;
// WithCopiesMinFree); 0, no more are made, and those there are still read, while the disk has
// room. Copies are the store's: all of them count, but each archive goes by its own bound, so
// give a store's archives the same.
func WithCopies(max int64) Option { return func(a *Archive) { a.SetCopies(max) } }

// SetCopies changes WithCopies' bound while the archive is in use. What is past a lower one
// goes as the next copy is made, the next ingest or pack ends, or by TrimCopies.
func (a *Archive) SetCopies(max int64) { a.copies.max.Store(max) }

// DefaultCopiesMinFree is WithCopiesMinFree's default.
const DefaultCopiesMinFree = 0.10

// WithCopiesMinFree sets the share of the disk's space copies leave free: they give way, those
// worth least first, to anything else that fills it past that.
func WithCopiesMinFree(share float64) Option { return func(a *Archive) { a.SetCopiesMinFree(share) } }

// SetCopiesMinFree changes WithCopiesMinFree's share while the archive is in use, as SetCopies.
func (a *Archive) SetCopiesMinFree(share float64) { a.copies.minFree.Store(math.Float64bits(share)) }

// copyPinNote's values are a pinned copy's object, a space, and why.
const copyPinNote = "copy-pin"

// ErrNoRoom is a copy there is no room for by WithCopies and WithCopiesMinFree.
var ErrNoRoom = errors.New("reassemble: no room for a copy")

// copies is an archive's settings, and its store's state.
type copies struct {
	*CopyState
	retainers []Retainer
	max       atomic.Int64
	minFree   atomic.Uint64 // a float64's bits
	cleared   atomic.Uint64 // spoiled, when the archive last let go of ranges made of copies
}

// CopyState is what the archives of a CopyStore know of its copies between them.
type CopyState struct {
	gen     atomic.Uint64 // changes with m: plans are cached under it
	spoiled atomic.Uint64 // copies found damaged

	mu     sync.Mutex
	loaded bool
	st     CopyStore // nil: the store keeps none
	m      map[Hash]*StoredCopy
	bytes  int64
	making map[Hash]bool // being written
	coming int64         // bytes of those
}

// load reads what copies there are, once: another process's later ones are not seen, and one it
// evicts is found gone when opened. c.mu is held.
func (c *CopyState) load(a *Archive) error {
	if c.loaded {
		return nil
	}
	st, ok := a.root.(CopyStore)
	m, n := map[Hash]*StoredCopy{}, int64(0)
	if ok {
		if err := st.Copies(func(s StoredCopy) error {
			m[s.ID] = &s
			n += s.Size
			return nil
		}); err != nil {
			return err
		}
		c.st = st
	}
	c.loaded, c.m, c.bytes, c.making = true, m, n, map[Hash]bool{}
	c.gen.Add(1)
	return nil
}

type readingKey struct{}

// reading is ctx for a caller's read, which copies serve.
func reading(ctx context.Context) context.Context { return context.WithValue(ctx, readingKey{}, true) }

func isReading(ctx context.Context) bool { return ctx.Value(readingKey{}) != nil }

// copyOf is the size of h's copy.
func (a *Archive) copyOf(h Hash) (int64, bool) {
	c := &a.copies
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.load(a); err != nil {
		a.logf("copies: %v", err)
		return 0, false
	}
	s := c.m[h]
	if s == nil {
		return 0, false
	}
	return s.Size, true
}

// touchEvery is how stale a copy's last read may be recorded.
const touchEvery = time.Hour

// openCopy opens h's copy, of a plan. One gone is planned around (replan).
func (a *Archive) openCopy(h Hash, size int64) (Blob, error) {
	c := &a.copies
	c.mu.Lock()
	st := c.st
	c.mu.Unlock()
	b, err := st.OpenCopy(h)
	if err == nil && b.Size() != size {
		b.Close()
		err = fmt.Errorf("%w: copy of %s: %d bytes, not %d", ErrNotFound, h, b.Size(), size)
	}
	if err != nil {
		a.logf("%v", err)
		if derr := a.dropCopy(h); derr != nil {
			a.logf("copies: %v", derr)
		}
		return nil, &goneError{h, fmt.Errorf("%w: %w", ErrNotFound, err)}
	}
	now := a.now()
	c.mu.Lock()
	s := c.m[h]
	stale := s != nil && now.Sub(s.Read) > touchEvery
	if stale {
		s.Read = now
	}
	c.mu.Unlock()
	if stale {
		if err := st.TouchCopy(h, now); err != nil && !errors.Is(err, ErrNotFound) {
			a.logf("copies: %v", err)
		}
	}
	return b, nil
}

func (a *Archive) dropCopy(h Hash) error {
	c := &a.copies
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.drop(h)
}

// drop deletes h's copy; c.mu is held.
func (c *CopyState) drop(h Hash) error {
	if s := c.m[h]; s != nil {
		c.bytes -= s.Size
		delete(c.m, h)
		c.gen.Add(1)
	}
	if c.st == nil {
		return nil
	}
	return c.st.DropCopy(h)
}

// builtBy is r's target as a Retainer is asked of it.
func (a *Archive) builtBy(r *Recipe, path string) (Built, bool) {
	id, err := r.OpID()
	if err != nil {
		return Built{}, false
	}
	op, ok := a.reg.Op(id)
	if !ok {
		return Built{}, false
	}
	size := r.Target.Size
	b := Built{ID: r.Target.ID, Size: size, Path: path, Recipe: r, Rate: float64(size) / op.Estimate().Seconds(size)}
	if f, ok := op.(FirstByter); ok {
		in := make([]int64, len(r.Inputs))
		for i := range r.Inputs {
			in[i] = r.Inputs[i].Size()
		}
		b.FirstByte = f.FirstByte(r.Params, in, size)
	}
	return b, true
}

// retention is what the retainers want of what r builds.
func (a *Archive) retention(r *Recipe, path string) (Retention, string) {
	if r.Target.Size == 0 {
		return RetainDrop, ""
	}
	b, ok := a.builtBy(r, path)
	if !ok {
		return RetainDrop, ""
	}
	best, why := RetainDrop, ""
	for _, rt := range a.copies.retainers {
		if v, w := rt.Retain(b); v > best {
			best, why = v, w
		}
	}
	return best, why
}

// retentionOf is retention by the recipe of h's that is quickest: the slower ones are not what
// a read would take.
func (a *Archive) retentionOf(h Hash, path string) (Retention, string, error) {
	rs, err := a.store.Recipes(h)
	if err != nil {
		return RetainDrop, "", err
	}
	best, why := RetainDrop, ""
	rate := -1.0
	for _, r := range rs {
		if b, ok := a.builtBy(r, path); ok && b.Rate > rate {
			rate = b.Rate
			best, why = a.retention(r, path)
		}
	}
	return best, why, nil
}

// keepsCopies is whether copies are made at all.
func (a *Archive) keepsCopies() bool {
	if a.copies.max.Load() == 0 || len(a.copies.retainers) == 0 {
		return false
	}
	_, ok := a.root.(CopyStore)
	return ok
}

// retain keeps a copy of h, whose bytes ra has and a recipe now builds, if a retainer wants
// one and there is room. That there is none is no failure of what h was stored by.
func (a *Archive) retain(ctx context.Context, h Hash, size int64, path string, ra io.ReaderAt) error {
	if !a.keepsCopies() {
		return nil
	}
	want, why, err := a.retentionOf(h, path)
	if err != nil || want == RetainDrop {
		return err
	}
	if want == RetainPin {
		if err := a.pinCopy(h, why); err != nil {
			return err
		}
	}
	m, err := a.makeCopy(h, size)
	if m == nil {
		if err != nil {
			a.logf("%s %s: %v", h, path, err)
		}
		return nil
	}
	if _, err = io.CopyBuffer(m, &ctxReader{ctx, io.NewSectionReader(ra, 0, size)}, make([]byte, 1<<20)); err == nil {
		err = m.finish()
	}
	m.abandon()
	if err != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		a.logf("%s %s: no copy kept: %v", h, path, err)
	}
	return nil
}

// openToRetain opens the blob h, about to be let go for a recipe, if a retainer wants a copy.
func (a *Archive) openToRetain(h Hash, path string) Blob {
	if !a.keepsCopies() {
		return nil
	}
	if want, _, err := a.retentionOf(h, path); err != nil || want == RetainDrop {
		return nil
	}
	b, err := a.store.OpenBlob(h)
	if err != nil {
		return nil
	}
	return b
}

// copyMaker writes an object's copy.
type copyMaker struct {
	a    *Archive
	h    Hash
	size int64
	f    TempFile
	dg   *Digester
	n    int64
	done bool
}

// makeCopy starts a copy of h, taking its room: nil, and no error, if there is one or one is
// being made. abandon must be called at the end, finished or not.
func (a *Archive) makeCopy(h Hash, size int64) (*copyMaker, error) {
	c := &a.copies
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.load(a); err != nil {
		return nil, err
	}
	if c.st == nil || c.m[h] != nil || c.making[h] {
		return nil, nil
	}
	pins, err := a.copyPins()
	if err != nil {
		return nil, err
	}
	value := math.Inf(1)
	if _, pinned := pins[h]; !pinned {
		value = a.copyValue(StoredCopy{ID: h, Size: size, Read: a.now()})
	}
	if err := a.makeRoom(size, value, pins); err != nil {
		return nil, err
	}
	f, err := a.root.CreateTemp()
	if err != nil {
		return nil, err
	}
	c.making[h] = true
	c.coming += size
	return &copyMaker{a: a, h: h, size: size, f: f, dg: a.newDigester(-1)}, nil
}

func (m *copyMaker) Write(p []byte) (int, error) {
	if m.n += int64(len(p)); m.n > m.size {
		return 0, fmt.Errorf("copy of %s: over its %d bytes", m.h, m.size)
	}
	m.dg.Write(p)
	return m.f.Write(p)
}

// finish puts the copy in place, if what was written is the object.
func (m *copyMaker) finish() error {
	d := m.dg.Sum()
	if d.ID != m.h || d.Size != m.size {
		return fmt.Errorf("copy of %s: read %s (%d bytes)", m.h, d.ID, d.Size)
	}
	c := &m.a.copies
	if err := c.st.PutCopy(m.f, d); err != nil {
		return err
	}
	m.done = true
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[m.h] = &StoredCopy{ID: m.h, Size: m.size, Read: m.a.now()}
	c.bytes += m.size
	c.gen.Add(1)
	return nil
}

func (m *copyMaker) abandon() {
	if !m.done {
		m.f.Discard()
	}
	c := &m.a.copies
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.making[m.h] {
		delete(c.making, m.h)
		c.coming -= m.size
	}
}

// copyHalfLife is how long unread halves what a copy is worth.
const copyHalfLife = 7 * 24 * time.Hour

// copyValue is what s is worth for its bytes: the seconds its recipe takes a byte, less as it
// goes unread. 0 if no recipe can be had: it may be of an op registered elsewhere.
func (a *Archive) copyValue(s StoredCopy) float64 {
	rs, err := a.store.Recipes(s.ID)
	if err != nil {
		return 0
	}
	least := math.Inf(1)
	for _, r := range rs {
		if b, ok := a.builtBy(r, ""); ok {
			least = min(least, max(1/b.Rate, b.FirstByte.Seconds()/float64(max(s.Size, 1))))
		}
	}
	if math.IsInf(least, 1) {
		return 0
	}
	return least * math.Exp2(-max(a.now().Sub(s.Read).Hours(), 0)/copyHalfLife.Hours())
}

// over is by how much copies exceed their bounds once size more are written: negative, there
// is room. c.mu is held.
func (c *copies) over(size int64) (int64, error) {
	n := int64(math.MinInt64)
	if max := c.max.Load(); max > 0 { // 0 makes none, and lets go of none
		n = c.bytes + c.coming + size - max
	}
	if minFree := math.Float64frombits(c.minFree.Load()); minFree > 0 {
		free, total, err := c.st.DiskSpace()
		if err != nil {
			return 0, err
		}
		// What is coming may be on the disk in part: counted whole, it errs to leaving room.
		n = max(n, int64(minFree*float64(total))-(free-c.coming-size))
	}
	return n, nil
}

// makeRoom evicts copies worth less than value, the least first, until size bytes fit: none if
// that would not do. Nor does it evict one its object no longer builds without. c.mu is held.
func (a *Archive) makeRoom(size int64, value float64, pins map[Hash]string) error {
	c := &a.copies
	over, err := c.over(size)
	if err != nil || over <= 0 {
		return err
	}
	type cand struct {
		StoredCopy
		value float64
	}
	var cs []cand
	for h, s := range c.m {
		if _, pinned := pins[h]; !pinned {
			if v := a.copyValue(*s); v < value {
				cs = append(cs, cand{*s, v})
			}
		}
	}
	slices.SortFunc(cs, func(x, y cand) int {
		return cmp.Or(cmp.Compare(x.value, y.value), x.Read.Compare(y.Read), strings.Compare(x.ID.String(), y.ID.String()))
	})
	var evict []cand
	left := over
	for _, x := range cs {
		if left <= 0 {
			break
		}
		if ok, err := a.buildsNow(context.Background(), x.ID); err != nil {
			return err
		} else if !ok {
			a.logf("%s: keeping its copy: it does not build without it", x.ID)
			continue
		}
		evict = append(evict, x)
		left -= x.Size
	}
	if left > 0 && size > 0 {
		return fmt.Errorf("%w of %d bytes: %d short", ErrNoRoom, size, left)
	}
	for _, x := range evict {
		if err := c.drop(x.ID); err != nil {
			return err
		}
		a.logf("%s: evicted its copy (%d bytes)", x.ID, x.Size)
	}
	return nil
}

// TrimCopies evicts what copies are past their bounds, as after anything else has filled the
// disk. Ingest and Pack do so as they end.
func (a *Archive) TrimCopies() error {
	c := &a.copies
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.load(a); err != nil || len(c.m) == 0 {
		return err
	}
	pins, err := a.copyPins()
	if err != nil {
		return err
	}
	return a.makeRoom(0, math.Inf(1), pins)
}

// trimCopies is TrimCopies after other work, whose result it does not change.
func (a *Archive) trimCopies() {
	if err := a.TrimCopies(); err != nil {
		a.logf("copies: %v", err)
	}
}

// sweepCopies drops the copies that serve nothing: of objects no longer stored, whose pins go
// too, and of blobs.
func (a *Archive) sweepCopies() error {
	c := &a.copies
	c.mu.Lock()
	err := c.load(a)
	hs := map[Hash]bool{}
	for h := range c.m {
		hs[h] = true
	}
	c.mu.Unlock() // nothing here waits for the store's write lock holding it
	if err != nil {
		return err
	}
	pins, err := a.copyPins()
	if err != nil {
		return err
	}
	for h := range pins {
		hs[h] = true
	}
	for h := range hs {
		blob, err := a.storedBlob(h)
		if err != nil {
			return err
		}
		stored := blob
		if !stored {
			if stored, err = a.Exists(h); err != nil {
				return err
			}
		}
		if why, pinned := pins[h]; pinned && !stored {
			if err := a.store.DeleteNote(copyPinNote, copyPin(h, why)); err != nil {
				return err
			}
		}
		if _, ok := a.copyOf(h); ok && (blob || !stored) {
			if err := a.dropCopy(h); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyPin(h Hash, why string) string { return h.String() + " " + why }

// copyPins are the objects whose copies are pinned, and why.
func (a *Archive) copyPins() (map[Hash]string, error) {
	vs, err := a.store.Note(copyPinNote)
	if err != nil {
		return nil, err
	}
	m := make(map[Hash]string, len(vs))
	for _, v := range vs {
		id, why, _ := strings.Cut(v, " ")
		h, err := ParseHash(id)
		if err != nil {
			return nil, fmt.Errorf("reassemble: %s note %q: %w", copyPinNote, v, err)
		}
		m[h] = why
	}
	return m, nil
}

func (a *Archive) pinCopy(h Hash, why string) error {
	pins, err := a.copyPins()
	if err != nil {
		return err
	}
	if _, ok := pins[h]; ok {
		return nil
	}
	return a.store.AddNote(copyPinNote, []string{copyPin(h, why)})
}

// Copy is a copy the archive has (Archive.Copies), or a pin whose copy is yet to be made.
type Copy struct {
	StoredCopy
	Pinned  bool
	Missing bool // pinned, but there was no room, or it was lost: WarmCopies makes it
	Reason  string
	Value   float64 // seconds a byte it saves, as it is weighed for eviction
}

// Copies lists the copies there are, those worth most first.
func (a *Archive) Copies() ([]Copy, error) {
	c := &a.copies
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.load(a); err != nil {
		return nil, err
	}
	pins, err := a.copyPins()
	if err != nil {
		return nil, err
	}
	var out []Copy
	for h, s := range c.m {
		x := Copy{StoredCopy: *s, Value: a.copyValue(*s)}
		if x.Reason, x.Pinned = pins[h]; !x.Pinned {
			if _, x.Reason, err = a.retentionOf(h, ""); err != nil {
				return nil, err
			}
		}
		out = append(out, x)
	}
	for h, why := range pins {
		if c.m[h] == nil {
			n, err := a.Size(h)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return nil, err
			}
			out = append(out, Copy{StoredCopy: StoredCopy{ID: h, Size: n}, Pinned: true, Missing: true, Reason: why})
		}
	}
	slices.SortFunc(out, func(x, y Copy) int {
		if x.Pinned != y.Pinned {
			if x.Pinned {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(y.Value, x.Value), strings.Compare(x.ID.String(), y.ID.String()))
	})
	return out, nil
}

// slowParts are the objects a read of h builds that a retainer wants kept, and those pinned:
// not h for being built from them.
func (a *Archive) slowParts(ctx context.Context, h Hash) ([]*node, error) {
	n, err := a.plannerFor(ctx).plan(h)
	if err != nil {
		return nil, err
	}
	pins, err := a.copyPins()
	if err != nil {
		return nil, err
	}
	var out []*node
	seen := map[Hash]bool{}
	var walk func(n *node)
	walk = func(n *node) {
		if n == nil || seen[n.hash] {
			return
		}
		seen[n.hash] = true
		if n.recipe == nil || n.provisional { // its bytes are at hand
			return
		}
		_, pinned := pins[n.hash]
		if want, _ := a.retention(n.recipe, ""); want != RetainDrop || pinned {
			out = append(out, n)
		}
		for _, in := range n.inputs {
			walk(in)
		}
	}
	walk(n)
	return out, nil
}

// WarmCopies makes the copies a read of each of hs would want and does not have, building them,
// and returns how many it made and their bytes. Without room for one, it returns ErrNoRoom.
func (a *Archive) WarmCopies(ctx context.Context, hs ...Hash) (made int, bytes int64, err error) {
	ctx, t := a.countTask(ctx, "warm", "copies", "bytes", 0)
	defer t.End()
	for _, h := range hs {
		release, err := a.pinRead(h)
		if err != nil {
			return made, bytes, err
		}
		parts, err := a.slowParts(ctx, h)
		for _, n := range parts {
			if err != nil {
				break
			}
			var ok bool
			if ok, err = a.warm(ctx, n, t); ok {
				made++
				bytes += n.size
			}
		}
		release()
		if err != nil {
			return made, bytes, err
		}
	}
	return made, bytes, nil
}

func (a *Archive) warm(ctx context.Context, n *node, t *Task) (bool, error) {
	if a.copies.max.Load() == 0 {
		return false, fmt.Errorf("%w: none are to be kept", ErrNoRoom)
	}
	if want, why := a.retention(n.recipe, ""); want == RetainPin {
		if err := a.pinCopy(n.hash, why); err != nil {
			return false, err
		}
	}
	m, err := a.makeCopy(n.hash, n.size)
	if m == nil {
		return false, err
	}
	defer m.abandon()
	if _, err := a.execPlanned(ctx, n, &taskWriter{w: m, t: t}, digestNone); err != nil {
		return false, err
	}
	return true, m.finish()
}

// PinCopies pins, for why, copies of the parts of each of hs that are slow to build, and makes
// those there are not; with whole, of the object itself. It returns how many it pinned.
func (a *Archive) PinCopies(ctx context.Context, whole bool, why string, hs ...Hash) (int, error) {
	pinned := 0
	for _, h := range hs {
		ids := []Hash{h}
		if !whole {
			ids = nil
			parts, err := a.slowParts(ctx, h)
			if err != nil {
				return pinned, err
			}
			for _, n := range parts {
				ids = append(ids, n.hash)
			}
		}
		for _, id := range ids {
			if err := a.pinCopy(id, why); err != nil {
				return pinned, err
			}
			pinned++
		}
	}
	_, _, err := a.WarmCopies(ctx, hs...)
	return pinned, err
}

// UnpinCopies lets the copies of hs, and of their parts, be evicted, and returns how many were
// pinned.
func (a *Archive) UnpinCopies(ctx context.Context, hs ...Hash) (int, error) {
	n := 0
	for _, h := range hs {
		parts, err := a.slowParts(ctx, h)
		if err != nil {
			return n, err
		}
		pins, err := a.copyPins()
		if err != nil {
			return n, err
		}
		ids := setOf(h)
		for _, p := range parts {
			ids[p.hash] = true
		}
		for id := range ids {
			if why, ok := pins[id]; ok {
				if err := a.store.DeleteNote(copyPinNote, copyPin(id, why)); err != nil {
					return n, err
				}
				n++
			}
		}
	}
	return n, nil
}

// copying has what a caller's read builds of n written to a copy too, if a retainer wants one
// and there is room: end is called with the build's error. A copy that fails is given up, not
// the read.
func (a *Archive) copying(ctx context.Context, n *node, w io.Writer) (_ io.Writer, end func(error)) {
	none := func(error) {}
	if n.recipe == nil || n.provisional || !isReading(ctx) || !a.keepsCopies() {
		return w, none
	}
	if want, _ := a.retention(n.recipe, ""); want == RetainDrop {
		return w, none
	}
	// Not pinned here, whatever it wants: a read is not to wait for the store's write lock.
	m, err := a.makeCopy(n.hash, n.size)
	if m == nil {
		if err != nil {
			a.logf("%s: %v", n.hash, err)
		}
		return w, none
	}
	t := &copyTee{w: w, m: m}
	return t, func(err error) {
		defer m.abandon()
		if err == nil && t.err == nil && m.n == m.size {
			t.err = m.finish()
		}
		if t.err != nil {
			a.logf("%s: no copy kept: %v", n.hash, t.err)
		}
	}
}

type copyTee struct {
	w   io.Writer
	m   *copyMaker
	err error // the copy's
}

func (t *copyTee) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if t.err == nil && n > 0 {
		_, t.err = t.m.Write(p[:n])
	}
	return n, err
}

// checkCopies hashes the copies n's plan reads, after a read of it went wrong, and drops those
// that are not their objects. It reports whether there were any, or another archive has found
// some: read again, n builds without.
func (a *Archive) checkCopies(ctx context.Context, n *node) bool {
	if n == nil || ctx.Err() != nil || !isReading(ctx) {
		return false
	}
	bad := false
	seen := map[*node]bool{}
	var walk func(n *node)
	walk = func(n *node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		if n.copy {
			if err := a.checkCopy(ctx, n); err != nil && ctx.Err() == nil {
				a.logf("%s: dropping its copy: %v", n.hash, err)
				if err := a.dropCopy(n.hash); err != nil {
					a.logf("copies: %v", err)
				}
				bad = true
			}
		}
		for _, in := range n.inputs {
			walk(in)
		}
		if n.lazy != nil {
			n.lazy.mu.Lock()
			var kids []*node
			for _, k := range n.lazy.kids {
				kids = append(kids, k)
			}
			n.lazy.mu.Unlock()
			for _, k := range kids {
				walk(k)
			}
		}
	}
	walk(n)
	c := &a.copies
	if bad {
		c.spoiled.Add(1)
	}
	// By any archive of the store: one may have dropped the copy that ranges kept here were made of.
	if n := c.spoiled.Load(); c.cleared.Swap(n) != n {
		a.cache.clear()
		return true
	}
	return bad
}

func (a *Archive) checkCopy(ctx context.Context, n *node) error {
	b, err := a.openCopy(n.hash, n.size)
	if err != nil {
		return err
	}
	defer b.Close()
	dg := a.newDigester(-1)
	if _, err := io.Copy(dg, &ctxReader{ctx, io.NewSectionReader(b, 0, n.size)}); err != nil {
		return err
	}
	return built(n, dg.Sum())
}

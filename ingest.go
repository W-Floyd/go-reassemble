package reassemble

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"runtime/pprof"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// headSize is how much of an object analyzers' Sniff sees: enough for tar's magic at 257
// and most other formats' headers.
const headSize = 64 << 10

// Ingest stores r and decomposes it with the registry's analyzers, recursively. A recipe is
// stored only after it has been built and its output matched the original's identity hash, or
// proven from the bytes it was made from: a container read once through a Streamer, a
// Layout op's recipe of children read from the original, an Invertible op's of its own
// inverse (prove.go). WithRebuildAll builds them all instead. The original's bytes are then
// dropped, unless WithKeepBlobs; with no verified recipe they are stored as a blob.
//
// Children are stored as they are found, so a proposal that then fails verification leaves
// them behind, unreferenced, until a GC.
//
// r must not change while it is read. One read in place that has a Stat, as an *os.File, is
// checked for it, by size and modification time, and Ingest fails; of any other, what is
// stored may not build.
//
// Ingest reads r once for its identity hash: aliases are computed by Aliases or AliasesFrom,
// or WithIngestAliases on cores ingest leaves idle as it stores each object. At EffortStore,
// and but for those aliases, that comes first and is in order from start to end; one read in place
// is then read once more, likewise, to be stored. At any other effort any of r may be read at any
// time, its end first.
func (a *Archive) Ingest(ctx context.Context, r io.Reader, hint Hint) (Digests, error) {
	d, wait, err := a.IngestDeferred(ctx, r, hint)
	if werr := wait(); err == nil {
		err = werr
	}
	return d, err
}

// checkpointEvery is how often a long batch (an ingest, a rescan's group) commits what it
// has stored so far: stopped, it keeps that, and run again finds it stored; and between
// commits the store's write lock is free for other processes' writes.
var checkpointEvery = time.Second

// A batch another writer waits for (Yielder) commits, letting it in, once it has not written
// for yieldAfter, or has had the lock for yieldWithin. Left to checkpointEvery, one slow object
// that writes takes nearly all the time of every other batch; let in for less, a batch that
// writes one row after another waits for all the others, and commits, at each. Where a commit
// takes longer than yieldWithin a batch has the lock for as long as its last took, and
// yieldAfter grows alike: or commits would be most of what is done.
const (
	yieldAfter  = time.Millisecond
	yieldWithin = 10 * time.Millisecond
)

// yield waits until y's batch, whose last commit took commit, should commit for another writer.
func yield(y Yielder, commit time.Duration, done <-chan struct{}) {
	within := max(yieldWithin, min(commit, checkpointEvery))
	after := max(yieldAfter, within/10)
	for {
		held, idle := y.Turn()
		wait := min(within-held, after-idle)
		if held == 0 || wait <= 0 {
			return
		}
		select {
		case <-done:
			return
		case <-time.After(wait):
		}
	}
}

// checkpoints commits the open batch every checkpointEvery until stop, which returns the
// first failure; failed, if not nil, is told of it at once.
func (a *Archive) checkpoints(failed func(error)) (stop func() error) {
	c, ok := a.store.(Checkpointer)
	if !ok {
		return func() error { return nil }
	}
	done := make(chan struct{})
	errc := make(chan error, 1)
	var wanted <-chan struct{}
	y, ok := a.store.(Yielder)
	if ok {
		wanted = y.Wanted()
	}
	go func() {
		t := time.NewTicker(checkpointEvery)
		defer t.Stop()
		var took time.Duration // the last commit
		for {
			select {
			case <-done:
				errc <- nil
				return
			case <-wanted:
				yield(y, took, done)
			case <-t.C:
			}
			var cl []func()
			if a.work != nil {
				cl = a.work.takeClaims() // before the commit: their writes are in it
			}
			unlock := a.lockFrees()
			began := time.Now()
			err := c.Checkpoint()
			took = time.Since(began)
			unlock()
			releaseClaims(cl)
			if err != nil {
				if failed != nil {
					failed(err)
				}
				errc <- err
				return
			}
		}
	}()
	return func() error {
		close(done)
		return <-errc
	}
}

// IngestDeferred is Ingest whose alias work (WithIngestAliases) may outlast it: it returns
// once r is stored, and wait finishes the aliases. r must stay readable until wait returns.
// Between them the next ingest runs, so one object's slowest alias hash (a large file's
// SHA-256, one core's work) overlaps the next one's read rather than holding it up.
func (a *Archive) IngestDeferred(ctx context.Context, r io.Reader, hint Hint) (d Digests, wait func() error, err error) {
	defer a.writing()()
	defer a.trimCopies()
	actx, cancel := context.WithCancel(ctx)
	var pool *idlePool
	var src *source
	err = a.batch(func(a *Archive) error {
		var err error
		if pool, err = a.startIdle(actx, hint.Path, a.idleTakes()); err != nil {
			return err
		}
		s := a.newSession(a.analyzers())
		s.idle, s.retries = pool, true
		defer a.letSpansGo(s, nil)
		ictx := ctx
		if sec, ok := inPlace(r); ok {
			s.changed = watch(r)
			r = sec // inPlace leaves r at its end
			if s.top, ictx = a.startStream(ctx, "ingest", hint.Path, sec.Size(), &s.stored); s.top != nil {
				defer s.top.stop()
				r = io.NewSectionReader(progressAt{sec, s.top}, 0, sec.Size())
				s.topRaw = sec
			}
			if err := pool.early(sec, s.top); err != nil {
				return err
			}
		}
		if TaskOf(ictx) == nil { // a pipe, or too small to report: a task all the same, for the tree
			var t *Task
			ictx, t = a.withTask(ctx, "ingest", hint.Path, 0)
			defer t.End()
		}
		stop := a.checkpoints(nil)
		d, src, err = a.ingest(ictx, r, hint, 0, s, nil)
		if cerr := stop(); err == nil {
			err = cerr
		}
		if err == nil {
			err = a.retry(ctx, s)
		}
		return err
	})
	if pool != nil {
		pool.ownWorkEnded()
		a.gateIngestEnded()
	}
	failed := err != nil
	return d, func() error {
		defer cancel()
		switch {
		case failed:
			cancel()
			pool.finish(nil, nil)
		case src != nil: // in place, or spooled: either lasts until finish
			pool.finish(&d, src)
		default:
			pool.finish(&d, nil)
		}
		if src != nil {
			src.Discard()
		}
		return nil
	}, err
}

// retry tries again what this ingest could not settle as it went. What it met stored as a
// file, now a member of some kind, is tried as that: the same bytes may be a file in one
// place and a compressed stream in another, met in either order. What it left opaque is tried
// once anything was remembered during it (Emitter.Remember): members are ingested
// concurrently, so the one that holds a key may finish after the one it opens. Analyzers are
// refreshed, so only a Refresher whose fingerprint moved retries anything; it repeats while
// each round still remembers more.
func (a *Archive) retry(ctx context.Context, s *session) error {
	for range 8 {
		s.mu.Lock()
		todo := s.untried
		s.untried = nil
		if n := a.notes.Load(); n != s.notes {
			s.notes = n
			todo = append(todo, s.opaque...)
			s.opaque = nil
		}
		s.mu.Unlock()
		if len(todo) == 0 {
			return nil
		}
		ans := a.analyzers()
		for _, o := range todo {
			if err := a.retryObject(ctx, s, ans, o); err != nil {
				return err
			}
		}
	}
	return nil
}

// openSpans analyzes the spans s left for joinSpans that it did not join, so that a rescan leaves
// none for the next. What else s left untried, a rescan plans for.
func (a *Archive) openSpans(ctx context.Context, s *session) error {
	for range 8 {
		s.mu.Lock()
		todo := s.untried
		s.untried = nil
		s.mu.Unlock()
		todo = slices.DeleteFunc(todo, func(o opaqueObject) bool { return o.span == 0 })
		if len(todo) == 0 {
			return nil
		}
		for _, o := range todo {
			if err := a.retryObject(ctx, s, s.analyzers, o); err != nil {
				return err
			}
		}
	}
	return nil
}

// retryObject does not claim o, as a rescan would: waiting for one at work on it, this batch
// open, could be for good. Both do the work then, for the same recipe.
func (a *Archive) retryObject(ctx context.Context, s *session, ans analyzers, o opaqueObject) error {
	if open, err := a.isOpaque(o.h); err != nil || !open { // opened meanwhile
		return err
	}
	if o.span > 0 {
		s.idle.add(Digests{o.h, o.span}, nil, nil)
	}
	tried, err := a.store.Tried(o.h, o.hint.Kind)
	if err != nil {
		return err
	}
	if !ans.open(tried, o.hint.Kind) {
		s.mu.Lock()
		s.opaque = append(s.opaque, o) // nothing new to try yet; a later round may
		s.mu.Unlock()
		return nil
	}
	sub := a.newSession(ans)
	sub.idle, sub.barred = s.idle, setOf(o.h)
	sub.retries, sub.joined = s.retries, s.joined
	defer a.letSpansGo(sub, nil)
	ok, err := a.rescanBlob(ctx, o.h, o.hint, sub, nil)
	if errors.Is(err, ErrNotFound) {
		if open, oerr := a.isOpaque(o.h); oerr == nil && !open { // its blob deleted by a rescan
			return nil
		}
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.opaque = append(s.opaque, sub.opaque...)
	s.untried = append(s.untried, sub.untried...)
	if !ok {
		s.opaque = append(s.opaque, o)
	}
	s.mu.Unlock()
	if !ok || a.keepBlobs {
		return nil
	}
	a.logf("%s %s: opened on a second try", o.h, o.hint.Path)
	return a.freeOpened(ctx, o.h, o.hint.Path, nil)
}

// freeOpened deletes h's blob, now that it has a recipe, unless something it is built from
// needs it, or windows of it do (windowsNeed). freed, if set, is told whether it did.
func (a *Archive) freeOpened(ctx context.Context, h Hash, path string, freed *bool) error {
	if kept, err := a.keepWindowed(ctx, h); err != nil || kept {
		return err
	}
	b := a.openToRetain(h, path)
	if b != nil {
		defer b.Close()
	}
	ok, err := a.free(ctx, h, deletion{blob: true, why: ReasonDecomposed})
	if err == nil && !ok {
		a.logf("%s: decomposed, but keeping the blob: it does not build without it", h)
	}
	if err == nil && ok {
		if n, serr := a.Size(h); serr == nil {
			a.observe(Freed{ID: h, Size: n})
		}
	}
	if err == nil && ok && b != nil {
		err = a.retain(ctx, h, b.Size(), path, b)
	}
	if freed != nil {
		*freed = ok
	}
	return err
}

// isOpaque reports whether h is stored as its bytes alone.
func (a *Archive) isOpaque(h Hash) (bool, error) {
	if _, err := a.store.BlobSize(h); err != nil {
		if errors.Is(err, ErrNotFound) {
			err = nil
		}
		return false, err
	}
	rs, err := a.store.Recipes(h)
	return err == nil && len(rs) == 0, err
}

// onlyTriedAsFile reports whether h, stored as its bytes alone, was analyzed as a file, and
// under kind not at all.
func (a *Archive) onlyTriedAsFile(h Hash, kind string) (bool, error) {
	if tried, err := a.store.Tried(h, ""); err != nil || len(tried) == 0 {
		return false, err
	}
	if tried, err := a.store.Tried(h, kind); err != nil || len(tried) > 0 {
		return false, err
	}
	return a.isOpaque(h)
}

// recordStored is record of an object that was stored already, at depth, below anc. One
// analyzed as a file and now met as a member of some kind is left for retry to try as that;
// one never analyzed is a rescan's.
func (a *Archive) recordStored(s *session, hint Hint, d Digests, depth int, anc *ancestors) error {
	if hint.Kind != "" && !hint.Data && depth < a.maxDepth {
		untried, err := a.onlyTriedAsFile(d.ID, hint.Kind)
		if err != nil {
			return err
		}
		if untried && s.open(nil, hint.Kind) && !anc.has(d) {
			s.leaveUntried(opaqueObject{h: d.ID, hint: hint})
		}
	}
	return a.record(s, hint, d.ID)
}

// session is one top-level ingest's state, shared by the goroutines ingesting its children.
type session struct {
	analyzers               // read only
	notes     int64         // Archive.notes when it began, or last retried what it left opaque
	barred    map[Hash]bool // the stored object it decomposes, whose blob is to go
	checked   sessionBuilds

	mu      sync.Mutex
	opaque  []opaqueObject    // what analysis left as blobs, for retry
	untried []opaqueObject    // blobs tried only as files, met under a kind, for retry
	noted   map[triedKey]bool // those that have been in untried

	idle *idlePool // nil without WithIngestAliases

	spans   map[Hash]heldSpan // guarded by mu
	retries bool              // untried is, or its spans (openSpans), once all is read
	joined  func(Hash)        // told of each file joinSpans makes; may be nil

	changed func() error // an error once the file read in place has changed; may be nil

	top    *streamProgress // the top object's, if its size is known
	topRaw io.ReaderAt     // its bytes, read without counting as progress
	stored atomic.Int64    // objects recorded
}

type opaqueObject struct {
	h    Hash
	hint Hint
	span int64 // its size, if a span left for joinSpans
}

// errChanged is returned by an ingest whose file changed while it was read.
var errChanged = errors.New("changed during ingest")

// watch returns what reports whether r's file has been written since, or nil if r has no
// Stat. A recipe is made from other reads of the file than its hash was, so none is stored
// after one: it could be of bytes that are not the hash's.
func watch(r io.Reader) func() error {
	var in any = r
	for {
		sec, ok := in.(*io.SectionReader)
		if !ok {
			break
		}
		in, _, _ = sec.Outer()
	}
	f, ok := in.(interface{ Stat() (fs.FileInfo, error) })
	if !ok {
		return nil
	}
	was, err := f.Stat()
	return func() error {
		if err != nil {
			return err
		}
		now, err := f.Stat()
		if err != nil {
			return err
		}
		if now.Size() != was.Size() || !now.ModTime().Equal(was.ModTime()) {
			return fmt.Errorf("reassemble: %s: %w", now.Name(), errChanged)
		}
		return nil
	}
}

// unchanged is changed, if there is a file to have done so.
func (s *session) unchanged() error {
	if s == nil || s.changed == nil {
		return nil
	}
	return s.changed()
}

func (a *Archive) newSession(an analyzers) *session {
	return &session{analyzers: an, notes: a.notes.Load()}
}

func (s *session) leaveUntried(o opaqueObject) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := triedKey{o.h, o.hint.Kind}
	if s.noted[k] {
		return
	}
	if s.noted == nil {
		s.noted = map[triedKey]bool{}
	}
	s.noted[k] = true
	s.untried = append(s.untried, o)
}

// ancestors are the objects being decomposed above one: an object nested in itself is
// stored whole. Siblings are ingested at once, so this is per chain, not per session.
type ancestors struct {
	h       Hash
	size    int64
	pending *pendingDigest // h, not yet known
	up      *ancestors
	src     *source // h's bytes, if read in this ingest: what its children are read in place from
	parts   bool    // h is read from what is stored of its parts (partsObject)
	span    bool    // what is read from it is its span of a file it is a part of (joinSpans)
}

// inParts reports whether what is read in place from c is read from stored parts of an object:
// held, it could be read to build one of them, which its own reading waits for.
func (c *ancestors) inParts() bool {
	for ; c != nil && (c.src == nil || c.src.tmp == nil); c = c.up {
		if c.parts {
			return true
		}
	}
	return false
}

// has reports whether d is one of them. A pending one is waited for only if its size is d's.
func (c *ancestors) has(d Digests) bool {
	for ; c != nil; c = c.up {
		h := c.h
		if c.pending != nil {
			if c.size != d.Size {
				continue
			}
			pd, _ := c.pending.get()
			h = pd.ID
		}
		if h == d.ID {
			return true
		}
	}
	return false
}

// analyzers are the registry's, with their keys: a Fingerprinter's can be costly, so they
// are found once per ingest or rescan.
type analyzers struct {
	list []Analyzer
	keys []string
	asks []string            // a Consulter's, the hash of the set it consults
	sets map[string][]string // those the store lists, by hash
}

// add adds from's analyzer i.
func (ans *analyzers) add(from analyzers, i int) {
	ans.list = append(ans.list, from.list[i])
	ans.keys = append(ans.keys, from.keys[i])
	ans.asks = append(ans.asks, from.asks[i])
	ans.sets = from.sets
}

// key is analyzer i's tried key for an object of kind.
func (ans analyzers) key(i int, kind string) string {
	k := ans.plainKey(i, kind)
	if c, ok := ans.list[i].(Consulter); ok && c.Consults(kind) {
		k += consultedSep + ans.asks[i]
	}
	return k
}

// plainKey is key without the set a Consulter consults.
func (ans analyzers) plainKey(i int, kind string) string {
	if f, ok := ans.list[i].(KindFingerprinter); ok {
		if fp := f.KindFingerprint(kind); fp != "" {
			return ans.keys[i] + "#" + fp
		}
	}
	return ans.keys[i]
}

// open reports whether an analyzer has not tried an object of kind, given what tried it.
func (ans analyzers) open(tried []string, kind string) bool {
	for i := range ans.list {
		if !slices.Contains(tried, ans.key(i, kind)) {
			return true
		}
	}
	return false
}

// analyzers are those a.effort runs: an analyzer left out is not recorded as tried, so a
// rescan at greater effort tries it.
func (a *Archive) analyzers() analyzers {
	a.migrated.Do(a.migrateFingerprints)
	var out analyzers
	var asked [][]string
	for _, an := range a.reg.Analyzers() {
		if a.effort == EffortStore || a.effort == EffortExpose && RoleOf(an) != Expose {
			continue
		}
		if r, ok := an.(Refresher); ok {
			an = r.Refresh(a.store)
		}
		out.list = append(out.list, an)
		out.keys = append(out.keys, analyzerKey(an))
		ask := ""
		if c, ok := an.(Consulter); ok {
			keys := SniffKeys(c.Consulted())
			ask, asked = consultedHash(keys), append(asked, keys)
		}
		out.asks = append(out.asks, ask)
	}
	if len(asked) == 0 {
		return out
	}
	// Unlisted, a set is unknown to later runs, which then re-try in full.
	err := a.noteConsulted(asked)
	if err == nil {
		out.sets, err = a.consultedSets()
	}
	if err != nil {
		a.logf("listing the analyzers consulted: %v", err)
	}
	return out
}

// fingerprintsMigrated marks, in the store's notes, a store whose tried records
// migrateFingerprints has rewritten.
const fingerprintsMigrated = "reassemble.migrated"

// migrateFingerprints rewrites, once per store, what Consulters are recorded as having tried
// under a former fingerprint. A failure is logged and the migration tried again by the next
// process: until then those objects are only re-tried.
func (a *Archive) migrateFingerprints() {
	const name = "consulted"
	done, err := a.root.Note(fingerprintsMigrated)
	if err != nil || slices.Contains(done, name) {
		return
	}
	n, err := a.migrateConsulted()
	if err == nil {
		err = a.root.AddNote(fingerprintsMigrated, []string{name})
	}
	if err != nil {
		a.logf("migrating fingerprints: %v", err)
	} else if n > 0 {
		a.logf("%d tried records now name the analyzers consulted", n)
	}
}

func (a *Archive) record(s *session, hint Hint, h Hash) error {
	s.stored.Add(1)
	return a.recordPath(hint, h)
}

// ingest returns r's bytes, for the caller to discard, unless they became a blob.
func (a *Archive) ingest(ctx context.Context, r io.Reader, hint Hint, depth int, s *session, anc *ancestors) (Digests, *source, error) {
	if depth == 0 {
		d, src, err := a.ingestOnce(ctx, r, hint, depth, s, anc)
		if err == nil {
			partialOf(ctx).finish(d)
		}
		return d, src, err
	}
	ctx, end := partialChild(ctx, hint.Path, 0) // ingestOnce says its size
	d, src, err := a.ingestOnce(ctx, r, hint, depth, s, anc)
	end(d, err)
	return d, src, err
}

// lasting returns where alias workers can read src, a decomposed object, after the ingest
// is done with it, so as not to build it again (a deflate stream by preflate): src itself, if
// it is a scratch copy, or read in place from parents back to one, or to the top object read
// in place, which lasts the ingest. The scratch copy is returned too, for the workers to pin.
func (a *Archive) lasting(src *source, anc *ancestors) (io.ReaderAt, *source) {
	if src.tmp != nil {
		return src, src
	}
	for c := anc; c != nil && c.src != nil; c = c.up {
		if c.src.tmp != nil {
			return src, c.src
		}
		if c.up == nil {
			return src, nil
		}
	}
	return nil, nil
}

// ingestSource is ingest of src once it is named d. It owns src, and returns it as ingest
// does.
func (a *Archive) ingestSource(ctx context.Context, src *source, d Digests, hint Hint, depth int, s *session, anc *ancestors) (_ Digests, kept *source, _ error) {
	defer func() {
		if kept == nil {
			src.Discard()
		}
	}()
	if _, err := a.pin(d.ID); err != nil { // before Exists: see pin
		return d, nil, err
	}
	ok, err := a.Exists(d.ID)
	if err == nil && ok {
		var circular bool
		if circular, err = a.builtThrough(d.ID, anc); err == nil && circular {
			return a.adoptSource(src, d, hint, depth, s)
		}
		if err == nil {
			ok, err = s.builds(ctx, a, d.ID)
		}
		if err == nil && !ok {
			if len(s.barred) > 0 { // it may build from the object being decomposed, some way round
				if circular, err = a.buildsNow(ctx, d.ID); err != nil {
					return d, nil, err
				} else if circular {
					return a.adoptSource(src, d, hint, depth, s)
				}
			}
			a.logf("%s %s: stored, but does not build: ingested again", d.ID, hint.Path)
		}
	}
	if err != nil || ok {
		if err == nil {
			a.observe(Stored{ID: d.ID, Size: d.Size, Path: hint.Path, Existing: true})
		}
		if err == nil && !hint.Synthetic {
			var was bool
			if was, err = a.foundReal(d.ID); was && depth > 0 { // Ingest takes the top object's last
				s.idle.add(d, nil, nil)
			}
		}
		if err == nil && anc != nil && anc.span {
			err = a.holdSpan(src, d, s, anc)
		}
		if err == nil {
			err = a.recordStored(s, hint, d, depth, anc)
		}
		return d, src, err
	}
	// An object nested in itself, or nested too deep, is stored as it is.
	if anc.has(d) || depth >= a.maxDepth {
		return a.adoptSource(src, d, hint, depth, s)
	}
	if hint.Data { // and left so by rescan
		if err := a.store.AddTried(d.ID, hint.Kind, []string{TriedRaw}); err != nil {
			return d, nil, err
		}
		return a.adoptSource(src, d, hint, depth, s)
	}
	if anc != nil && anc.span {
		return a.storeSpan(src, d, hint, s)
	}
	obj := &fileObject{src: src, d: d, hint: hint}
	ok, err = a.decompose(ctx, obj, depth, s, &ancestors{h: d.ID, size: d.Size, up: anc, src: src})
	if err != nil {
		return Digests{}, nil, err
	}
	return a.decomposed(ctx, obj, ok, src, d, hint, depth, s, anc)
}

// builtThrough reports whether h, stored without its bytes, is built only from an object
// being decomposed above it, as a view decoded from that object is: the recipe the object
// gets would need itself, so h's bytes, here, are kept.
func (a *Archive) builtThrough(h Hash, anc *ancestors) (bool, error) {
	if anc == nil {
		return false, nil
	}
	if _, err := a.store.BlobSize(h); !errors.Is(err, ErrNotFound) {
		return false, err
	}
	rs, err := a.store.Recipes(h)
	if err != nil || len(rs) == 0 {
		return false, err
	}
	for _, r := range rs {
		if !slices.ContainsFunc(r.Inputs, func(in InputSpec) bool { return in.Ref != nil && anc.has(Digests{ID: in.Ref.ID, Size: in.Ref.Size}) }) {
			return false, nil
		}
	}
	return true, nil
}

// ingestPending is ingestSource for a top object whose head is not stored, so probably new:
// it is decomposed while pd hashes it, not after, and the rest waits for the hash. Were it
// stored after all (stored before heads were recorded), what this stores again changes
// nothing.
func (a *Archive) ingestPending(ctx context.Context, src *source, pd *pendingDigest, hint Hint, s *session, anc *ancestors) (_ Digests, kept *source, _ error) {
	defer func() {
		if kept == nil {
			src.Discard()
		}
	}()
	obj := &fileObject{src: src, d: Digests{Size: src.size}, pending: pd, hint: hint}
	ok, err := a.decompose(ctx, obj, 0, s, &ancestors{size: src.size, pending: pd, up: anc, src: src})
	d, herr := pd.get()
	if err == nil {
		err = herr
	}
	if err != nil {
		return Digests{}, nil, err
	}
	obj.d, obj.pending = d, nil
	return a.decomposed(ctx, obj, ok, src, d, hint, 0, s, anc)
}

// decomposed records obj, of src's bytes, decomposed if ok, or else stored as it is.
// Deltas are pack's, a pass of its own: at ingest they would contend with ingest's own work.
func (a *Archive) decomposed(ctx context.Context, obj *fileObject, ok bool, src *source, d Digests, hint Hint, depth int, s *session, anc *ancestors) (Digests, *source, error) {
	if ok && obj.provisional != nil {
		return a.holdSource(src, d, obj.provisional, hint, depth, s)
	}
	if !ok {
		s.mu.Lock()
		s.opaque = append(s.opaque, opaqueObject{h: d.ID, hint: hint})
		s.mu.Unlock()
	}
	if ok && !a.keepBlobs {
		var err error
		if ok, err = s.builds(ctx, a, d.ID); err != nil {
			return d, nil, err
		} else if !ok {
			a.logf("%s %s: decomposed, but keeping its bytes: it does not build without them", d.ID, hint.Path)
		}
	}
	if !ok || a.keepBlobs {
		return a.adoptSource(src, d, hint, depth, s)
	}
	if err := a.recordHead(src, d); err != nil {
		return d, nil, err
	}
	if err := a.retain(ctx, d.ID, d.Size, hint.Path, src); err != nil {
		return d, nil, err
	}
	if hint.Synthetic {
		if err := a.markSynthetic(d.ID); err != nil {
			return d, nil, err
		}
	} else if depth > 0 && s.idle != nil {
		known, pin := a.lasting(src, anc)
		s.idle.add(d, known, pin)
	}
	return d, src, a.record(s, hint, d.ID)
}

// adoptSource stores src, d's bytes, as a blob, and records it.
func (a *Archive) adoptSource(src *source, d Digests, hint Hint, depth int, s *session) (Digests, *source, error) {
	if err := a.storeBytes(src, d); err != nil {
		return d, nil, err
	}
	a.observe(Stored{ID: d.ID, Size: d.Size, Path: hint.Path})
	return a.recordSource(d, hint, depth, s)
}

// storeBytes stores src, d's bytes, as a blob.
func (a *Archive) storeBytes(src *source, d Digests) error {
	if err := a.adopt(src, d); err != nil {
		return err
	}
	return a.recordHead(src, d)
}

// recordSource records d, stored as a blob.
func (a *Archive) recordSource(d Digests, hint Hint, depth int, s *session) (Digests, *source, error) {
	if hint.Synthetic {
		if err := a.markSynthetic(d.ID); err != nil {
			return d, nil, err
		}
	} else if depth > 0 { // Ingest takes the top object's last
		s.idle.add(d, nil, nil)
	}
	return d, nil, a.record(s, hint, d.ID)
}

// decompose tries the analyzers on obj in turn, and stores the first recipe that verifies.
// Analyzers recorded as having left obj opaque under its hint's kind are skipped; if none
// decomposes it, the rest are recorded too.
// anc are obj and the objects above it.
func (a *Archive) decompose(ctx context.Context, obj Object, depth int, s *session, anc *ancestors) (bool, error) {
	size, hint := obj.Size(), obj.Hint()
	var tried []string
	if !pendingObject(obj) { // a pending one is new: nothing tried
		var err error
		if tried, err = a.store.Tried(obj.Digests().ID, hint.Kind); err != nil {
			return false, err
		}
	}
	if po, ok := obj.(*partsObject); ok {
		tried = slices.DeleteFunc(slices.Clone(tried), func(k string) bool { return k == po.again })
	}
	// Read only for an analyzer that sniffs bytes: a rescan builds what it reads.
	var head []byte
	sniffsBytes := false
	for i, an := range s.list {
		_, hintOnly := an.(HintOnly)
		sniffsBytes = sniffsBytes || !hintOnly && !slices.Contains(tried, s.key(i, hint.Kind))
	}
	if sniffsBytes {
		head = make([]byte, min(size, headSize))
		if _, err := obj.ReadAt(head, 0); err != nil && err != io.EOF {
			return false, err
		}
	}
	em := &emitter{a: a, depth: depth + 1, s: s, anc: anc}
	defer em.release()
	type rejection struct {
		an  Analyzer
		err error
	}
	var held []rejection // while obj's hash is pending, reported once it is known
	reject := func(an Analyzer, err error) {
		d := obj.Digests()
		retry := notVerdict(err)
		if retry {
			a.logf("%s %s: %s cut short, to be tried again: %v", d.ID, hint.Path, an.ID(), err)
		} else {
			a.logf("%s %s: %s rejected: %v", d.ID, hint.Path, an.ID(), err)
		}
		a.observe(Rejected{Analyzer: an.ID().String(), ID: d.ID, Path: hint.Path, Err: err, Retry: retry})
	}
	defer func() {
		for _, r := range held {
			reject(r.an, r.err)
		}
	}()
	var keys []string
	for i, an := range s.list {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		key := s.key(i, hint.Kind)
		if slices.Contains(tried, key) {
			continue
		}
		var narrowed bool
		an, narrowed = s.since(i, hint.Kind, tried)
		if !an.Sniff(head, size, hint) {
			keys = append(keys, key)
			continue
		}
		actx, at := a.withTask(ctx, "analyze", an.ID().String(), size)
		rf, _ := obj.(readFailures)
		var failed int64
		if rf != nil {
			failed = rf.readFailures()
		}
		em.span = s.retries && depth > 0 && overlaysPart(an, hint.Path)
		rec, err := a.propose(actx, an, obj, em)
		at.End()
		if err := s.unchanged(); err != nil {
			return false, err
		}
		// Its reads of the object failing, it said nothing of the object, however it put it.
		if err != nil && rf != nil && rf.readFailures() > failed {
			err = &unreadError{err}
		}
		if err == nil || !notVerdict(err) {
			keys = append(keys, key)
		}
		end := viewsWhole
		if err != nil {
			end = viewsFailed
		} else if narrowed {
			end = viewsAdded
		}
		viewer, _ := an.(Viewer)
		if rec == nil || viewer == nil { // else once it has given the rest
			if err := em.recordViews(an, end); err != nil {
				return false, err
			}
		}
		if err != nil {
			if pendingObject(obj) {
				held = append(held, rejection{an, err})
			} else {
				reject(an, err)
			}
			partialOf(ctx).forget()
			continue
		}
		if rec == nil {
			continue
		}
		// A provisional one is stored with the object's bytes (decomposed).
		fo, isFile := obj.(*fileObject)
		prov := isFile && fo.provisional == rec
		if !prov {
			id, err := a.putRecipe(rec)
			if err != nil {
				return false, err
			}
			if _, stored := obj.(*builtObject); stored {
				if err := a.renewMeta(rec, id); err != nil {
					return false, err
				}
			}
		}
		d := obj.Digests()
		a.observe(Stored{ID: d.ID, Size: d.Size, Path: hint.Path, Recipe: rec.Op, Provisional: prov})
		a.logf("%s %s: %s", d.ID, hint.Path, rec.Op)
		if viewer != nil {
			err = a.views(ctx, an, viewer, obj, em, rec, end)
		} else {
			err = em.dropDecoded(rec)
		}
		if err == nil && em.span {
			a.overlayRead(s.analyzers, i, an, obj)
		}
		if err == nil {
			err = a.joinSpans(ctx, rec, depth+1, s, anc)
		}
		if c := concatenatorOf(s.analyzers, rec.Meta); c != nil && err == nil {
			if _, _, jerr := a.joinMembers(ctx, c, rec, hint, depth+1, s, anc); jerr != nil {
				if err = ctx.Err(); err == nil {
					a.logf("%s %s: joining its members: %v", d.ID, hint.Path, jerr)
				}
			}
		}
		return true, err
	}
	if err := em.dropDecoded(nil); err != nil {
		return false, err
	}
	if len(keys) == 0 {
		return false, nil
	}
	if err := s.unchanged(); err != nil {
		return false, err
	}
	return false, a.store.AddTried(obj.Digests().ID, hint.Kind, keys)
}

// notVerdict reports whether err says nothing of whether an analyzer can decompose its
// object, so that it is not recorded as tried: the work cut short, the store failing to read
// or find what it was building from.
func notVerdict(err error) bool {
	var pe *fs.PathError
	var ue *unreadError
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrClosed) || errors.Is(err, errChanged) || errors.Is(err, ErrNotFound) || errors.As(err, &pe) || errors.As(err, &ue)
}

// unreadError is an analyzer's error after a read of its object failed.
type unreadError struct{ err error }

func (e *unreadError) Error() string { return e.err.Error() }
func (e *unreadError) Unwrap() error { return e.err }

// propose runs an analyzer and verifies its proposal by building it.
func (a *Archive) propose(ctx context.Context, an Analyzer, obj Object, em *emitter) (*Recipe, error) {
	actx, cancel := context.WithCancel(ctx)
	em.ctx, em.by, em.obj = actx, an.ID().String(), obj
	var p *Proposal
	var err error
	// Labeled for profiles: goroutines it starts, children's included, inherit the label.
	pprof.Do(actx, pprof.Labels("analyzer", em.by), func(actx context.Context) { p, err = an.Analyze(actx, obj, em) })
	if err == nil && p != nil {
		err = em.empties(p.Empty)
	}
	if err != nil {
		cancel() // children it started and no longer needs
	}
	em.wait()
	cancel()
	em.ctx = nil
	reserved := em.reserved
	em.reserved = 0
	held := false
	defer func() {
		if !held {
			a.releaseHold(reserved)
		}
	}()
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, nil // observed: nothing to build
	}
	params, err := json.Marshal(p.Params)
	if err != nil {
		return nil, err
	}
	if params, err = Canonical(params); err != nil {
		return nil, err
	}
	inputs := p.Inputs
	if inputs == nil {
		inputs = []InputSpec{}
	}
	d := obj.Digests()
	rec := &Recipe{
		Schema: SchemaVersion,
		Target: TargetOf(d),
		Op:     p.Op.String(),
		Params: params,
		Inputs: inputs,
		Meta:   &Meta{Analyzer: an.ID().String(), Tool: a.tool, Created: a.now().UTC().Format(time.RFC3339), Entries: p.Entries, Empty: p.Empty},
	}
	if err := fileInline(rec); err != nil {
		return nil, err
	}
	if !a.rebuildAll {
		if op, ok := a.reg.Op(p.Op); ok {
			if fo, isFile := obj.(*fileObject); p.Provisional && reserved > 0 && isFile {
				sizes := make([]int64, len(inputs))
				for i, in := range inputs {
					sizes[i] = in.Size()
				}
				if err := op.Check(rec.Params, sizes, d.Size); err != nil {
					return nil, err
				}
				fo.provisional, held = rec, true
				return rec, nil
			}
			if p.Verified {
				sizes := make([]int64, len(inputs))
				for i, in := range inputs {
					sizes[i] = in.Size()
				}
				return rec, op.Check(rec.Params, sizes, d.Size)
			}
			if judged, err := a.prove(ctx, rec, op, obj, em); err != nil {
				return nil, err
			} else if judged {
				return rec, nil
			}
		}
	}
	bctx, bt := a.withTask(ctx, "check", rec.Op, rec.Target.Size)
	got, err := a.BuildRecipe(bctx, rec, &taskWriter{w: io.Discard, t: bt})
	bt.End()
	if err != nil {
		return nil, err
	}
	if got != d {
		return nil, fmt.Errorf("built %s (%d bytes), not the original", got.ID, got.Size)
	}
	return rec, nil
}

// source is an object's bytes during ingest: read in place when its reader can be read at
// offsets (a file, or a section of a parent being decomposed), and otherwise spooled to the
// store's scratch space. Reading in place saves writing and rereading a copy, which for a
// multi-GB image was a quarter of ingest.
type source struct {
	io.ReaderAt
	size int64
	tmp  TempFile // nil when in place
	head Hash     // identity hash of its first headSize bytes, for the store's head index

	mu        sync.Mutex
	cond      *sync.Cond // on mu, for revoke
	pins      int        // alias workers yet to read tmp, or reading it
	readers   int        // reads under way (begin)
	discarded bool       // by its owner, which pins put off
	revoked   bool       // no longer to be read: tmp is being adopted, or its parent is going
}

// Discard lets s go: a scratch copy once nothing has it pinned; one read in place, whose
// parent may go next, once the reads of it begun have ended.
func (s *source) Discard() {
	if s.tmp == nil {
		s.revoke()
		return
	}
	s.mu.Lock()
	s.discarded = true
	free := s.pins == 0
	s.mu.Unlock()
	if free {
		s.tmp.Discard()
	}
}

// pin puts off discarding s's scratch copy until unpin; false if it is discarded already.
func (s *source) pin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.discarded || s.revoked {
		return false
	}
	s.pins++
	return true
}

func (s *source) unpin() {
	s.mu.Lock()
	s.pins--
	free := s.pins == 0 && s.discarded
	s.mu.Unlock()
	if free {
		s.tmp.Discard()
	}
}

// begin starts a read of s, pinned or in place, until end; false if s is no longer to be read.
func (s *source) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked {
		return false
	}
	s.readers++
	return true
}

func (s *source) end() {
	s.mu.Lock()
	if s.readers--; s.readers == 0 && s.cond != nil {
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

// revoke stops reads of s, waiting for those under way, before its scratch copy is adopted
// or its parent let go: a pin outlives the copy's use by the ingest, not its adoption.
func (s *source) revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
	for s.readers > 0 {
		if s.cond == nil {
			s.cond = sync.NewCond(&s.mu)
		}
		s.cond.Wait()
	}
}

// open makes r a source and names it.
func (a *Archive) open(r io.Reader) (*source, Digests, error) {
	if sec, ok := inPlace(r); ok {
		dg, hd := a.newDigester(sec.Size()), a.newHeadDigester()
		if _, err := io.Copy(io.MultiWriter(dg, hd), sec); err != nil {
			return nil, Digests{}, err
		}
		return &source{ReaderAt: sec, size: sec.Size(), head: hd.Sum()}, dg.Sum(), nil
	}
	f, d, head, err := a.spool(r)
	if err != nil {
		return nil, Digests{}, err
	}
	return &source{ReaderAt: f, size: d.Size, tmp: f, head: head}, d, nil
}

// inPlace is r from where it is to its end, if it can be read at offsets.
func inPlace(r io.Reader) (*io.SectionReader, bool) {
	ra, ok := r.(interface {
		io.ReaderAt
		io.Seeker
	})
	if !ok {
		return nil, false
	}
	// Pipes are files too, but cannot seek: those are spooled.
	start, err := ra.Seek(0, io.SeekCurrent)
	var end int64
	if err == nil {
		end, err = ra.Seek(0, io.SeekEnd)
	}
	if err != nil {
		return nil, false
	}
	return io.NewSectionReader(ra, start, end-start), true
}

// adopt stores src as the blob of d. Bytes read in place are copied, and checked: the
// caller's file may have changed since it was hashed.
func (a *Archive) adopt(src *source, d Digests) error {
	if _, err := a.pin(d.ID); err != nil {
		return err
	}
	if src.tmp != nil {
		src.revoke()
		return a.store.AdoptBlob(src.tmp, d)
	}
	f, err := a.store.CreateBlobTemp()
	if err != nil {
		return err
	}
	dg := a.newDigester(src.size)
	_, err = io.Copy(io.MultiWriter(f, dg), io.NewSectionReader(src, 0, src.size))
	if err == nil && dg.Sum() != d {
		err = fmt.Errorf("reassemble: %s %w", d.ID, errChanged)
	}
	if err != nil {
		f.Discard()
		return err
	}
	return a.store.AdoptBlob(f, d)
}

// spool copies r to the store's scratch space, naming it on the way.
func (a *Archive) spool(r io.Reader) (TempFile, Digests, Hash, error) {
	f, err := a.store.CreateBlobTemp()
	if err != nil {
		return nil, Digests{}, Hash{}, err
	}
	dg, hd := a.newDigester(-1), a.newHeadDigester()
	if _, err := io.Copy(io.MultiWriter(f, dg, hd), r); err != nil {
		f.Discard()
		return nil, Digests{}, Hash{}, err
	}
	return f, dg.Sum(), hd.Sum(), nil
}

// headDigester takes the identity hash of the first headSize bytes written to it: the head
// the store indexes an object under, with its size, so that a pass can tell a member is new
// once it has read that much of it.
type headDigester struct {
	h hash.Hash
	n int64
}

func (a *Archive) newHeadDigester() *headDigester { return &headDigester{h: a.id.New()} }

func (w *headDigester) Write(p []byte) (int, error) {
	if k := min(int64(len(p)), headSize-w.n); k > 0 {
		w.h.Write(p[:k])
		w.n += k
	}
	return len(p), nil
}

func (w *headDigester) Sum() (h Hash) {
	w.h.Sum(h[:0])
	return h
}

// recordHead files src, stored as d, under its head.
func (a *Archive) recordHead(src *source, d Digests) error {
	return a.store.AddHead(src.head, d.Size, d.ID)
}

// fileObject is an object being ingested.
type fileObject struct {
	src     *source
	d       Digests // its ID unknown while pending
	pending *pendingDigest
	hint    Hint
	// provisional is the recipe proposed for it, if Provisional: stored with its bytes.
	provisional *Recipe
}

func (o *fileObject) ReadAt(p []byte, off int64) (int, error) { return o.src.ReadAt(p, off) }
func (o *fileObject) Size() int64                             { return o.d.Size }
func (o *fileObject) Hint() Hint                              { return o.hint }

// Digests waits for a pending hash; one that failed gives the zero ID, which no build
// matches, and the ingest returns its error.
func (o *fileObject) Digests() Digests {
	if o.pending != nil {
		d, _ := o.pending.get()
		return d
	}
	return o.d
}

// pendingObject reports whether obj's identity is still being hashed.
func pendingObject(obj Object) bool {
	o, ok := obj.(*fileObject)
	return ok && o.pending != nil && !o.pending.released()
}

type emitter struct {
	a     *Archive
	ctx   context.Context // the proposal under way's; children see it cancelled with it
	depth int
	s     *session
	anc   *ancestors // the object being decomposed, and those above it
	// noHold drops children's bytes at once: their parent's recipe is proven, not built.
	noHold bool
	by     string // the analyzer running, recorded on its views
	obj    Object // the object it is analyzing, which views are of
	// decoded are views given a recipe from obj, whose blobs go once obj's analysis ends.
	decoded []Hash
	given   []View // the analyzer's so far, recorded once it ends (recordViews)
	// reserved is the proof hold granted the analyzer running (HoldForProof).
	reserved int64
	span     bool // the child is one (ancestors.span)

	mu      sync.Mutex
	held    []heldChild       // children whose bytes it holds
	origins map[Hash][]origin // where children were read from, to prove the proposal
	pending sync.WaitGroup    // ChildAsync children not yet done
	queue   []*asyncChild     // of them, those not begun
	drained chan struct{}     // closed once queue is empty; nil while it is
}

// HoldForProof grants a hold only to an object ingest reads, which it can keep as a blob.
func (e *emitter) HoldForProof(size int64) bool {
	if e.reserved > 0 { // asked again, by a second way of analyzing it
		return size <= e.reserved
	}
	if _, ok := e.obj.(*fileObject); !ok || !e.a.reserveHold(size) {
		return false
	}
	e.reserved = size
	return true
}

func (e *emitter) Child(r io.Reader, hint Hint) (InputSpec, error) {
	anc := e.anc
	if e.span {
		c := *anc
		c.span = true
		anc = &c
	}
	t := TaskOf(e.ctx)
	t.showChild(r, e.obj, ChunkActive)
	d, src, err := e.a.ingest(e.placed(r), r, hint, e.depth, e.s, anc)
	if err == nil {
		t.showChild(r, e.obj, ChunkDone)
		t.countChild(r, e.obj)
		e.recordOrigin(d.ID, r)
	}
	return e.settle(d, src, err)
}

// placed is e.ctx for the ingest of a child read from r, which is shown where it lies in e.obj:
// in pieces, at the longest.
func (e *emitter) placed(r io.Reader) context.Context {
	if e.obj == nil {
		return e.ctx
	}
	if o, ok := originOf(r); ok && o.params != nil && same(o.from, e.obj) { // decoded from all of it
		return placeIn(e.ctx, 0, e.obj.Size())
	}
	var at Piece
	for _, p := range liesAt(r, e.obj) {
		if p.Off >= 0 && p.Len > at.Len {
			at = p
		}
	}
	if at.Len == 0 {
		return e.ctx
	}
	return placeIn(e.ctx, at.Off, at.Len)
}

// empties ingests the empty file if its container lists any: no input is it.
func (e *emitter) empties(fs []EmptyFile) error {
	if len(fs) == 0 {
		return nil
	}
	_, err := e.Child(bytes.NewReader(nil), Hint{})
	return err
}

// settle holds a child's bytes, as ingest returned them, until the parent's proposal is
// verified, and gives its input.
func (e *emitter) settle(d Digests, src *source, err error) (InputSpec, error) {
	if src != nil {
		if err == nil && !e.noHold && (src.tmp != nil || !e.anc.inParts()) {
			c := e.a.hold(d.ID, src, d.Size)
			e.mu.Lock()
			e.held = append(e.held, c)
			e.mu.Unlock()
		} else {
			src.Discard()
		}
	}
	if err != nil {
		return InputSpec{}, err
	}
	return RefTo(d.ID, d.Size), nil
}

func (e *emitter) ChildAsync(r io.Reader, hint Hint) func() (InputSpec, error) {
	run := func() (InputSpec, error) { return e.Child(r, hint) }
	if cap(e.a.slots) == 0 {
		return e.async(run)
	}
	c := &asyncChild{run: run, done: make(chan struct{})}
	e.pending.Add(1)
	e.mu.Lock()
	e.queue = append(e.queue, c)
	if e.drained == nil {
		e.drained = make(chan struct{})
		go e.dispatch(e.drained)
	}
	e.mu.Unlock()
	return func() (InputSpec, error) {
		for !c.isDone() { // no core idles while another child could run
			next := e.claim(c)
			if next == nil {
				break
			}
			e.runChild(next)
		}
		<-c.done
		return c.in, c.err
	}
}

// asyncChild is a ChildAsync child, in its emitter's queue until a slot or a waiter takes it.
type asyncChild struct {
	run  func() (InputSpec, error)
	done chan struct{}
	in   InputSpec
	err  error
}

func (c *asyncChild) isDone() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// claim takes c off the queue, or the oldest child there if c is not in it; nil if none is.
func (e *emitter) claim(c *asyncChild) *asyncChild {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.queue) == 0 {
		return nil
	}
	if i := slices.Index(e.queue, c); i > 0 {
		e.queue = slices.Delete(e.queue, i, i+1)
	} else {
		c, e.queue[0] = e.queue[0], nil
		e.queue = e.queue[1:]
	}
	if len(e.queue) == 0 {
		close(e.drained)
		e.drained = nil
	}
	return c
}

// dispatch runs queued children in slots as they come free, until drained. One waits per
// emitter, so that a partition's thousands of files do not hold up the next partition.
func (e *emitter) dispatch(drained <-chan struct{}) {
	for {
		select {
		case <-drained: // by waiters: every slot may be held by what waits for this emitter
			return
		case e.a.slots <- struct{}{}:
		}
		c := e.claim(nil)
		if c == nil {
			<-e.a.slots
			return
		}
		go func() {
			defer func() { <-e.a.slots }()
			e.runChild(c)
		}()
	}
}

// runChild runs c, unless its proposal is cancelled.
func (e *emitter) runChild(c *asyncChild) {
	defer e.pending.Done()
	defer close(c.done)
	if c.err = e.ctx.Err(); c.err == nil {
		c.in, c.err = c.run()
	}
}

// async runs child in a slot if one is free, and otherwise at once: for children whose bytes
// take scratch space until they have run, which a queue of them would fill.
func (e *emitter) async(child func() (InputSpec, error)) func() (InputSpec, error) {
	select {
	case e.a.slots <- struct{}{}:
	default:
		in, err := child()
		return func() (InputSpec, error) { return in, err }
	}
	var in InputSpec
	var err error
	done := make(chan struct{})
	e.pending.Add(1)
	go func() {
		defer e.pending.Done()
		in, err = child()
		<-e.a.slots
		close(done)
	}()
	return func() (InputSpec, error) {
		<-done
		return in, err
	}
}

// wait returns once every ChildAsync child has finished, running those still queued.
func (e *emitter) wait() {
	for c := e.claim(nil); c != nil; c = e.claim(nil) {
		e.runChild(c)
	}
	e.pending.Wait()
}

// release lets go of the children's bytes once the parent's proposals are settled.
func (e *emitter) release() {
	e.wait()
	for _, c := range e.held {
		e.a.release(c)
	}
	e.held = nil
}

func (e *emitter) Raw(r io.Reader) (InputSpec, error) {
	src, d, err := e.a.open(r)
	if err != nil {
		return InputSpec{}, err
	}
	defer src.Discard()
	if ok, err := e.stored(e.ctx, d.ID); err != nil || ok {
		return RefTo(d.ID, d.Size), err
	}
	// First, for the store to know the blob for what it is as it takes it (News).
	if err := e.a.store.AddTried(d.ID, "", []string{TriedRaw}); err != nil {
		return InputSpec{}, err
	}
	if err = e.a.adopt(src, d); err != nil {
		return InputSpec{}, err
	}
	if err := e.a.recordHead(src, d); err != nil {
		return InputSpec{}, err
	}
	if err := e.a.markSynthetic(d.ID); err != nil { // data, not a file
		return InputSpec{}, err
	}
	return RefTo(d.ID, d.Size), nil
}

// stored reports whether h is stored, and builds.
func (e *emitter) stored(ctx context.Context, h Hash) (bool, error) {
	if e.s == nil || !e.s.barred[h] { // a blob, most often: one query, as Exists
		if ok, err := e.a.storedBlob(h); ok || err != nil {
			return ok, err
		}
	}
	if rs, err := e.a.store.Recipes(h); err != nil || len(rs) == 0 {
		return false, err
	}
	if e.s == nil {
		return e.a.buildsNow(ctx, h)
	}
	return e.s.builds(ctx, e.a, h)
}

// TriedRaw, among what tried an object (Store.Tried), marks one Raw stored, such as an op's
// encoding of its own parameters, as not for analysis: rescan leaves it unopened. The same
// bytes also found as a child with no hint kind are left too.
const TriedRaw = "raw"

func (e *emitter) View(r io.Reader, hint Hint, op OpID, params any) (InputSpec, error) {
	if e.obj == nil {
		return InputSpec{}, errors.New("reassemble: a view needs an object being analyzed")
	}
	var d Digests
	if op == (OpID{}) {
		var src *source
		var err error
		d, src, err = e.a.ingest(e.ctx, r, hint, e.depth, e.s, e.anc)
		if src != nil {
			src.Discard() // nothing is proven or built from a view
		}
		if err != nil {
			return InputSpec{}, err
		}
	} else {
		if r != nil {
			return InputSpec{}, fmt.Errorf("reassemble: view %s: the archive decodes a view by %s; pass no reader", hint.Path, op)
		}
		var err error
		if d, err = e.decode(hint, op, params); err != nil {
			return InputSpec{}, fmt.Errorf("reassemble: view %s: %w", hint.Path, err)
		}
		e.mu.Lock()
		e.decoded = append(e.decoded, d.ID)
		e.mu.Unlock()
	}
	v := View{Of: e.obj.Digests().ID, ID: d.ID, Name: hint.Path, By: e.by}
	e.mu.Lock()
	e.given = append(e.given, v)
	e.mu.Unlock()
	return RefTo(d.ID, d.Size), nil
}

// viewsEnd is how an analyzer that may have given views ended.
type viewsEnd int

const (
	viewsWhole  viewsEnd = iota // it gave all it has
	viewsAdded                  // it looked only for what an earlier run had not (Consulter)
	viewsFailed                 // it may have more
)

// recordViews records the views an gave of the object, once it has ended: whole, in place of
// those any version of it gave before; failed, only if no other version gave any, which stay.
func (e *emitter) recordViews(an Analyzer, end viewsEnd) error {
	given := e.given
	e.given = nil
	if end != viewsWhole && len(given) == 0 {
		return nil // without waiting for a pending object's hash
	}
	of, id := e.obj.Digests().ID, an.ID()
	if end == viewsWhole {
		return e.a.store.ReplaceViews(of, id.Name, given)
	}
	if end == viewsFailed {
		old, err := e.a.store.Views(of)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(old, func(v View) bool { return v.ByAny(id.Name) && v.By != id.String() }) {
			return nil
		}
	}
	for _, v := range given {
		if err := e.a.store.AddView(v); err != nil {
			return err
		}
	}
	return nil
}

// decode ingests op(params) of the object being analyzed, as op's Decode writes it, and
// stores that recipe for it: what Decode wrote is the op's output, so no build checks it.
func (e *emitter) decode(hint Hint, op OpID, params any) (Digests, error) {
	o, ok := e.a.reg.Op(op)
	if !ok {
		return Digests{}, fmt.Errorf("op %s is not registered", op)
	}
	dec, ok := o.(Decoder)
	if !ok {
		return Digests{}, fmt.Errorf("op %s is not a Decoder", op)
	}
	p, err := json.Marshal(params)
	if err != nil {
		return Digests{}, err
	}
	if p, err = Canonical(p); err != nil {
		return Digests{}, err
	}
	od := e.obj.Digests()
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	type decoded struct {
		aux []byte
		err error
	}
	done := make(chan decoded, 1)
	pr, pw := io.Pipe()
	go func() {
		aux, err := dec.Decode(ctx, e.a, p, []Input{objectInput{e.obj}}, pw)
		pw.CloseWithError(err)
		done <- decoded{aux, err}
	}()
	d, src, err := e.a.ingest(ctx, pr, hint, e.depth, e.s, e.anc)
	if src != nil {
		src.Discard()
	}
	pr.Close() // a Decode still writing, ingest having stopped short, fails
	if err != nil {
		cancel()
		<-done
		return d, err
	}
	res := <-done
	if res.err != nil {
		return d, res.err
	}
	inputs, sizes := []InputSpec{RefTo(od.ID, od.Size)}, []int64{od.Size}
	if res.aux != nil {
		var aux InputSpec
		if len(res.aux) <= MaxInline {
			aux = InputSpec{Data: res.aux}
		} else if aux, err = e.Raw(bytes.NewReader(res.aux)); err != nil {
			return d, err
		}
		inputs, sizes = append(inputs, aux), append(sizes, int64(len(res.aux)))
	}
	if err := o.Check(p, sizes, d.Size); err != nil {
		return d, err
	}
	if err := e.s.unchanged(); err != nil {
		return d, err
	}
	_, err = e.a.putRecipe(&Recipe{
		Schema: SchemaVersion,
		Target: TargetOf(d),
		Op:     op.String(),
		Params: p,
		Inputs: inputs,
		Meta:   &Meta{Analyzer: e.by, Tool: e.a.tool, Created: e.a.now().UTC().Format(time.RFC3339)},
	})
	return d, err
}

// views has v give its views of obj, whose recipe rec it has stored. A view that fails is
// logged, not an error: the object is stored whole either way. end is how Analyze ended.
func (a *Archive) views(ctx context.Context, an Analyzer, v Viewer, obj Object, em *emitter, rec *Recipe, end viewsEnd) error {
	vctx, cancel := context.WithCancel(ctx)
	defer cancel()
	em.ctx, em.by, em.obj = vctx, an.ID().String(), obj
	err := v.Views(vctx, obj, em)
	em.wait()
	em.ctx = nil
	if err := em.s.unchanged(); err != nil {
		return err
	}
	if err != nil {
		end = viewsFailed
	}
	if err := em.recordViews(an, end); err != nil {
		return err
	}
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		a.logf("%s %s: %s views: %v", obj.Digests().ID, obj.Hint().Path, an.ID(), err)
	}
	return em.dropDecoded(rec)
}

// dropDecoded deletes the blobs of views given a recipe from their object, but not of one
// rec, the object's own recipe if it has one, needs: each would need the other.
func (e *emitter) dropDecoded(rec *Recipe) error {
	d := deletion{blob: true, why: ReasonDecomposed}
	if len(e.decoded) > 0 {
		id := e.obj.Digests().ID
		if fo, ok := e.obj.(*fileObject); ok && (rec == nil || fo.provisional == rec) {
			d.stored = &id // as a blob, once its analysis ends
		} else if rec != nil && !e.a.keepBlobs {
			d.also = &id
		}
	}
	for _, h := range e.decoded {
		if rec != nil && slices.ContainsFunc(rec.Inputs, func(in InputSpec) bool { return in.Ref != nil && in.Ref.ID == h }) {
			continue
		}
		if _, err := e.a.store.BlobSize(h); errors.Is(err, ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if _, err := e.a.free(context.Background(), h, d); err != nil {
			return err
		}
	}
	e.decoded = nil
	return nil
}

// objectInput is the object being analyzed as an op's input.
type objectInput struct{ o Object }

func (i objectInput) Size() int64 { return i.o.Size() }
func (i objectInput) Open() (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(i.o, 0, i.o.Size())), nil
}
func (i objectInput) ReaderAt() (io.ReaderAt, error) { return i.o, nil }
func (i objectInput) Stored() bool                   { return true }

func (i objectInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("reassemble: object input: negative range [%d, +%d)", off, n)
	}
	size := i.o.Size()
	if off >= size {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(io.NewSectionReader(i.o, off, min(n, size-off))), nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (e *emitter) Data(b []byte) (InputSpec, error) {
	if len(b) > MaxInline {
		return InputSpec{}, fmt.Errorf("reassemble: %d bytes inline, over %d", len(b), MaxInline)
	}
	return InputSpec{Data: append([]byte{}, b...)}, nil
}

func (e *emitter) Remember(ns string, values ...string) error {
	e.a.notes.Add(1)
	return e.a.store.AddNote(ns, values)
}

func (e *emitter) Recall(ns string) ([]string, error) {
	return e.a.store.Note(ns)
}

// Known is a lookup and nothing more: see Emitter.Known for what a match by a declared value
// may be relied on for.
func (e *emitter) Known(d Digest) ([]InputSpec, error) {
	hs, err := e.a.store.Lookup(d)
	if err != nil {
		return nil, err
	}
	var out []InputSpec
	for _, h := range hs {
		size, err := e.a.Size(h)
		if err != nil {
			return nil, err
		}
		out = append(out, RefTo(h, size))
	}
	return out, nil
}

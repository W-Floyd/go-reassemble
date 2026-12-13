package reassemble

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"
)

// Archive builds and ingests objects in a store with a registry's ops and analyzers.
type Archive struct {
	store      Store
	reg        *Registry
	maxDepth   int
	keepBlobs  bool
	deltas     bool
	rebuildAll bool
	tool       string
	now        func() time.Time
	logf       func(format string, args ...any)

	// held are ingested children's spooled bytes, kept until their parent's proposal is
	// verified: building a child again from the recipe just verified for it repeats the
	// costliest work of ingest (a preflate rebuild, for a deflate stream).
	heldMu sync.Mutex
	held   map[Hash]*io.SectionReader

	// slots bounds the children ingested on goroutines of their own (Emitter.ChildAsync); a
	// child with no slot free is ingested by its caller instead, so nesting never deadlocks.
	slots chan struct{}
	// deltaMem holds delta searches to deltaBudget bytes of memory at once.
	deltaMem    *semaphore.Weighted
	deltaBudget int64
	// notes counts Remember calls, so an ingest knows to retry what it left opaque.
	notes atomic.Int64
}

func (a *Archive) hold(h Hash, ra io.ReaderAt, size int64) bool {
	a.heldMu.Lock()
	defer a.heldMu.Unlock()
	if _, ok := a.held[h]; ok {
		return false
	}
	if a.held == nil {
		a.held = map[Hash]*io.SectionReader{}
	}
	a.held[h] = io.NewSectionReader(ra, 0, size)
	return true
}

func (a *Archive) release(h Hash) {
	a.heldMu.Lock()
	defer a.heldMu.Unlock()
	delete(a.held, h)
}

func (a *Archive) heldBytes(h Hash) *io.SectionReader {
	a.heldMu.Lock()
	defer a.heldMu.Unlock()
	return a.held[h]
}

type Option func(*Archive)

// WithMaxDepth limits how deeply ingest nests (default 16).
func WithMaxDepth(n int) Option { return func(a *Archive) { a.maxDepth = n } }

// WithKeepBlobs keeps an ingested object's bytes even when a recipe for it verifies.
func WithKeepBlobs(keep bool) Option { return func(a *Archive) { a.keepBlobs = keep } }

// WithRebuildAll verifies every recipe by building it: those Ingest can prove are otherwise
// proven from the bytes they were made from.
func WithRebuildAll(on bool) Option { return func(a *Archive) { a.rebuildAll = on } }

// WithTool names the program writing recipes, for their provenance.
func WithTool(tool string) Option { return func(a *Archive) { a.tool = tool } }

// WithLog receives what ingest tried and why it was rejected.
func WithLog(logf func(format string, args ...any)) Option { return func(a *Archive) { a.logf = logf } }

// WithClock sets the time recorded in recipes' provenance.
func WithClock(now func() time.Time) Option { return func(a *Archive) { a.now = now } }

func New(store Store, reg *Registry, opts ...Option) *Archive {
	a := &Archive{store: store, reg: reg, maxDepth: 16, now: time.Now, logf: func(string, ...any) {}}
	WithConcurrency(runtime.GOMAXPROCS(0))(a)
	WithDeltaMemory(4 << 30)(a)
	for _, o := range opts {
		o(a)
	}
	return a
}

// WithConcurrency sets how many objects an ingest works on at once (default GOMAXPROCS): an
// analyzer's ChildAsync children run alongside it up to that many. 1 ingests one at a time.
// A deflate stream holds a frame of it in memory at a time (preflate.ChunkPlain).
func WithConcurrency(n int) Option {
	return func(a *Archive) { a.slots = make(chan struct{}, max(n-1, 0)) }
}

func (a *Archive) Store() Store        { return a.store }
func (a *Archive) Registry() *Registry { return a.reg }

// diskSpeed is the assumed cost of reading a stored blob, until reads are measured.
const diskSpeed = 1e9

// node is one object in a build plan: its bytes are read from a blob, or built by a recipe.
type node struct {
	hash   Hash
	size   int64
	blob   bool
	held   *io.SectionReader // bytes an ingest in progress already has
	recipe *Recipe
	op     Op
	inputs []*node // nil where the recipe's input is inline
	cost   float64 // estimated seconds
}

// UnbuildableError says why no option for an object could be used.
type UnbuildableError struct {
	Hash    Hash
	Reasons []string
}

func (e *UnbuildableError) Error() string {
	return fmt.Sprintf("reassemble: %s cannot be built: %s", e.Hash, strings.Join(e.Reasons, "; "))
}

type planner struct {
	a    *Archive
	memo map[Hash]*node
	path map[Hash]bool
	// without is a blob to plan as if it were deleted, to check a deletion leaves its
	// object buildable.
	without *Hash
}

func (a *Archive) planner() *planner {
	return &planner{a: a, memo: map[Hash]*node{}, path: map[Hash]bool{}}
}

// plan picks the cheapest way to build h. Recipes can form cycles (a container built from
// its contents, the contents unpacked from it), so options leading back to an object on the
// current path are skipped. A plan found is acyclic wherever it is reused, so it is memoized;
// a failure may be due to the path, so it is not.
func (p *planner) plan(h Hash) (*node, error) {
	if n, ok := p.memo[h]; ok {
		return n, nil
	}
	if p.path[h] {
		return nil, &UnbuildableError{h, []string{"cycle"}}
	}
	p.path[h] = true
	defer delete(p.path, h)

	var best *node
	var reasons []string
	if p.without != nil && *p.without == h {
		// planned as if deleted
	} else if ra := p.a.heldBytes(h); ra != nil {
		best = &node{hash: h, size: ra.Size(), held: ra, cost: float64(ra.Size()) / diskSpeed}
	} else if size, err := p.a.store.BlobSize(h); err == nil {
		best = &node{hash: h, size: size, blob: true, cost: float64(size) / diskSpeed}
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	recipes, err := p.a.store.Recipes(h)
	if err != nil {
		return nil, err
	}
	for _, r := range recipes {
		n, err := p.planRecipe(r)
		if err != nil {
			reasons = append(reasons, err.Error())
			continue
		}
		if best == nil || n.cost < best.cost {
			best = n
		}
	}
	if best == nil {
		if len(recipes) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, h)
		}
		return nil, &UnbuildableError{h, reasons}
	}
	p.memo[h] = best
	return best, nil
}

func (p *planner) planRecipe(r *Recipe) (*node, error) {
	id, err := r.OpID()
	if err != nil {
		return nil, err
	}
	op, ok := p.a.reg.Op(id)
	if !ok {
		return nil, fmt.Errorf("op %s is not registered", id)
	}
	sizes := make([]int64, len(r.Inputs))
	for i, in := range r.Inputs {
		sizes[i] = in.Size()
	}
	if err := op.Check(r.Params, sizes, r.Target.Size); err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
	}
	n := &node{hash: r.Target.SHA256, size: r.Target.Size, recipe: r, op: op, inputs: make([]*node, len(r.Inputs)),
		cost: op.Estimate().Seconds(r.Target.Size)}
	for i, in := range r.Inputs {
		if in.Ref == nil {
			continue
		}
		c, err := p.plan(in.Ref.SHA256)
		if err != nil {
			return nil, fmt.Errorf("%s input %d: %w", id, i, err)
		}
		if c.size != in.Ref.Size {
			return nil, fmt.Errorf("%s input %d: %s is %d bytes, recipe says %d", id, i, in.Ref.SHA256, c.size, in.Ref.Size)
		}
		n.inputs[i] = c
		n.cost += c.cost
	}
	return n, nil
}

// Build writes object h to w, verifying every object built on the way against its SHA-256.
// On a mismatch w has already received bytes, and Build returns an error.
func (a *Archive) Build(ctx context.Context, h Hash, w io.Writer) error {
	n, err := a.planner().plan(h)
	if err != nil {
		return err
	}
	_, err = a.run(ctx, n, w)
	return err
}

// BuildRecipe builds r, which need not be stored, to w and returns the digests of what it
// wrote. It does not compare them with r's target; the caller decides what a match means.
func (a *Archive) BuildRecipe(ctx context.Context, r *Recipe, w io.Writer) (Digests, error) {
	return a.buildRecipe(ctx, r, w, true)
}

// buildRecipe is BuildRecipe, with SHA-1 and MD5 left zero unless full: checking a recipe
// against its target needs only SHA-256, which names the bytes the others were taken from.
func (a *Archive) buildRecipe(ctx context.Context, r *Recipe, w io.Writer, full bool) (Digests, error) {
	if err := r.Validate(); err != nil {
		return Digests{}, err
	}
	n, err := a.planner().planRecipe(r)
	if err != nil {
		return Digests{}, err
	}
	mode := digestSHA256
	if full {
		mode = digestAll
	}
	return a.exec(ctx, n, w, mode)
}

// Open streams object h, verified as Build verifies it: a mismatch is a read error.
func (a *Archive) Open(ctx context.Context, h Hash) (io.ReadCloser, int64, error) {
	n, err := a.planner().plan(h)
	if err != nil {
		return nil, 0, err
	}
	return a.pipe(ctx, n), n.size, nil
}

// Size returns object h's length without building it.
func (a *Archive) Size(h Hash) (int64, error) {
	if s, err := a.store.BlobSize(h); err == nil || !errors.Is(err, ErrNotFound) {
		return s, err
	}
	rs, err := a.store.Recipes(h)
	if err != nil {
		return 0, err
	}
	if len(rs) == 0 {
		return 0, fmt.Errorf("%w: %s", ErrNotFound, h)
	}
	return rs[0].Target.Size, nil
}

// Exists reports whether the store has h as a blob or a recipe.
func (a *Archive) Exists(h Hash) (bool, error) {
	_, err := a.Size(h)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Verify builds h and checks its SHA-256 and size; with aliases, also the SHA-1 and MD5
// recorded for it, which only an alias recorded wrong could fail once SHA-256 matches. On a
// mismatch it builds h again checking every object built on the way, to name the first
// that is wrong.
func (a *Archive) Verify(ctx context.Context, h Hash, aliases bool) (Digests, error) {
	n, err := a.planner().plan(h)
	if err != nil {
		return Digests{}, err
	}
	mode := digestSHA256
	if aliases {
		mode = digestAll
	}
	d, err := a.exec(ctx, n, io.Discard, mode)
	if err == nil {
		err = built(n, d)
	}
	if err != nil {
		if _, ierr := a.exec(withInnerChecks(ctx), n, io.Discard, digestSHA256); ierr != nil {
			err = ierr
		}
		return d, err
	}
	if !aliases {
		return d, nil
	}
	rs, err := a.store.Recipes(h)
	if err != nil {
		return d, err
	}
	for _, r := range rs {
		if r.Target.Digests() != d {
			return d, fmt.Errorf("reassemble: %s: built SHA-1 %s MD5 %s size %d, a recipe records SHA-1 %s MD5 %s size %d",
				h, d.SHA1, d.MD5, d.Size, r.Target.SHA1, r.Target.MD5, r.Target.Size)
		}
	}
	return d, nil
}

// Lookup returns every object with digest d.
func (a *Archive) Lookup(d Digest) ([]Hash, error) { return a.store.Lookup(d) }

// run builds n to w and checks the result is n's hash and size. It returns SHA-256 and size
// only: SHA-1 and MD5 were taken from the same bytes when n was stored.
func (a *Archive) run(ctx context.Context, n *node, w io.Writer) (Digests, error) {
	d, err := a.exec(ctx, n, w, digestSHA256)
	if err != nil {
		return d, err
	}
	return d, built(n, d)
}

// runInner builds n as an input of what is being built, checking its size: its SHA-256 is
// checked only withInnerChecks, since a wrong input makes a wrong output, which is checked.
func (a *Archive) runInner(ctx context.Context, n *node, w io.Writer) error {
	if innerChecks(ctx) {
		_, err := a.run(ctx, n, w)
		return err
	}
	d, err := a.exec(ctx, n, w, digestNone)
	if err == nil && d.Size != n.size {
		err = fmt.Errorf("reassemble: built %d bytes for %s, want %d", d.Size, n.hash, n.size)
	}
	return err
}

type innerChecksKey struct{}

// withInnerChecks has builds under ctx check every object's SHA-256, not just the output's.
func withInnerChecks(ctx context.Context) context.Context {
	return context.WithValue(ctx, innerChecksKey{}, true)
}

func innerChecks(ctx context.Context) bool { return ctx.Value(innerChecksKey{}) != nil }

// digestMode is what exec takes of what it builds.
type digestMode int

const (
	digestNone   digestMode = iota // the size alone
	digestSHA256                   // and SHA-256
	digestAll                      // and SHA-1 and MD5
)

// sizeWriter counts what it is given.
type sizeWriter struct{ n int64 }

func (w *sizeWriter) Write(p []byte) (int, error) { w.n += int64(len(p)); return len(p), nil }
func (w *sizeWriter) Sum() Digests                { return Digests{Size: w.n} }

// built checks that what was built for n is n.
func built(n *node, d Digests) error {
	if d.SHA256 != n.hash || d.Size != n.size {
		return fmt.Errorf("reassemble: built %s (%d bytes), want %s (%d bytes)", d.SHA256, d.Size, n.hash, n.size)
	}
	return nil
}

// exec builds n to w and digests it as mode says.
func (a *Archive) exec(ctx context.Context, n *node, w io.Writer, mode digestMode) (Digests, error) {
	var dg digestWriter
	switch mode {
	case digestNone:
		dg = &sizeWriter{}
	case digestSHA256:
		dg = newSHA256Digester()
	default:
		dg = NewDigester()
	}
	mw := io.MultiWriter(w, dg)
	if n.blob || n.held != nil {
		r, err := a.openStored(n)
		if err != nil {
			return Digests{}, err
		}
		defer r.Close()
		if _, err := io.Copy(mw, r); err != nil {
			return Digests{}, err
		}
		return dg.Sum(), nil
	}
	inputs := make([]Input, len(n.inputs))
	for i, c := range n.inputs {
		if c == nil {
			inputs[i] = inlineInput(n.recipe.Inputs[i].Data)
		} else {
			inputs[i] = &nodeInput{a: a, ctx: ctx, n: c}
		}
	}
	err := n.op.Build(ctx, a, n.recipe.Params, inputs, n.size, mw)
	for _, in := range inputs {
		if ni, ok := in.(*nodeInput); ok {
			if cerr := ni.close(); err == nil {
				err = cerr
			}
		}
	}
	if err != nil {
		return Digests{}, fmt.Errorf("reassemble: %s: %w", n.recipe.Op, err)
	}
	return dg.Sum(), nil
}

// CreateTemp gives ops scratch space from the store.
func (a *Archive) CreateTemp() (TempFile, error) { return a.store.CreateTemp() }

func (a *Archive) batch(fn func() error) error {
	if b, ok := a.store.(Batcher); ok {
		return b.Batch(fn)
	}
	return fn()
}

type inlineInput []byte

func (b inlineInput) Size() int64                    { return int64(len(b)) }
func (b inlineInput) Open() (io.ReadCloser, error)   { return io.NopCloser(bytes.NewReader(b)), nil }
func (b inlineInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(b), nil }
func (b inlineInput) Stored() bool                   { return true }

// nodeInput is an input that is a stored blob, or is built on demand: streamed through a
// pipe for Open, or built once to a temporary file for ReaderAt.
type nodeInput struct {
	a       *Archive
	ctx     context.Context
	n       *node
	ra      io.ReaderAt
	closers []func() error
}

// openStored reads a node that needs no building.
func (a *Archive) openStored(n *node) (Blob, error) {
	if n.held != nil {
		return heldBlob{io.NewSectionReader(n.held, 0, n.size)}, nil
	}
	return a.store.OpenBlob(n.hash)
}

type heldBlob struct{ *io.SectionReader }

func (heldBlob) Close() error { return nil }

func (in *nodeInput) Size() int64  { return in.n.size }
func (in *nodeInput) Stored() bool { return in.n.blob || in.n.held != nil }

func (in *nodeInput) Open() (io.ReadCloser, error) {
	if in.Stored() {
		return in.a.openStored(in.n)
	}
	return in.a.pipe(in.ctx, in.n), nil
}

// pipe builds n in a goroutine, for reading as it is written.
func (a *Archive) pipe(ctx context.Context, n *node) *pipeReader {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.CloseWithError(a.runInner(ctx, n, pw))
	}()
	return &pipeReader{pr, done}
}

// pipeReader's Close waits for the build feeding it to finish, so the temporary files its
// inputs made are gone when Close returns. A reader that has read everything would
// otherwise return before them, and a process exiting then left them behind: 532 MB from
// verifying one encrypted ext4 image.
type pipeReader struct {
	*io.PipeReader
	done chan struct{}
}

func (r *pipeReader) Close() error {
	r.PipeReader.Close() // stops a build the reader left before its end
	<-r.done
	return nil
}

func (in *nodeInput) ReaderAt() (io.ReaderAt, error) {
	if in.ra != nil {
		return in.ra, nil
	}
	if in.Stored() {
		b, err := in.a.openStored(in.n)
		if err != nil {
			return nil, err
		}
		in.ra, in.closers = b, append(in.closers, b.Close)
		return b, nil
	}
	f, err := in.a.store.CreateTemp()
	if err != nil {
		return nil, err
	}
	in.closers = append(in.closers, f.Discard)
	if err := in.a.runInner(in.ctx, in.n, f); err != nil {
		return nil, err
	}
	in.ra = f
	return f, nil
}

func (in *nodeInput) close() error {
	var err error
	for _, c := range slices.Backward(in.closers) {
		if cerr := c(); err == nil {
			err = cerr
		}
	}
	in.ra, in.closers = nil, nil
	return err
}

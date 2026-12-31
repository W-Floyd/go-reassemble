package reassemble

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"
	"unicode"
)

// Store keeps blobs, recipes, refs and the alias index. Writes are idempotent: putting
// content that is already there changes nothing.
type Store interface {
	// Identity is the hash the store names objects by, fixed when it was created.
	Identity() HashAlgo

	// BlobSize returns ErrNotFound if h is not stored as bytes.
	BlobSize(h Hash) (int64, error)
	OpenBlob(h Hash) (Blob, error)
	// CreateTemp returns scratch space for bytes on their way in, or built on the way to
	// something else. Its contents can become a blob without being copied.
	CreateTemp() (TempFile, error)
	// CreateBlobTemp is CreateTemp for bytes that will probably become a blob: the store may
	// keep them in their stored form as they are written, so that AdoptBlob needs no second
	// pass over them. Reading them back can cost what reading a blob does.
	CreateBlobTemp() (TempFile, error)
	// AdoptBlob makes f, whose identity hash and size are d, a blob. f is gone afterwards, whether or not
	// the store already had it. One the store has damaged (BlobChecker) is replaced.
	AdoptBlob(f TempFile, d Digests) error
	// TrashBlob moves h's bytes to trash: h is no blob from then on, to any reader. The
	// caller has checked it can still be built.
	TrashBlob(h Hash, why Reason) error
	// Blobs calls fn for every blob, in no particular order.
	Blobs(fn func(h Hash, size int64) error) error
	// Totals returns the blobs' running totals, kept as they are added and deleted: one
	// read, where summing them takes a walk of every blob.
	Totals() (Totals, error)

	// Recipes returns every recipe for h, ordered by ID; none is not an error.
	Recipes(h Hash) ([]*Recipe, error)
	// PutRecipe stores r under its ID.
	PutRecipe(r *Recipe) (id Hash, err error)
	// TrashRecipe moves the recipe with id (from Recipe.ID) that builds target to trash, as
	// TrashBlob does bytes. The caller has checked target can still be built. One that is not
	// there changes nothing.
	TrashRecipe(target, id Hash, why Reason) error
	// Trash calls fn with all that is in trash, in the order it was deleted, until ctx is
	// done. Nothing else reads trash: not a build, a plan, a Lookup or Totals. fn does not
	// write to the store.
	Trash(ctx context.Context, fn func(Trashed) error) error
	// Restore undoes the deletion seq (Trashed.Seq): what it deleted is stored again, and out
	// of trash. It reports false, changing nothing, if that is stored already; bytes that are
	// but damaged are replaced, going to trash themselves. A blob is hashed first, and a
	// recipe checked: ErrDamaged if either is not what was deleted. See Archive.Restore.
	Restore(seq int64) (bool, error)
	// TrashTotals sums it.
	TrashTotals() (TrashTotals, error)
	// AllRecipes calls fn for every recipe, in no particular order.
	AllRecipes(fn func(r *Recipe) error) error
	// Parents returns the objects with a recipe that takes h as an input: where a member
	// appears, what a delta base is the base of.
	Parents(h Hash) ([]Hash, error)

	// Lookup returns every object with digest d: by its identity hash (d.IsIdentity), if it
	// is stored as a blob or a recipe; otherwise every object with an alias row of d's kind
	// and digest, and of d's size unless that is NoSize.
	Lookup(d Digest) ([]Hash, error)
	// Forget removes what the store records about objects beyond their bytes and recipes (the
	// alias index, paths, signatures, analyses), once the caller has deleted those. Paths and
	// views, which cannot be computed again, go to trash.
	Forget(hs []Hash) error

	// AliasKinds is the store's setting: the alias kinds the alias step computes, which an
	// ingest waits for.
	AliasKinds() ([]DigestKind, error)
	// SetAliasKinds changes the setting. Rows of a kind dropped stay until their object is
	// forgotten; a kind added is computed by the next alias run.
	SetAliasKinds(kinds []DigestKind) error
	// OptionalAliasKinds are kinds computed when there is time: by an ingest's alias workers
	// while its own work runs, abandoned when it ends, and by an explicit Archive.Aliases. A
	// kind in AliasKinds too is not optional.
	OptionalAliasKinds() ([]DigestKind, error)
	// SetOptionalAliasKinds changes them as SetAliasKinds does AliasKinds.
	SetOptionalAliasKinds(kinds []DigestKind) error
	// AddAliases records aliases computed from the bytes of h, of size bytes.
	AddAliases(h Hash, size int64, as []Alias) error
	// Aliases returns those recorded for h, in no particular order.
	Aliases(h Hash) ([]Alias, error)

	// AddPath records that h was found at a container path, key (its kind after a "|"), for
	// browsing and finding delta bases. Adding the same pair twice is harmless.
	AddPath(key string, h Hash) error
	// Paths returns the objects recorded under key, oldest first.
	Paths(key string) ([]Hash, error)
	// PathRows calls fn with every pair AddPath recorded, oldest first.
	PathRows(fn func(key string, h Hash) error) error

	// AddSignature records h's content signature and its anchors, opaque to the store, and
	// the band keys an object with a similar one shares. A signature is a function of h's bytes and its
	// format: adding one again replaces it, so a stale format's is renewed.
	AddSignature(h Hash, sig, anchors []byte, bands []uint64) error
	// Signature returns the sig AddSignature recorded for h, nil if nothing.
	Signature(h Hash) ([]byte, error)
	// SignatureAnchors returns the anchors AddSignature recorded for h, nil if none: an
	// object's anchors run to MBs, read apart from its sig.
	SignatureAnchors(h Hash) ([]byte, error)
	// Signed calls fn with each object signed, its sig's size, and whether anchors are
	// recorded beside it, reading neither.
	Signed(fn func(h Hash, size int, anchored bool) error) error
	// AddAnchors records a sample of the anchor keys of h's bytes (internal/anchors), each
	// standing for scale of them, for AnchorHolders; adding them again replaces them.
	AddAnchors(h Hash, keys []uint64, scale int) error
	// AnchorHolders returns up to limit objects holding the most of keys, a sample of an
	// object's keys each standing for scale of them (anchors.Sample), ties by hash: each key
	// held counts the greater of its scale and the holder's. Only keys at most common objects
	// hold count: one held by more (zeros, padding, shared library code) says nothing of which
	// is a base.
	AnchorHolders(keys []uint64, scale, common, limit int) ([]Hash, error)
	// Similar returns up to limit objects recorded with any of bands, those with the most
	// first, ties by hash.
	Similar(bands []uint64, limit int) ([]Hash, error)

	// AddChunkTable records h's range-check table, opaque to the store. It is a function of
	// h's bytes: adding one again is harmless, and keeps the first. Forget drops it.
	AddChunkTable(h Hash, table []byte) error
	// ChunkTable returns what AddChunkTable recorded for h, nil if nothing.
	ChunkTable(h Hash) ([]byte, error)

	// AddHead records that h, of size bytes, begins with bytes whose identity hash is head: its
	// first 64 KiB, or all of it if shorter. Adding the same row twice is harmless.
	AddHead(head Hash, size int64, h Hash) error
	// Heads returns the objects recorded under head and size by AddHead. Ingest takes no
	// match to mean that a member it is reading is new.
	Heads(head Hash, size int64) ([]Hash, error)

	// Tried returns the analyzer keys recorded as having left h opaque under a hint of kind.
	Tried(h Hash, kind string) ([]string, error)
	// AddTried records that the analyzers named by keys left h opaque under kind.
	AddTried(h Hash, kind string, keys []string) error
	// RewriteTried replaces every key recorded by what key returns for it and its record's
	// kind, returning how many records that changed.
	RewriteTried(key func(kind, key string) string) (int64, error)

	// Note returns the distinct values recorded under namespace ns, for analyzers to recall
	// what earlier objects taught them, such as a password that opened one member.
	Note(ns string) ([]string, error)
	// AddNote records values under ns; recording one already there changes nothing.
	AddNote(ns string, values []string) error
	// DeleteNote removes value from ns; one not there changes nothing.
	DeleteNote(ns, value string) error

	// AddView records v; recording one already there changes nothing.
	AddView(v View) error
	// ReplaceViews makes vs, each of object of, the views of it that any version of the
	// analyzer named has given: together, the others go and those not recorded are added.
	ReplaceViews(of Hash, analyzer string, vs []View) error
	// Views returns the views of h.
	Views(h Hash) ([]View, error)
	// ViewsOf returns the records of h as a view, of whatever objects.
	ViewsOf(h Hash) ([]View, error)
	// ViewRows calls fn for every view recorded; fn must not write to the store.
	ViewRows(fn func(View) error) error

	// SetRef makes name name h. Moved from another object, that is logged (RefLog).
	SetRef(name string, h Hash) error
	// DeleteRef removes name, logging it: ErrNotFound if there is none.
	DeleteRef(name string) error
	// RefLog returns every ref moved to another object or deleted, oldest first, until it is
	// purged. GC takes the old object of one Kept for reached.
	RefLog() ([]RefChange, error)
	// Retention is how long what is deleted can be brought back (DefaultRetention unless
	// set), in the time the store has seen pass: a clock set wrong expires nothing.
	Retention() (time.Duration, error)
	// SetRetention changes it, for what is deleted already too.
	SetRetention(time.Duration) error
	Ref(name string) (Hash, error)
	Refs() (map[string]Hash, error)
	// RefsWithPrefix returns the refs whose names start with prefix, byte for byte, by an
	// index: an empty prefix gives every ref.
	RefsWithPrefix(prefix string) (map[string]Hash, error)
	// RefsOf returns the names of the refs to h, sorted, by an index.
	RefsOf(h Hash) ([]string, error)

	// Pin keeps hs, and whatever builds them, from GC until until, under owner: work in
	// progress, in this process or another, that has not set a ref yet. Pinning a hash its
	// owner has pinned already moves the expiry to until.
	Pin(owner string, hs []Hash, until time.Time) error
	// RenewPins moves the expiry of every pin of owner's to until.
	RenewPins(owner string, until time.Time) error
	// Pinned returns every object pinned beyond now, by any owner.
	Pinned(now time.Time) ([]Hash, error)
	// DropPins takes the write lock and removes pins expired by now, if not at once.
	DropPins(now time.Time) error
}

// DefaultRetention is a new store's Retention.
const DefaultRetention = 30 * 24 * time.Hour

// Reason is why something was deleted: lower-case letters.
type Reason string

const (
	ReasonGC         Reason = "gc"         // nothing reached it
	ReasonPruned     Reason = "pruned"     // a recipe another makes redundant
	ReasonDecomposed Reason = "decomposed" // bytes a recipe now builds
	ReasonPacked     Reason = "packed"     // what a delta replaced
	ReasonRedone     Reason = "redone"     // a recipe a rescan replaced, or did not take
	ReasonDisproven  Reason = "disproven"  // a recipe that built something else
	ReasonUnproven   Reason = "unproven"   // a provisional recipe, whatever deleted it
	ReasonReplaced   Reason = "replaced"   // a file not of its blob's bytes
	ReasonDamaged    Reason = "damaged"    // a blob whose bytes changed in place, found by Verify
)

// TrashKind is what of an object was deleted.
type TrashKind string

const (
	TrashedBlob   TrashKind = "blob"
	TrashedRecipe TrashKind = "recipe"
	TrashedPaths  TrashKind = "paths" // where it was found (Store.AddPath)
	TrashedViews  TrashKind = "views" // of it, or it as one (Store.AddView)
)

// Trashed is one deletion that can be undone.
type Trashed struct {
	Seq     int64
	Kind    TrashKind
	Object  Hash
	Recipe  Hash // a recipe's ID
	Size    int64
	Stored  int64 // on disk
	Why     Reason
	At      time.Time     // by the clock then
	Age     time.Duration // since, as the store counts it (Retention)
	Expired bool          // past the retention
}

// TrashTotals is what trash holds.
type TrashTotals struct {
	Blobs, Recipes int64
	Bytes, Stored  int64     // the blobs' own; what all of it takes on disk
	Oldest         time.Time // zero if there is nothing
}

// RefChange is a ref moved from Old to New, or deleted if New is nil.
type RefChange struct {
	Name string
	Old  Hash
	New  *Hash
	At   time.Time     // by the clock then
	Age  time.Duration // since, as the store counts it (Retention)
	Kept bool          // within the retention
}

// Membership is one entry of a container's member listing: the entries and empty files of the
// ListedRecipe of its recipes, as Recipes orders them.
type Membership struct {
	Container Hash
	Path      string
	Member    Hash  // as ListedMember's
	Size      int64 // the member's
	File      Hash  // as ListedMember's
}

// MemberQuery selects memberships: those whose path holds Sub, case ignored ("" for any), of
// members MinSize to MaxSize bytes (MaxSize negative for no bound).
type MemberQuery struct {
	Sub              string
	MinSize, MaxSize int64
}

// Holds reports whether m is one q selects.
func (q MemberQuery) Holds(m Membership) bool {
	return strings.Contains(strings.ToLower(m.Path), strings.ToLower(q.Sub)) && m.Size >= q.MinSize && (q.MaxSize < 0 || m.Size <= q.MaxSize)
}

// MemberIndex is a Store that indexes containers' members and refs' names for search,
// rather than having them walked from the refs. No fn reads the store: each call holds one of
// its Readers, which enough of them at once would wait for forever.
type MemberIndex interface {
	// MembersMatching calls fn with each membership q selects until fn returns false: largest
	// first when q.Sub is empty, else in no order.
	MembersMatching(q MemberQuery, fn func(Membership) bool) error
	// MembersComplete reports whether MembersMatching has every container's members as its
	// recipes list them now. It may not while a store an older build wrote to is brought up to
	// date, in the background once open for writing. Ask before searching: once complete, it
	// stays so unless an older build writes to the store again.
	MembersComplete() (bool, error)
	// NamesMatching calls fn with each distinct name that holds sub, case ignored, once each,
	// until fn returns false. A name is of a file or a directory in a container: EachName's
	// of its members' paths, but for those Apart. fn does not write to the store, nor
	// MembersNamed's.
	NamesMatching(ctx context.Context, sub string, fn func(name string) bool) error
	// MembersNamed calls fn with each file and directory called exactly one of names, in no
	// order, until fn returns false. A directory is given once a container, with Dir set.
	MembersNamed(ctx context.Context, names []string, fn func(HeldMember) bool) error
	// NamesComplete is MembersComplete for NamesMatching and MembersNamed, which are complete
	// later: until then containers are left out of them.
	NamesComplete() (bool, error)
	// MembershipsOf returns where h is a member. The empty file is everywhere: 34,000 places
	// in a store of 10M members.
	MembershipsOf(h Hash) ([]Membership, error)
	// RefsMatching calls fn with each ref whose name holds s, case ignored, in no order, until
	// fn returns false.
	RefsMatching(s string, fn func(name string, h Hash) bool) error
	// IDsWithPrefix returns up to limit members and refs' objects whose identity hash starts
	// with the hex digits prefix, sorted.
	IDsWithPrefix(prefix string, limit int) ([]Hash, error)
}

// PrefixRange is the identity hashes starting with the hex digits prefix, as the least and
// the greatest.
func PrefixRange(prefix string) (lo, hi Hash, err error) {
	if len(prefix) == 0 || len(prefix) > 2*len(lo) {
		return lo, hi, fmt.Errorf("reassemble: %d hex digits", len(prefix))
	}
	if err := decodeHex(lo[:], prefix+strings.Repeat("0", 2*len(lo)-len(prefix))); err != nil {
		return lo, hi, err
	}
	err = decodeHex(hi[:], prefix+strings.Repeat("f", 2*len(hi)-len(prefix)))
	return lo, hi, err
}

// FirstMembers is the entries and empty files of rs's ListedRecipe: what MemberIndex lists of
// their target, but for File, which a store sets.
func FirstMembers(rs []*Recipe) []Membership {
	r := ListedRecipe(rs)
	if r == nil {
		return nil
	}
	var out []Membership
	for _, e := range r.Meta.Entries {
		if e.Input >= 0 && e.Input < len(r.Inputs) {
			m := Membership{Container: r.Target.ID, Path: e.Path, Size: r.Inputs[e.Input].Size()}
			if ref := r.Inputs[e.Input].Ref; ref != nil {
				m.Member = ref.ID
			}
			out = append(out, m)
		}
	}
	for _, e := range r.Meta.Empty {
		out = append(out, Membership{Container: r.Target.ID, Path: e.Path})
	}
	return out
}

// BlobChecker is a Store whose blobs may be recorded and yet not there, as one with files of
// its own is: what is about to be deleted, or not stored, for a blob's sake is checked first.
type BlobChecker interface {
	// DamagedBlobs returns those of hs, or of every blob if hs is nil, recorded as blobs whose
	// files are missing or not of the size recorded. It reads none: bytes changed in place are
	// Verify's to find, which moves them to trash.
	DamagedBlobs(ctx context.Context, hs []Hash) (map[Hash]bool, error)
	// StoredBlob reports whether h is a blob, and not damaged, at the cost of one lookup.
	StoredBlob(h Hash) (bool, error)
}

// TrashFinder is a Store whose trash can hold what its index does not know of.
type TrashFinder interface {
	// FindTrash adds that to Trash, its retention starting again, and returns how much it was.
	FindTrash(ctx context.Context) (int, error)
}

// Generation identifies a state of a store's blobs and recipes: equal generations, equal
// answers to BlobSize, Recipes and LookupForPlan.
type Generation [2]uint64

// RecipeChanger is a Store that says what changed since a caller last asked, whoever changed
// it, across restarts: for what is derived from objects' recipes and kept elsewhere.
type RecipeChanger interface {
	// RecipesChanged returns objects whose recipes changed after change number after (0:
	// since the store began to count), oldest first, at most limit, and the number to pass
	// next time: after itself if there are none. An object is given once, at its latest
	// change, and one since removed too. Recipes that change only how an object is stored
	// (Recipe.StorageOnly) do not count.
	//
	// What it has returned survives a power loss; a commit it has not may not. So save what
	// was derived from an object only after a later call has not returned it.
	RecipesChanged(ctx context.Context, after int64, limit int) (ids []Hash, last int64, err error)
}

// MetaReplacer is a Store that can replace a stored recipe's Meta, which is not part of its ID.
type MetaReplacer interface {
	// ReplaceMeta makes m the meta of target's recipe id: ErrNotFound if it has none such.
	ReplaceMeta(target, id Hash, m *Meta) error
}

// RecipeSummarizer is a Store that walks every recipe's summary, for Rescan, Stats, GC and
// pack, faster than AllRecipes decodes each whole: 267,593 recipes took 80 s.
type RecipeSummarizer interface {
	// RecipeSummaries calls total with how many recipes there are, then fn for each, from one
	// goroutine, in AllRecipes' order, until ctx is done. fn does not write to the store.
	RecipeSummaries(ctx context.Context, total func(int64), fn func(*RecipeSummary) error) error
}

// Readers is a Store that serves only so many reads at once.
type Readers interface {
	Readers() int
}

// Generationer is a Store that says when its blobs or recipes may have changed, by anyone:
// an archive then keeps its lookups for planning from one plan to the next.
type Generationer interface {
	Generation() (Generation, error)
}

// PlanChanger is a Generationer that knows what changed: an archive then drops only that from
// what it keeps for planning.
type PlanChanger interface {
	Generationer
	// PlanChanges returns every object whose blob or recipes changed from one generation to
	// another, later one; ok is false if it does not know them all.
	PlanChanges(from, to Generation) (changed []Hash, ok bool)
	// Uncommitted is whether reads through this handle may see writes not committed, which
	// others do not and a rollback takes back: its generations are then its own.
	Uncommitted() bool
}

// PlanLookup is a Store that answers planning's lookups for many objects in one call: a
// build of a container plans every member, two lookups each (8,000 members: 0.4 s, one
// statement at a time).
type PlanLookup interface {
	// LookupForPlan returns, for those of hs stored as blobs, their sizes, and for those
	// with recipes, their recipes, as BlobSize and Recipes give them.
	LookupForPlan(hs []Hash) (sizes map[Hash]int64, recipes map[Hash][]*Recipe, err error)
}

// NoteChecker is a Store that looks one note up without reading its namespace.
type NoteChecker interface {
	// HasNote is whether value is recorded under ns.
	HasNote(ns, value string) (bool, error)
}

// Batcher is a Store that can commit a group of writes at once, which is much cheaper than
// one commit each. Archive batches each ingest, and each object a rescan or pack handles.
// Reads inside fn see its writes; if fn fails, none of them is kept.
type Batcher interface {
	Batch(fn func() error) error
}

// ScopedBatcher is a Store that can run work in a batch of its own, beside other work: fn
// gets a view of the store whose writes commit or roll back with fn's result alone. The view
// is a Checkpointer for its own batch, and a ScopedBatcher whose BatchScope, called inside
// its batch, runs fn in that batch. Writes through the store itself are in no such batch.
type ScopedBatcher interface {
	BatchScope(fn func(Store) error) error
}

// SoonPinner is a Store that can pin without waiting for its write lock: a pin PinSoon takes
// is in Pinned at once in this process, and written for other processes' GC shortly after.
type SoonPinner interface {
	PinSoon(owner string, hs []Hash, until time.Time)
}

// Yielder is a Checkpointer that says when its open batch holds up another writer, which a
// Checkpoint then lets in.
type Yielder interface {
	Checkpointer
	Wanted() <-chan struct{}
	// Turn is how long the open batch has held up others' writes, and how long since it last
	// wrote; both 0 if it holds up none.
	Turn() (held, idle time.Duration)
}

// Checkpointer is a Batcher that can commit an open batch's writes so far, keeping it open.
type Checkpointer interface {
	Checkpoint() error
}

// OrphanRemover is a Store whose scratch space outlives a process that is killed.
type OrphanRemover interface {
	// RemoveOrphans frees what processes now dead left there, and nothing of a live one's.
	RemoveOrphans() error
}

// TempFile is a store's scratch space: a file on disk, or a buffer in memory.
type TempFile interface {
	io.Writer
	io.ReaderAt
	// Discard frees it. It is safe to call after AdoptBlob, and more than once.
	Discard() error
}

// Blob is a stored object's bytes.
type Blob interface {
	io.Reader
	io.ReaderAt
	io.Closer
	Size() int64
}

// View records that object ID is a view of object Of: content an analyzer (By) derived from
// it, named Name, that no recipe takes as an input (Emitter.View).
type View struct {
	Of, ID   Hash
	Name, By string
}

// ByAny reports whether some version of the analyzer named gave v.
func (v View) ByAny(analyzer string) bool {
	id, err := ParseOpID(v.By)
	return err == nil && id.Name == analyzer
}

// ValidRefName reports why name cannot be a ref, or nil. A ref is a slash-separated path
// (fs.ValidPath: UTF-8, no empty, "." or ".." element, no leading or trailing slash) with no
// control character, newline and NUL included: refs are printed one a line, and laid out on
// disk by the tree package. Dots inside an element, spaces, and any other characters are
// allowed.
func ValidRefName(name string) error {
	if !fs.ValidPath(name) || name == "." {
		return fmt.Errorf("bad ref name %q: not a clean relative path", name)
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("bad ref name %q: control character", name)
	}
	return nil
}

// Totals are a store's blobs in sum.
type Totals struct {
	Blobs int64 // how many
	Bytes int64 // their own bytes
	// Stored is what they take on disk, compressed where they are. It counts only blobs whose
	// stored size is known: Unknown of them (a store from before sizes were kept) are not in
	// it until Archive.CompleteTotals takes them.
	Stored  int64
	Unknown int64
}

// Incomplete reports whether Stored leaves out blobs.
func (t Totals) Incomplete() bool { return t.Unknown > 0 }

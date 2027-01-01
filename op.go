package reassemble

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

// Speed is an op's estimated cost: startup latency plus output bytes over throughput.
type Speed struct {
	Throughput float64 // output bytes per second
	Startup    time.Duration
}

// Seconds estimates how long building n bytes takes.
func (s Speed) Seconds(n int64) float64 {
	return s.Startup.Seconds() + float64(n)/s.Throughput
}

// Input is one input as an op reads it.
type Input interface {
	Size() int64
	// Open reads the input from the start, once.
	Open() (io.ReadCloser, error)
	// OpenRange reads [off, off+n), without building what comes before it if the input is
	// built on demand. n is clamped to the input's end; a range at or past the end gives an
	// empty reader. Negative bounds are an error.
	OpenRange(off, n int64) (io.ReadCloser, error)
	// ReaderAt reads it at random. For an input that is not stored as bytes, the first call
	// starts building it to a temporary file, and a read waits for the bytes it wants.
	ReaderAt() (io.ReaderAt, error)
	// Stored reports whether ReaderAt is cheap: the bytes are on disk or inline.
	Stored() bool
}

// Env is what the archive lends an op while it builds.
type Env interface {
	CreateTemp() (TempFile, error)
}

// Op builds bytes from inputs and params. A released op version is frozen: for the same
// params and inputs it writes the same bytes forever, so that every recipe naming it builds.
// Any change that could alter one output byte is a new version.
type Op interface {
	ID() OpID
	// Estimate is the op's speed until real builds are measured.
	Estimate() Speed
	// Check rejects params and input sizes this version cannot build, without building.
	Check(params json.RawMessage, inputs []int64, size int64) error
	// Build writes exactly size bytes, the target's length, to w.
	Build(ctx context.Context, env Env, params json.RawMessage, inputs []Input, size int64, w io.Writer) error
}

// Describer is an Op that says in a few words, for people, how it makes what it makes.
type Describer interface {
	Describe() string
}

// Random is an op that serves its output at offsets without writing it whole: an input it
// builds is read through ReaderAt, not built to a temporary file first, which for a 580 MB
// database read page by page was half of verifying it. What it serves is checked only by
// the object built from it, so a build checking every object's hash writes it whole.
type Random interface {
	// ReaderAt reads the output at offsets, safe for concurrent use, until release; the
	// inputs stay the caller's to close.
	ReaderAt(ctx context.Context, env Env, params json.RawMessage, inputs []Input, size int64) (ra io.ReaderAt, release func() error, err error)
}

// Ranged is an op that builds a range of its output without building what comes before it:
// a resumed download, an HTTP range request. BuildRange writes exactly n bytes, [off,
// off+n) of the output, to w; it asks its inputs for ranges with OpenRange. What it wrote is
// counted as it goes: offering more than n bytes, offering fewer, or having the caller
// take fewer is an error at the end of the build (Archive.buildRange). What the bytes are
// is still checked only by a whole build, as Random's, so a build checking every object's
// hash writes it whole.
type Ranged interface {
	BuildRange(ctx context.Context, env Env, params json.RawMessage, inputs []Input, size, off, n int64, w io.Writer) error
}

// RangeCoster is a Ranged op that says what a range read costs, and what the archive's cache
// keeps for the next one, for docs/capabilities.md.
type RangeCoster interface {
	RangeCost() string
}

// Decoder is an op that can build its output without being told its size: a view by it
// (Emitter.View) is decoded so. Decode writes the output of params over inputs to w, and
// returns aux, if not nil, for the view's recipe to take as one more input after inputs:
// an index its later builds read ranges by. Build of those inputs must give what Decode
// wrote.
type Decoder interface {
	Decode(ctx context.Context, env Env, params json.RawMessage, inputs []Input, w io.Writer) (aux []byte, err error)
}

// Encoding is an op whose output is its first input encoded, compressed or encrypted: browsing
// (packages tree and browse) shows that input in the output's place.
type Encoding interface {
	Encodes()
}

// Parallel is an op, analyzer or differ that uses several cores on one object: Parallel says
// what runs on them, for docs/capabilities.md.
type Parallel interface {
	Parallel() string
}

// Hint is what a parent knows about a child it emits.
type Hint struct {
	Path string // its name in the container
	Kind string // what the container says its bytes are, such as "deflate"; "" if unknown
	// Synthetic says the child is made up by decomposing, not a file its container holds
	// (a database's decompressed pages, its rows' plain text, a member's compressed bytes):
	// it gets no aliases.
	Synthetic bool
	// Data says the child is to be stored as it is, not looked into: an op's input no
	// analyzer could open (a database's rows' plain text, end to end), kept at Path for
	// pack, unlike Raw.
	Data bool
	// Part says the child's content, once decoded, is a part of a file, not one: an analyzer
	// that decodes the child emits it as Synthetic. Not recorded.
	Part bool
	// End, if set, is told where the child's content ends by an analyzer that decodes to it:
	// for deflate, the byte after the stream's final block. A container that could only guess
	// the child's extent learns the real one from the child's own decode, not a second one.
	// It may be called more than once, always with the same value, late (a retry), or never
	// (the child was stored already, or its analysis failed before the end). Not recorded.
	End func(n int64)
	// Group, if set, is shared by objects likely made by one encoder, such as one archive's
	// members (NewGroup): an analyzer may carry what it learned of one to the next, as deflate
	// does a stream's fitted parameters. Not recorded.
	Group string
}

var groups atomic.Int64

// NewGroup returns a Hint.Group no other call returns in this process.
func NewGroup() string { return "g" + strconv.FormatInt(groups.Add(1), 10) }

// Object is the bytes an analyzer inspects.
type Object interface {
	io.ReaderAt
	Size() int64
	Digests() Digests
	Hint() Hint // what its container said about it
}

// Parted is an Object that may be known to be parts joined end to end (Archive.Join), as a
// split zip is: its offsets count from the start of the part they name.
type Parted interface {
	// Parts returns the sizes of the parts in order, for each way it was cut that is known.
	Parts() [][]int64
}

// Emitter is how an analyzer turns parts of its object into recipe inputs.
type Emitter interface {
	// Child ingests r as an object, analyzing it in turn, and returns the input that refers
	// to it. Pass an *io.SectionReader of the object where possible.
	Child(r io.Reader, hint Hint) (InputSpec, error)
	// ChildAsync is Child, run alongside the analyzer and its other children once the archive
	// has a slot free (WithConcurrency), or by whoever waits for it before then. It returns a function that
	// waits for the child and gives its input; r must stay readable until then, as an
	// *io.SectionReader of the object does. Children an analyzer leaves unwaited are cancelled
	// when it returns an error, and waited for either way.
	ChildAsync(r io.Reader, hint Hint) func() (InputSpec, error)
	// Raw stores r as an object without analyzing it, for bytes such as headers that only
	// make sense to the container.
	Raw(r io.Reader) (InputSpec, error)
	// View records content derived from the object being analyzed, as a decoder for a format
	// we cannot encode gives, as a view of it, ingested and analyzed in turn. hint.Path names
	// it. The object is never built from a view.
	//
	// With op, a Decoder, r must be nil: the archive decodes the object by op(params) itself,
	// in one pass, so the view's recipe is the op's own output and needs no build to check.
	// Its bytes are not kept: it is decoded again when read. Without (a zero OpID), r is the
	// view, its bytes are stored, and it is the analyzer's word, recorded with its ID.
	// Views are found by Lookup like any object and kept while their object is. An analyzer
	// may give views and a proposal, or views and leave the object opaque. Once it succeeds,
	// its views replace those any version of it gave the object before; if it fails, those of
	// another version stay, and its own are recorded only if there are none.
	View(r io.Reader, hint Hint, op OpID, params any) (InputSpec, error)
	// Data returns an inline input; b must be at most MaxInline bytes. Not for a file: a
	// proposal that lists or decodes to one inline is refused.
	Data(b []byte) (InputSpec, error)
	// Known returns stored objects with this digest, so an analyzer whose container lists
	// member digests can reference them without extracting.
	//
	// What a container declares is never trusted: a zip's CRC and sizes may be zero, differ
	// between its headers, or be false. A declared value is only a lookup key, never
	// recorded as an alias (aliases are computed from bytes). A match by a short checksum
	// (IsShort) is a candidate, which may be one of several: it must be confirmed by the
	// identity hash of the bytes actually read before anything relies on it.
	Known(d Digest) ([]InputSpec, error)
	// Remember records values under an analyzer-chosen namespace, to Recall later: a found
	// zip password, say, worth trying on other members. Recorded in the store, not in any
	// secrets file. Recall in the same ingest sees them, so one package's password is reused
	// across its members.
	Remember(ns string, values ...string) error
	// Recall returns what Remember recorded under ns, in no particular order.
	Recall(ns string) ([]string, error)
	// HoldForProof reserves keeping the object's bytes, size of them, until a later full
	// build proves a Provisional proposal: true if granted, and the analyzer may skip
	// proving it now. Ungranted, or for a proposal not Provisional, nothing is kept.
	HoldForProof(size int64) bool
}

// Proposal is an analyzer's claim of how its object is built. The archive builds and
// verifies it before storing it.
type Proposal struct {
	Op      OpID
	Params  any // marshaled with encoding/json, then made canonical
	Inputs  []InputSpec
	Entries []Entry
	Empty   []EmptyFile
	// Verified says the analyzer built the object from exactly Inputs with Op's own code
	// and compared every byte with it, so ingest need not build it again (unless
	// WithRebuildAll): for an op as costly as preflate, checking frames as analysis makes
	// them overlaps what a build after would add. Set it only on that proof.
	Verified bool
	// Provisional says the analyzer checked the proposal only in part, having been granted
	// a hold (Emitter.HoldForProof): ingest keeps the object's bytes and stores the recipe
	// provisional. Reads build through it, compared with those bytes, which a mismatch
	// serves instead: a whole read, or reads covering every range table group, prove it and
	// release them; a mismatch drops it.
	Provisional bool
}

// Analyzer proposes how an object is built from parts. Analyzers are not frozen: their
// proposals are verified before they are stored, and their versions are provenance only.
// Analyze may run on several objects at once, so an analyzer must be safe for concurrent use.
type Analyzer interface {
	ID() OpID
	// Sniff reports whether Analyze is worth trying, from the first bytes, size and hint.
	Sniff(head []byte, size int64, hint Hint) bool
	// Analyze returns nil and no error for an object it only observes (what it emitted, such
	// as notes, stays): nothing is rejected, and the analyzers after it still try.
	Analyze(ctx context.Context, obj Object, emit Emitter) (*Proposal, error)
}

// Confirmer is an Analyzer that can check, emitting nothing, that bytes it sniffs as its
// format are that format through to their end: what a sniff of their head only guesses.
type Confirmer interface {
	Confirm(r io.ReaderAt, size int64) bool
}

// Rechecker is an Analyzer that can say of a recipe it proposed whether it would propose it
// now, from the recipe and its inputs alone: no secrets, nothing rebuilt. input opens one
// of the recipe's inputs. Without full it reads only a head: settled false says only reading
// on could tell. With full it always settles.
type Rechecker interface {
	Recheck(ctx context.Context, r *Recipe, input func(i int) (io.ReaderAt, int64, error), full bool) (ok, settled bool, err error)
}

// Reconsiderer is an Analyzer that chooses between readings of an object its rebuild cannot
// tell apart, such as a cipher's IV, and can say of a recipe it proposed how it would choose
// now, from the recipe and its inputs' heads alone: better says another reading it has now
// is, guess that none is and nothing shows the recipe's is right.
type Reconsiderer interface {
	Reconsider(ctx context.Context, r *Recipe, input func(i int) (io.ReaderAt, int64, error)) (better, guess bool, err error)
}

// Streamer is an Analyzer that can also take its object as a stream, read once, and report
// how it is laid out. Spans cover the object in order, without gaps or overlaps.
//
// When the analyzer ingest would try first is a Streamer, ingest reads the object once
// through Stream, at any depth, and assembles a splice@1 of the spans itself: members become
// inputs, the rest residue. The member spans must be what Analyze would emit, in order and
// with the same entries, so that the recipe is the same either way. Ingest reads a member's
// entry when Stream returns, or once the member is read if its span is Final: until then the
// streamer may fill it in, as zip does from the central directory at the end. A member's span
// should be reported before its bytes are read from r; bytes read before their span, a
// member's or the container's own, are held, up to 64 MiB. Stream may leave the end of r
// unread once its spans reach size. If it fails, ingest analyzes the object with Analyze
// instead.
//
// size is -1 for an object whose length is known only once r ends, such as a child read
// from a pipe: the streamer then reads r to its end for its last span. Ingest picked the
// streamer by a Sniff given a lower bound of the size, and checks the pick once it is known.
type Streamer interface {
	Stream(ctx context.Context, r io.Reader, size int64, span func(Span) error) error
}

// Foreteller is a Streamer of containers that say near their end where all their files are. For one
// that can be read at offsets, Foretell gives about where its spans will end, in order, before
// Stream begins: to show what is to come, and for nothing else.
type Foreteller interface {
	Foretell(r io.ReaderAt, size int64) ([]int64, error)
}

// Relister is an Analyzer of containers whose earlier versions listed fewer of their files
// (Meta's Entries and Empty) than it does, laying them out the same: Archive.Relist brings
// their recipes up to date. It runs Analyze over what the recipe alone lays out, members read
// as zeros but for those of at most RelistReads bytes, so Analyze must read no more of them,
// and must emit each member it lists, under its entry's path and kind.
type Relister interface {
	// Relists returns the versions, from up to but not including to, whose recipes lack only
	// what version to lists.
	Relists() (from, to int)
	// Structure reports whether an entry of kind is of the container's own bytes, which
	// Analyze reads, not a member's.
	Structure(kind string) bool
}

// Unread is an Object whose members are zeros where Analyze must not rely on them: what Relist
// has a Relister read. One that would lay it out otherwise by its members fails, and Rescan
// analyzes the object in full.
type Unread interface{ Unread() }

// RelistReads is the largest member Relist reads.
const RelistReads = 64

// Viewer is an Analyzer that gives views of an object (Emitter.View) once its recipe for it is
// stored, on either path: a Streamer sees its object only in passing, and a view with a
// decode op is checked against the whole object.
type Viewer interface {
	Views(ctx context.Context, obj Object, emit Emitter) error
}

// Span is a run of a streamed object's bytes. One with a Member and no length is a file with
// no bytes there: its Off is ignored, and it may come at any point until Stream returns.
type Span struct {
	Off, Len int64
	Member   *Entry // nil: the container's own bytes (headers, padding, directory)
	// Final says Member is complete as reported: ingest may analyze the member as soon as
	// its bytes are read, while the rest of the container still streams.
	Final bool
	// Link is, for a Member with no length, the Member of an earlier span whose file it is a
	// hard link to: an entry of the same input, or empty if that is. nil: it is empty.
	Link *Entry
}

// Role is what an analyzer's decomposition is for.
type Role int

const (
	// Expose decomposes into children at least one of which is a real file (a container's
	// members, a stream's plain text, a decryption): what makes a package browsable, and
	// dedups files across packages. An analyzer is Expose unless it says otherwise.
	Expose Role = iota
	// Compact decomposes into synthetic children only, to save space (a ZIPVFS file's plain
	// database, a database's rows): safe to defer, as pack's deltas are.
	Compact
)

// Roler is an Analyzer that says its Role.
type Roler interface {
	Role() Role
}

// RoleOf is an's Role.
func RoleOf(an Analyzer) Role {
	if r, ok := an.(Roler); ok {
		return r.Role()
	}
	return Expose
}

// Effort is how far ingest decomposes; what it skips is left untried, for a later rescan
// at greater effort (reassemble compact).
type Effort int

const (
	EffortFull   Effort = iota // every analyzer, as far as it goes: the default
	EffortExpose               // Expose analyzers only: every real file found, nothing compacted
	EffortStore                // none: files stored as they are
)

// ParseEffort reads full, expose or store.
func ParseEffort(s string) (Effort, error) {
	switch s {
	case "full", "":
		return EffortFull, nil
	case "expose":
		return EffortExpose, nil
	case "store":
		return EffortStore, nil
	}
	return 0, fmt.Errorf("reassemble: effort %q: want full, expose or store", s)
}

func (e Effort) String() string { return [...]string{"full", "expose", "store"}[e] }

// Fingerprinter is an Analyzer whose results depend on more than its version, such as a
// keyring. An object it left opaque is tried again once its fingerprint changes; an object
// it already decomposed keeps its recipe and is not revisited.
type Fingerprinter interface {
	Fingerprint() string
}

// SniffVersioner is an Analyzer that numbers what its Sniff accepts apart from its version,
// raising SniffVersion only when that changes: a Consulter then re-tries what it left opaque
// for what this one knows. Without it, 1.
type SniffVersioner interface {
	SniffVersion() int
}

// SniffKey names what an's Sniff accepts: its name and SniffVersion, not its version.
func SniffKey(an Analyzer) string {
	v := 1
	if s, ok := an.(SniffVersioner); ok {
		v = s.SniffVersion()
	}
	return fmt.Sprintf("%s~sniff%d", an.ID().Name, v)
}

// formerIDLists is ans's IDs, sorted, at every combination of their versions to date: what
// a fingerprint that folded in IDs, before SniffKey, may have folded in for ans. No SniffVersion
// had been raised then, so one raised since leaves out the versions it came with, one a raise, the
// latest ones at the latest. Past maxFormerLists combinations, only the current IDs.
func formerIDLists(ans []Analyzer) [][]string {
	lists := [][]string{nil}
	for _, an := range ans {
		id := an.ID()
		if s, ok := an.(SniffVersioner); ok {
			id.Version = max(id.Version-(s.SniffVersion()-1), 1)
		}
		if len(lists)*id.Version > maxFormerLists {
			id.Version = 1
			lists = [][]string{nil}
			for _, an := range ans {
				lists[0] = append(lists[0], an.ID().String())
			}
			break
		}
		var next [][]string
		for _, l := range lists {
			for v := 1; v <= id.Version; v++ {
				next = append(next, append(slices.Clone(l), OpID{Name: id.Name, Version: v}.String()))
			}
		}
		lists = next
	}
	for _, l := range lists {
		slices.Sort(l)
	}
	return lists
}

const maxFormerLists = 4096

// KindFingerprinter is an Analyzer whose results, for objects of some hint kinds, depend on
// more than its version, such as a backend it calls: an object of such a kind it left opaque
// is tried again once that kind's fingerprint changes. Tried records are kept by kind, so
// objects of other kinds, which it declines, are not reopened. "" adds nothing to the key.
type KindFingerprinter interface {
	KindFingerprint(kind string) string
}

// FingerprintedKinds is a KindFingerprinter that lists the kinds with a fingerprint. Without
// it, RescanOwed does not see one change, and Untried is always yes.
type FingerprintedKinds interface {
	KindFingerprinter
	FingerprintedKinds() []string
}

// NoteReader reads what analyzers have remembered in the store (Emitter.Remember).
type NoteReader interface {
	Note(ns string) ([]string, error)
}

// Refresher is an Analyzer whose fingerprint reflects store notes, such as passwords it
// found on earlier objects. The archive refreshes it at the start of each ingest and
// rescan, so a value remembered in an earlier run busts the cache for objects left opaque
// before it was known, and only for those.
type Refresher interface {
	Refresh(NoteReader) Analyzer
}

// analyzerKey names what an analyzer is recorded as having tried: its ID, and its
// fingerprint if it has one.
func analyzerKey(an Analyzer) string {
	k := an.ID().String()
	if f, ok := an.(Fingerprinter); ok {
		k += "#" + f.Fingerprint()
	}
	return k
}

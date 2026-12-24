package reassemble

import (
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"time"
)

// aliasCheckpointFrom is the smallest object whose hashing for aliases is journaled, so that
// a pass stopped midway resumes; aliasCheckpointEvery is how often: what a crash loses. A
// pass canceled journals as it stops.
var (
	aliasCheckpointFrom  int64 = 1 << 30
	aliasCheckpointEvery       = time.Minute
)

// aliasRecordVersion is of aliasRecord and the states in it; it is in the journals' keys.
const aliasRecordVersion = 1

// aliasRecord is the hashers of an object once each took exactly its first Off bytes.
type aliasRecord struct {
	Version int
	ID      Hash
	Size    int64
	Off     int64
	Hash    HashAlgo
	Kinds   []DigestKind
	States  [][]byte // the identity hash's, then Kinds'
	Stored  bool     // the bytes were all the store's: false in records from before it was kept
}

// encode is r's JSON after its SHA-256: the identity checked at the end says nothing of the
// other hashers' states.
func (r *aliasRecord) encode() ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return append(sum[:], b...), nil
}

func decodeAliasRecord(b []byte) (*aliasRecord, error) {
	if len(b) < sha256.Size || sha256.Sum256(b[sha256.Size:]) != [sha256.Size]byte(b[:sha256.Size]) {
		return nil, errors.New("checksum mismatch")
	}
	r := new(aliasRecord)
	if err := json.Unmarshal(b[sha256.Size:], r); err != nil {
		return nil, err
	}
	if len(r.States) != 1+len(r.Kinds) {
		return nil, fmt.Errorf("%d states for %d kinds", len(r.States), len(r.Kinds))
	}
	return r, nil
}

// aliasCheckpoint journals one object's hashing. A nil one does nothing.
type aliasCheckpoint struct {
	ctx   context.Context
	a     *Archive
	want  Digests
	kinds []DigestKind
	// js take records in turn, each replacing the journal's last, so that a crash while one
	// is written leaves the other.
	js     [2]Journal
	next   int
	rec    *aliasRecord // to resume from
	stored bool         // all hashed so far was the store's
	at     int64        // the latest record's offset
	last   time.Time
	failed bool
}

func (a *Archive) aliasJournals(h Hash) (js [2]Journal, err error) {
	s, ok := a.root.(Journals)
	if !ok {
		return js, nil
	}
	for i, slot := range []string{"a", "b"} {
		j, err := s.Journal(fmt.Sprintf("alias-%d-%s-%s", aliasRecordVersion, h, slot))
		if err != nil || j == nil {
			if i > 0 {
				js[0].Close()
			}
			return [2]Journal{}, err
		}
		js[i] = j
	}
	return js, nil
}

// openAliasCheckpoint is the checkpoint of hashing want for kinds: nil if it is too small, its
// store keeps no journals, or another pass holds its. A record resumes if it has every one
// of kinds.
func (a *Archive) openAliasCheckpoint(ctx context.Context, want Digests, kinds []DigestKind) *aliasCheckpoint {
	if want.Size < aliasCheckpointFrom {
		return nil
	}
	js, err := a.aliasJournals(want.ID)
	if err != nil {
		a.logf("%s: alias checkpoint: %v", want.ID, err)
	}
	if js[0] == nil {
		return nil
	}
	c := &aliasCheckpoint{ctx: ctx, a: a, want: want, kinds: kinds, js: js}
	for i, j := range js {
		b, err := j.Next()
		if err != nil {
			continue
		}
		r, err := decodeAliasRecord(b)
		if err == nil {
			err = c.usable(r)
		}
		if err != nil {
			a.logf("%s: alias checkpoint not used: %v", want.ID, err)
			continue
		}
		if c.rec == nil || r.Off > c.rec.Off {
			c.rec, c.at, c.next = r, r.Off, 1-i
		}
	}
	return c
}

// usable is why r cannot resume c's hashing, nil if it can.
func (c *aliasCheckpoint) usable(r *aliasRecord) error {
	switch {
	case r.Version != aliasRecordVersion:
		return fmt.Errorf("version %d", r.Version)
	case r.ID != c.want.ID || r.Size != c.want.Size || r.Hash != c.a.id:
		return errors.New("of another object")
	case r.Off <= 0 || r.Off > r.Size:
		return fmt.Errorf("at %d of %d bytes", r.Off, r.Size)
	}
	for _, k := range c.kinds {
		if !slices.Contains(r.Kinds, k) {
			return fmt.Errorf("without %s", k)
		}
	}
	return c.load(r, newAliasHasher(c.a.id, c.kinds, c.want.Size, 0, nil))
}

func (c *aliasCheckpoint) load(r *aliasRecord, ah *aliasHasher) error {
	for i, h := range ah.hs {
		s := 0
		if i > 0 {
			s = 1 + slices.Index(r.Kinds, c.kinds[i-1])
		}
		u, ok := h.(encoding.BinaryUnmarshaler)
		if !ok {
			return fmt.Errorf("%T keeps no state", h)
		}
		if err := u.UnmarshalBinary(r.States[s]); err != nil {
			return err
		}
	}
	ah.m.n = r.Off
	return nil
}

// resume sets ah, new, to the record's state, and returns how far that is, and whether all
// ah takes is the store's, if what it takes from here is.
func (c *aliasCheckpoint) resume(ah *aliasHasher, stored bool) (int64, bool) {
	if c == nil {
		return 0, stored
	}
	c.last, c.stored = time.Now(), stored
	if c.rec == nil {
		return 0, stored
	}
	c.stored = stored && c.rec.Stored
	if err := c.load(c.rec, ah); err != nil { // usable loaded it
		panic(err)
	}
	return c.rec.Off, c.stored
}

// save journals ah, once each of its hashes has taken all that was written.
func (c *aliasCheckpoint) save(ah *aliasHasher) {
	if c == nil || c.failed || ah.m.n <= c.at {
		return
	}
	err := func() error {
		ah.m.wait()
		r := aliasRecord{Version: aliasRecordVersion, ID: c.want.ID, Size: c.want.Size, Off: ah.m.n, Hash: c.a.id, Kinds: c.kinds, Stored: c.stored}
		for _, h := range ah.hs {
			s, err := marshalHash(h)
			if err != nil {
				return err
			}
			r.States = append(r.States, s)
		}
		b, err := r.encode()
		if err != nil {
			return err
		}
		j := c.js[c.next]
		if err := j.Keep(0); err != nil {
			return err
		}
		return j.Append(b)
	}()
	if err != nil {
		c.failed = true
		c.a.logf("%s: alias checkpoint: %v", c.want.ID, err)
		return
	}
	c.at, c.next, c.last = ah.m.n, 1-c.next, time.Now()
}

// restart drops the records: the hashing starts over.
func (c *aliasCheckpoint) restart() {
	if c == nil {
		return
	}
	c.rec, c.at = nil, 0
	for _, j := range c.js {
		if err := j.Keep(0); err != nil {
			c.failed = true
			c.a.logf("%s: alias checkpoint: %v", c.want.ID, err)
		}
	}
}

// end lets go of the journals, kept for a later pass or removed.
func (c *aliasCheckpoint) end(keep bool) {
	if c == nil {
		return
	}
	for _, j := range c.js {
		if keep {
			j.Close()
		} else {
			j.Remove()
		}
	}
}

// writer passes what is written on to w, which writes to ah, journaling as it goes and
// stopping once the pass is canceled.
func (c *aliasCheckpoint) writer(w io.Writer, ah *aliasHasher) io.Writer {
	if c == nil {
		return w
	}
	return &checkpointWriter{c, w, ah}
}

type checkpointWriter struct {
	c  *aliasCheckpoint
	w  io.Writer
	ah *aliasHasher
}

func (w *checkpointWriter) Write(p []byte) (int, error) {
	if err := w.c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := w.w.Write(p)
	if err == nil && time.Since(w.c.last) >= aliasCheckpointEvery {
		w.c.save(w.ah)
	}
	return n, err
}

// removeAliasJournals removes h's journals, unless a pass holds them.
func (a *Archive) removeAliasJournals(h Hash) {
	js, err := a.aliasJournals(h)
	if err != nil {
		a.logf("%s: alias checkpoint: %v", h, err)
	}
	for _, j := range js {
		if j != nil {
			j.Remove()
		}
	}
}

func marshalHash(h hash.Hash) ([]byte, error) {
	m, ok := h.(encoding.BinaryMarshaler)
	if !ok {
		return nil, fmt.Errorf("%T keeps no state", h)
	}
	return m.MarshalBinary()
}

// writeFrom writes n's bytes from off to its end to w, to be read in order: what a range
// saves of building the bytes before off, without a range's costs past it (sequential).
func (a *Archive) writeFrom(ctx context.Context, n *node, off int64, w io.Writer) error {
	if off == n.size {
		return nil
	}
	if n.recipe != nil && !n.provisional {
		if _, ok := n.op.(Ranged); !ok {
			// All before off is built whichever way, so not kept in scratch as a range's is.
			d, err := a.exec(ctx, n, &rangeWriter{w: w, off: off, end: n.size, stop: func() {}}, digestNone)
			if err == nil && d.Size != n.size {
				err = fmt.Errorf("reassemble: built %d bytes for %s, want %d", d.Size, n.hash, n.size)
			}
			return err
		}
	}
	return a.writeRange(context.WithValue(ctx, sequentialKey{}, a), n, off, n.size-off, w)
}

type sequentialKey struct{}

// sequential is the archive building, for its scratch space, if ctx's ranges are long ones
// read in order: they are built as a whole build is, streamed and on every core, from as
// near their start as they can be. nil for others.
func sequential(ctx context.Context) *Archive {
	a, _ := ctx.Value(sequentialKey{}).(*Archive)
	return a
}

// sequentialWhole is the range from which one read in order of an op that is Parallel is
// built whole, what comes before it discarded: its BuildRange is for small ones (sqliteblob's
// is on one core, zipvfs's holds the range's pages in memory).
var sequentialWhole int64 = 64 << 20

// wholeForRange is whether [off, off+n) of node is better built whole.
func wholeForRange(ctx context.Context, node *node, off, n int64) bool {
	if sequential(ctx) == nil {
		return false
	}
	_, parallel := node.op.(Parallel)
	return off == 0 && n == node.size || parallel && n >= sequentialWhole
}

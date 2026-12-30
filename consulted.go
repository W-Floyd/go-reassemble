package reassemble

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
)

// Consulter is an Analyzer that proves what it proposes by whether other analyzers sniff it,
// as aes and zipcrypto prove a key. Which it consulted is recorded with what it left opaque,
// apart from its Fingerprint, so that one registered since re-tries only what it can change.
type Consulter interface {
	Fingerprinter // of all else its results depend on
	// Consulted are the analyzers it asks.
	Consulted() []Analyzer
	// Consults reports whether it asks them of objects of a hint kind.
	Consults(kind string) bool
	// Since is the analyzer to try an object with that this one, its Fingerprint the same,
	// left opaque having consulted those of SniffKeys before: it may leave out whatever the
	// others Consulted cannot change. false if they may change anything.
	Since(before []string) (Analyzer, bool)
	// FormerFingerprint is the fingerprint earlier code, which folded them in, recorded
	// having consulted names. An archive rewrites those it finds, once, so the change of
	// formula re-tries nothing.
	FormerFingerprint(names []string) string
}

// SniffKeys are ans's SniffKeys, sorted.
func SniffKeys(ans []Analyzer) []string {
	var out []string
	for _, an := range ans {
		out = append(out, SniffKey(an))
	}
	slices.Sort(out)
	return out
}

// consultedNote is the store note listing each set of SniffKeys consulted, "hash key key…":
// tried keys, one an opaque object, name a set by its hash.
const consultedNote = "reassemble.consulted"

// consultedSep parts a tried key from the hash of the set consulted.
const consultedSep = "+"

func consultedHash(keys []string) string {
	h := sha256.Sum256([]byte(strings.Join(keys, " ")))
	return hex.EncodeToString(h[:8])
}

// noteConsulted has the store list the sets, of sorted keys.
func (a *Archive) noteConsulted(sets [][]string) error {
	noted, err := a.root.Note(consultedNote)
	if err != nil {
		return err
	}
	var add []string
	for _, keys := range sets {
		if v := consultedHash(keys) + " " + strings.Join(keys, " "); !slices.Contains(noted, v) && !slices.Contains(add, v) {
			add = append(add, v)
		}
	}
	if len(add) == 0 {
		return nil
	}
	return a.root.AddNote(consultedNote, add)
}

// consultedSets are the sets the store lists, by hash.
func (a *Archive) consultedSets() (map[string][]string, error) {
	noted, err := a.root.Note(consultedNote)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, v := range noted {
		hash, keys, _ := strings.Cut(v, " ")
		out[hash] = strings.Fields(keys)
	}
	return out, nil
}

// since is analyzer i for an object of kind tried by tried: narrowed, if it is a Consulter
// that left the object opaque before others it consults were registered, and whether it is.
func (ans analyzers) since(i int, kind string, tried []string) (an Analyzer, narrowed bool) {
	c, ok := ans.list[i].(Consulter)
	if !ok || !c.Consults(kind) {
		return ans.list[i], false
	}
	var befores [][]string
	for _, t := range tried {
		if hash, ok := strings.CutPrefix(t, ans.plainKey(i, kind)+consultedSep); ok && ans.sets[hash] != nil {
			befores = append(befores, ans.sets[hash])
		}
	}
	slices.SortFunc(befores, func(x, y []string) int { return len(y) - len(x) }) // the least left to try
	for _, b := range befores {
		if n, ok := c.Since(b); ok {
			return n, true
		}
	}
	return ans.list[i], false
}

// maxRegisteredSince is how many of the analyzers now consulted a migrated fingerprint may
// lack, registered since it was recorded. Finding which costs a hash for each combination.
const maxRegisteredSince = 3

// formerConsulted maps each fingerprint earlier code may have recorded for c to the SniffKeys
// it consulted: all now consulted, by ID as before SniffKey, or by SniffKey less up to
// maxRegisteredSince. They are the SniffKeys of then, when every SniffVersion was 1.
func formerConsulted(c Consulter) map[string][]string {
	var then []string
	for _, an := range c.Consulted() {
		then = append(then, an.ID().Name+"~sniff1")
	}
	slices.Sort(then)
	out := map[string][]string{}
	for _, ids := range formerIDLists(c.Consulted()) {
		out[c.FormerFingerprint(ids)] = then
	}
	var less func(keys []string, from, n int)
	less = func(keys []string, from, n int) {
		out[c.FormerFingerprint(keys)] = keys
		if n == 0 {
			return
		}
		for i := from; i < len(keys); i++ {
			less(slices.Delete(slices.Clone(keys), i, i+1), i, n-1)
		}
	}
	less(then, 0, maxRegisteredSince)
	return out
}

// migrateConsulted rewrites what Consulters are recorded as having tried under a former
// fingerprint to the keys now recorded for the same, and returns how many records it did.
func (a *Archive) migrateConsulted() (int64, error) {
	type former struct {
		c   Consulter
		key string // now, without the set
		of  map[string][]string
	}
	by := map[string]former{}
	for _, an := range a.reg.Analyzers() {
		if r, ok := an.(Refresher); ok {
			an = r.Refresh(a.root)
		}
		if c, ok := an.(Consulter); ok {
			by[an.ID().String()] = former{c, analyzerKey(an), formerConsulted(c)}
		}
	}
	used := map[string][]string{}
	rewrite := func(kind, key string) string {
		id, fp, _ := strings.Cut(key, "#")
		f, ok := by[id]
		if !ok {
			return key
		}
		keys, ok := f.of[fp]
		if !ok {
			return key
		}
		if !f.c.Consults(kind) {
			return f.key
		}
		hash := consultedHash(keys)
		used[hash] = keys
		return f.key + consultedSep + hash
	}
	// The sets first: a record naming one the store does not list is re-tried in full.
	if _, err := a.root.RewriteTried(func(kind, key string) string { rewrite(kind, key); return key }); err != nil {
		return 0, err
	}
	if err := a.noteConsulted(slices.Collect(maps.Values(used))); err != nil {
		return 0, err
	}
	return a.root.RewriteTried(rewrite)
}

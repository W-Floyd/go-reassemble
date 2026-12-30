// Package memstore is a reassemble.Store in memory, for tests and fixtures.
package memstore

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

type Store struct {
	genMu   sync.Mutex
	gen     uint64            // writes that change what LookupForPlan returns
	changes []reassemble.Hash // what the last of them wrote
	id      reassemble.HashAlgo
	mu      sync.Mutex
	blobs   map[reassemble.Hash][]byte
	recipes map[reassemble.Hash]map[reassemble.Hash]*reassemble.Recipe
	kinds   []reassemble.DigestKind
	opt     []reassemble.DigestKind
	aliases map[reassemble.Hash][]reassemble.Alias
	index   map[aliasKey][]aliasRow
	refs    map[string]reassemble.Hash
	refLog  []reassemble.RefChange // Kept as of RefLog, not here
	keep    time.Duration          // Retention
	trash   []trashed
	trashes int64 // ever
	paths   []pathRow
	sigs    map[reassemble.Hash][]byte
	// sigAnchors are the anchors recorded beside sigs.
	sigAnchors map[reassemble.Hash][]byte
	tables     map[reassemble.Hash][]byte
	bands      map[uint64][]reassemble.Hash
	anchors    map[uint64]map[reassemble.Hash]struct{}
	keysOf     map[reassemble.Hash][]uint64
	scales     map[reassemble.Hash]int
	heads      map[headKey][]reassemble.Hash
	tried      map[triedKey][]string
	notes      map[string][]string
	views      []reassemble.View
	pins       map[pinKey]time.Time
	revised    map[reassemble.Hash]int64 // each object's latest change, for RecipesChanged
	revisions  int64
	news       reassemble.News
}

type pinKey struct {
	owner string
	h     reassemble.Hash
}

type pathRow struct {
	key string
	h   reassemble.Hash
}

type aliasKey struct {
	kind   reassemble.DigestKind
	digest string
}

type aliasRow struct {
	h    reassemble.Hash
	size int64
}

type headKey struct {
	head reassemble.Hash
	size int64
}

type triedKey struct {
	h    reassemble.Hash
	kind string
}

// New returns an empty store naming objects by reassemble.DefaultHash. Its temporary files
// are in memory too.
func New() *Store { return NewWith(reassemble.DefaultHash) }

// NewWith returns an empty store naming objects by id.
func NewWith(id reassemble.HashAlgo) *Store {
	return &Store{
		id:         id,
		blobs:      map[reassemble.Hash][]byte{},
		recipes:    map[reassemble.Hash]map[reassemble.Hash]*reassemble.Recipe{},
		kinds:      reassemble.AllAliasKinds(),
		aliases:    map[reassemble.Hash][]reassemble.Alias{},
		index:      map[aliasKey][]aliasRow{},
		refs:       map[string]reassemble.Hash{},
		keep:       reassemble.DefaultRetention,
		pins:       map[pinKey]time.Time{},
		sigs:       map[reassemble.Hash][]byte{},
		sigAnchors: map[reassemble.Hash][]byte{},
		tables:     map[reassemble.Hash][]byte{},
		bands:      map[uint64][]reassemble.Hash{},
		anchors:    map[uint64]map[reassemble.Hash]struct{}{},
		keysOf:     map[reassemble.Hash][]uint64{},
		scales:     map[reassemble.Hash]int{},
		heads:      map[headKey][]reassemble.Hash{},
		tried:      map[triedKey][]string{},
		notes:      map[string][]string{},
		revised:    map[reassemble.Hash]int64{},
	}
}

func (s *Store) Identity() reassemble.HashAlgo { return s.id }

// PutBlob stores b, for setting up tests.
func (s *Store) PutBlob(b []byte) reassemble.Digests {
	d := s.id.Digests(b)
	defer s.changed(d.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newBlob(d.ID)
	s.blobs[d.ID] = bytes.Clone(b)
	return d
}

func (s *Store) BlobSize(h reassemble.Hash) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.blobs[h]
	if !ok {
		return 0, reassemble.ErrNotFound
	}
	return int64(len(b)), nil
}

type blob struct{ *bytes.Reader }

func (blob) Close() error { return nil }

func (s *Store) OpenBlob(h reassemble.Hash) (reassemble.Blob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.blobs[h]
	if !ok {
		return nil, fmt.Errorf("%w: blob %s", reassemble.ErrNotFound, h)
	}
	return blob{bytes.NewReader(b)}, nil
}

// tempFile is scratch space in memory.
type tempFile struct{ b []byte }

func (f *tempFile) Write(p []byte) (int, error) { f.b = append(f.b, p...); return len(p), nil }

func (f *tempFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("memstore: negative offset")
	}
	if off >= int64(len(f.b)) {
		return 0, io.EOF
	}
	n := copy(p, f.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *tempFile) Discard() error { f.b = nil; return nil }

func (s *Store) CreateTemp() (reassemble.TempFile, error) { return &tempFile{}, nil }

func (s *Store) CreateBlobTemp() (reassemble.TempFile, error) { return s.CreateTemp() }

func (s *Store) AdoptBlob(tf reassemble.TempFile, d reassemble.Digests) error {
	defer s.changed(d.ID)
	f, ok := tf.(*tempFile)
	if !ok {
		return fmt.Errorf("memstore: %T is not this store's temporary file", tf)
	}
	b := f.b
	f.b = nil
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newBlob(d.ID)
	s.blobs[d.ID] = b
	return nil
}

func (s *Store) Totals() (reassemble.Totals, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var t reassemble.Totals
	for _, b := range s.blobs {
		t.Blobs++
		t.Bytes += int64(len(b))
	}
	t.Stored = t.Bytes
	return t, nil
}

func (s *Store) Blobs(fn func(reassemble.Hash, int64) error) error {
	s.mu.Lock()
	sizes := make(map[reassemble.Hash]int64, len(s.blobs))
	for h, b := range s.blobs {
		sizes[h] = int64(len(b))
	}
	s.mu.Unlock()
	for h, n := range sizes {
		if err := fn(h, n); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AllRecipes(fn func(*reassemble.Recipe) error) error {
	s.mu.Lock()
	var all []*reassemble.Recipe
	for _, m := range s.recipes {
		for _, r := range m {
			all = append(all, r)
		}
	}
	s.mu.Unlock()
	for _, r := range all {
		if err := fn(r); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Recipes(h reassemble.Hash) ([]*reassemble.Recipe, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]reassemble.Hash, 0, len(s.recipes[h]))
	for id := range s.recipes[h] {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b reassemble.Hash) int { return bytes.Compare(a[:], b[:]) })
	out := make([]*reassemble.Recipe, len(ids))
	for i, id := range ids {
		out[i] = s.recipes[h][id]
	}
	return out, nil
}

func (s *Store) Generation() (reassemble.Generation, error) {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	return reassemble.Generation{s.gen}, nil
}

// maxChanges bounds Store.changes.
const maxChanges = 1 << 16

// changed counts a change to h's blob or recipes, made just before.
func (s *Store) changed(h reassemble.Hash) {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	s.gen++
	if len(s.changes) == maxChanges {
		s.changes = append(s.changes[:0], s.changes[maxChanges/2:]...)
	}
	s.changes = append(s.changes, h)
}

func (s *Store) PlanChanges(from, to reassemble.Generation) ([]reassemble.Hash, bool) {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	first := s.gen - uint64(len(s.changes)) // the generation before changes'
	if from[0] < first || to[0] < from[0] || to[0] > s.gen {
		return nil, false
	}
	return slices.Clone(s.changes[from[0]-first : to[0]-first]), true
}

func (s *Store) Uncommitted() bool { return false }

func (s *Store) LookupForPlan(hs []reassemble.Hash) (map[reassemble.Hash]int64, map[reassemble.Hash][]*reassemble.Recipe, error) {
	sizes, recipes := map[reassemble.Hash]int64{}, map[reassemble.Hash][]*reassemble.Recipe{}
	for _, h := range hs {
		if n, err := s.BlobSize(h); err == nil {
			sizes[h] = n
		}
		if rs, _ := s.Recipes(h); len(rs) > 0 {
			recipes[h] = rs
		}
	}
	return sizes, recipes, nil
}

func (s *Store) PutRecipe(r *reassemble.Recipe) (reassemble.Hash, error) {
	defer s.changed(r.Target.ID)
	b, id, err := r.EncodeID()
	if err != nil {
		return id, err
	}
	c, err := reassemble.DecodeRecipe(b) // a copy, as a store that serializes would hold
	if err != nil {
		return id, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c.SetID(id)
	m := s.recipes[r.Target.ID]
	if m == nil {
		m = map[reassemble.Hash]*reassemble.Recipe{}
		s.recipes[r.Target.ID] = m
	}
	if _, ok := m[id]; !ok {
		m[id] = c
		s.revise(c)
		s.addEmpty(r.Target.ID)
	}
	return id, nil
}

func (s *Store) ReplaceMeta(target, id reassemble.Hash, m *reassemble.Meta) error {
	defer s.changed(target)
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recipes[target][id]
	if r == nil {
		return fmt.Errorf("%w: recipe %s of %s", reassemble.ErrNotFound, id, target)
	}
	c := *r
	c.Meta = m
	b, err := c.Encode()
	if err != nil {
		return err
	}
	n, err := reassemble.DecodeRecipe(b)
	if err != nil {
		return err
	}
	n.SetID(id)
	s.recipes[target][id] = n
	s.revise(n)
	s.addEmpty(target)
	return nil
}

// addEmpty stores the empty object if t lists an empty file, which no input of it is; s.mu
// is held.
func (s *Store) addEmpty(t reassemble.Hash) {
	empty := s.id.Sum(nil)
	if _, ok := s.blobs[empty]; ok {
		return
	}
	if l := s.listOf(t); l != nil && slices.ContainsFunc(l.Members, func(m reassemble.ListedMember) bool { return m.Empty }) {
		s.newBlob(empty)
		s.blobs[empty] = []byte{}
		s.changed(empty)
	}
}

// revise counts a change to r. mu is held.
func (s *Store) revise(r *reassemble.Recipe) {
	if !r.StorageOnly() {
		s.revisions++
		s.revised[r.Target.ID] = s.revisions
		s.addNews()
	}
}

func (s *Store) News() (reassemble.News, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.news, nil
}

// addNews counts a change that both of News are of. mu is held.
func (s *Store) addNews() {
	s.news.Rescan++
	s.news.Tidy++
}

// newBlob counts blob h, about to be stored, as fsstore's newsSchema does. mu is held.
func (s *Store) newBlob(h reassemble.Hash) {
	if _, had := s.blobs[h]; had {
		return
	}
	raw := slices.Equal(s.tried[triedKey{h, ""}], []string{reassemble.TriedRaw})
	for _, rs := range s.recipes {
		for _, r := range rs {
			raw = raw && !slices.ContainsFunc(r.Inputs, func(in reassemble.InputSpec) bool { return in.Ref != nil && in.Ref.ID == h })
		}
	}
	if !raw {
		s.addNews()
	}
}

func (s *Store) RecipesChanged(_ context.Context, after int64, limit int) ([]reassemble.Hash, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []reassemble.Hash
	for h, n := range s.revised {
		if n > after {
			ids = append(ids, h)
		}
	}
	slices.SortFunc(ids, func(a, b reassemble.Hash) int { return cmp.Compare(s.revised[a], s.revised[b]) })
	if ids = ids[:min(len(ids), max(limit, 0))]; len(ids) == 0 {
		return nil, after, nil
	}
	return ids, s.revised[ids[len(ids)-1]], nil
}

func (s *Store) Forget(hs []reassemble.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	gone := map[reassemble.Hash]bool{}
	for _, h := range hs {
		gone[h] = true
	}
	drop := func(l []reassemble.Hash) []reassemble.Hash {
		return slices.DeleteFunc(l, func(h reassemble.Hash) bool { return gone[h] })
	}
	for k, l := range s.index {
		if s.index[k] = slices.DeleteFunc(l, func(r aliasRow) bool { return gone[r.h] }); len(s.index[k]) == 0 {
			delete(s.index, k)
		}
	}
	for h := range gone {
		delete(s.aliases, h)
	}
	s.trashForgotten(gone)
	s.paths = slices.DeleteFunc(s.paths, func(r pathRow) bool { return gone[r.h] })
	s.views = slices.DeleteFunc(s.views, func(v reassemble.View) bool { return gone[v.Of] || gone[v.ID] })
	for h := range gone {
		delete(s.sigs, h)
		delete(s.sigAnchors, h)
		s.dropAnchors(h)
		delete(s.tables, h)
	}
	for k, l := range s.bands {
		if s.bands[k] = drop(l); len(s.bands[k]) == 0 {
			delete(s.bands, k)
		}
	}
	for k, l := range s.heads {
		if s.heads[k] = drop(l); len(s.heads[k]) == 0 {
			delete(s.heads, k)
		}
	}
	for k := range s.tried {
		if gone[k.h] {
			delete(s.tried, k)
		}
	}
	return nil
}

func (s *Store) Lookup(d reassemble.Digest) ([]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.IsIdentity(s.id) {
		h, err := reassemble.ParseHash(d.Hex)
		if err != nil {
			return nil, err
		}
		size := int64(-1)
		if b, ok := s.blobs[h]; ok {
			size = int64(len(b))
		} else {
			for _, r := range s.recipes[h] {
				size = r.Target.Size
			}
		}
		if size < 0 || d.Size >= 0 && size != d.Size {
			return nil, nil
		}
		return []reassemble.Hash{h}, nil
	}
	key, err := hex.DecodeString(d.Hex)
	if err != nil {
		return nil, err
	}
	var out []reassemble.Hash
	for _, r := range s.index[aliasKey{d.Kind, string(key)}] {
		if d.Size < 0 || r.size == d.Size {
			out = append(out, r.h)
		}
	}
	return out, nil
}

func (s *Store) AliasKinds() ([]reassemble.DigestKind, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.kinds), nil
}

func (s *Store) SetAliasKinds(kinds []reassemble.DigestKind) error {
	for _, k := range kinds {
		if !reassemble.IsAliasKind(k) {
			return fmt.Errorf("memstore: %q is not an alias kind", k)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kinds = slices.Clone(kinds)
	return nil
}

func (s *Store) OptionalAliasKinds() ([]reassemble.DigestKind, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.opt), nil
}

func (s *Store) SetOptionalAliasKinds(kinds []reassemble.DigestKind) error {
	for _, k := range kinds {
		if !reassemble.IsAliasKind(k) {
			return fmt.Errorf("memstore: %q is not an alias kind", k)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opt = slices.Clone(kinds)
	return nil
}

func (s *Store) AddAliases(h reassemble.Hash, size int64, as []reassemble.Alias) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range as {
		k := aliasKey{a.Kind, string(a.Digest)}
		if slices.ContainsFunc(s.index[k], func(r aliasRow) bool { return r.h == h }) {
			continue
		}
		s.index[k] = append(s.index[k], aliasRow{h, size})
		s.aliases[h] = append(s.aliases[h], reassemble.Alias{Kind: a.Kind, Digest: bytes.Clone(a.Digest)})
	}
	return nil
}

func (s *Store) Aliases(h reassemble.Hash) ([]reassemble.Alias, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.aliases[h]), nil
}

func (s *Store) AddPath(key string, h reassemble.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.paths, pathRow{key, h}) {
		s.paths = append(s.paths, pathRow{key, h})
		s.addNews()
	}
	return nil
}

func (s *Store) Paths(key string) ([]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []reassemble.Hash
	for _, r := range s.paths {
		if r.key == key {
			out = append(out, r.h)
		}
	}
	return out, nil
}

func (s *Store) PathRows(fn func(string, reassemble.Hash) error) error {
	s.mu.Lock()
	rows := slices.Clone(s.paths)
	s.mu.Unlock()
	for _, r := range rows {
		if err := fn(r.key, r.h); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AddSignature(h reassemble.Hash, sig, anchors []byte, bands []uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sigs[h] = bytes.Clone(sig)
	if anchors == nil {
		delete(s.sigAnchors, h)
	} else {
		s.sigAnchors[h] = bytes.Clone(anchors)
	}
	for _, b := range bands {
		if !slices.Contains(s.bands[b], h) {
			s.bands[b] = append(s.bands[b], h)
		}
	}
	return nil
}

func (s *Store) AddChunkTable(h reassemble.Hash, t []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tables[h]; !ok {
		s.tables[h] = bytes.Clone(t)
	}
	return nil
}

func (s *Store) ChunkTable(h reassemble.Hash) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.tables[h]), nil
}

func (s *Store) Signature(h reassemble.Hash) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.sigs[h]), nil
}

func (s *Store) SignatureAnchors(h reassemble.Hash) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.sigAnchors[h]), nil
}

func (s *Store) Signed(fn func(h reassemble.Hash, size int, anchored bool) error) error {
	type row struct {
		h        reassemble.Hash
		size     int
		anchored bool
	}
	s.mu.Lock()
	var rows []row
	for h, sig := range s.sigs {
		_, ok := s.sigAnchors[h]
		rows = append(rows, row{h, len(sig), ok})
	}
	s.mu.Unlock()
	for _, r := range rows {
		if err := fn(r.h, r.size, r.anchored); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AddAnchors(h reassemble.Hash, keys []uint64, scale int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropAnchors(h)
	s.keysOf[h] = slices.Clone(keys)
	s.scales[h] = scale
	for _, k := range keys {
		if s.anchors[k] == nil {
			s.anchors[k] = map[reassemble.Hash]struct{}{}
		}
		s.anchors[k][h] = struct{}{}
	}
	return nil
}

func (s *Store) dropAnchors(h reassemble.Hash) {
	for _, k := range s.keysOf[h] {
		delete(s.anchors[k], h)
		if len(s.anchors[k]) == 0 {
			delete(s.anchors, k)
		}
	}
	delete(s.keysOf, h)
	delete(s.scales, h)
}

func (s *Store) AnchorHolders(keys []uint64, scale, common, limit int) ([]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := map[reassemble.Hash]int{}
	seen := map[uint64]bool{}
	for _, k := range keys {
		if seen[k] || len(s.anchors[k]) > common {
			continue
		}
		seen[k] = true
		for h := range s.anchors[k] {
			count[h] += max(s.scales[h], scale)
		}
	}
	out := slices.Collect(maps.Keys(count))
	slices.SortFunc(out, func(x, y reassemble.Hash) int {
		if c := count[y] - count[x]; c != 0 {
			return c
		}
		return bytes.Compare(x[:], y[:])
	})
	return out[:min(len(out), max(limit, 0))], nil
}

func (s *Store) Similar(bands []uint64, limit int) ([]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := map[reassemble.Hash]int{}
	for _, b := range bands {
		for _, h := range s.bands[b] {
			count[h]++
		}
	}
	out := slices.Collect(maps.Keys(count))
	slices.SortFunc(out, func(x, y reassemble.Hash) int {
		if c := count[y] - count[x]; c != 0 {
			return c
		}
		return bytes.Compare(x[:], y[:])
	})
	return out[:min(len(out), max(limit, 0))], nil
}

func (s *Store) SetRef(name string, h reassemble.Hash) error {
	if err := reassemble.ValidRefName(name); err != nil {
		return fmt.Errorf("memstore: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.refs[name]; ok && old != h {
		s.refLog = append(s.refLog, reassemble.RefChange{Name: name, Old: old, New: &h, At: time.Now()})
	}
	if old, ok := s.refs[name]; !ok || old != h {
		s.addNews()
	}
	s.refs[name] = h
	return nil
}

func (s *Store) DeleteRef(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.refs[name]
	if !ok {
		return fmt.Errorf("%w: ref %s", reassemble.ErrNotFound, name)
	}
	s.refLog = append(s.refLog, reassemble.RefChange{Name: name, Old: old, At: time.Now()})
	delete(s.refs, name)
	s.news.Tidy++
	return nil
}

func (s *Store) RefLog() ([]reassemble.RefChange, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.refLog)
	for i := range out {
		out[i].Age = time.Since(out[i].At)
		out[i].Kept = out[i].Age < s.keep
	}
	return out, nil
}

func (s *Store) Retention() (time.Duration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keep, nil
}

func (s *Store) SetRetention(keep time.Duration) error {
	if keep < 0 {
		return fmt.Errorf("memstore: retention %s", keep)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keep = keep
	return nil
}

func (s *Store) Ref(name string) (reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.refs[name]
	if !ok {
		return h, fmt.Errorf("%w: ref %s", reassemble.ErrNotFound, name)
	}
	return h, nil
}

func (s *Store) Refs() (map[string]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]reassemble.Hash, len(s.refs))
	for k, v := range s.refs {
		out[k] = v
	}
	return out, nil
}

func (s *Store) RefsWithPrefix(prefix string) (map[string]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]reassemble.Hash{}
	for k, v := range s.refs {
		if strings.HasPrefix(k, prefix) {
			out[k] = v
		}
	}
	return out, nil
}

func (s *Store) RefsOf(h reassemble.Hash) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k, v := range s.refs {
		if v == h {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (s *Store) AddHead(head reassemble.Hash, size int64, h reassemble.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := headKey{head, size}
	if !slices.Contains(s.heads[k], h) {
		s.heads[k] = append(s.heads[k], h)
	}
	return nil
}

func (s *Store) Heads(head reassemble.Hash, size int64) ([]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.heads[headKey{head, size}]), nil
}

func (s *Store) Tried(h reassemble.Hash, kind string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.tried[triedKey{h, kind}]), nil
}

func (s *Store) AddTried(h reassemble.Hash, kind string, keys []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := triedKey{h, kind}
	t := append(s.tried[k], keys...)
	slices.Sort(t)
	s.tried[k] = slices.Compact(t)
	return nil
}

func (s *Store) RewriteTried(key func(kind, key string) string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, was := range s.tried {
		t := make([]string, len(was))
		for i, x := range was {
			t[i] = key(k.kind, x)
		}
		slices.Sort(t)
		if t = slices.Compact(t); !slices.Equal(t, was) {
			s.tried[k] = t
			n++
		}
	}
	return n, nil
}

func (s *Store) Note(ns string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.notes[ns]), nil
}

func (s *Store) DeleteNote(ns, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notes[ns] = slices.DeleteFunc(s.notes[ns], func(x string) bool { return x == v })
	return nil
}

func (s *Store) AddNote(ns string, values []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range values {
		if !slices.Contains(s.notes[ns], v) {
			s.notes[ns] = append(s.notes[ns], v)
		}
	}
	return nil
}

func (s *Store) AddView(v reassemble.View) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.views, v) {
		s.views = append(s.views, v)
	}
	return nil
}

func (s *Store) ReplaceViews(of reassemble.Hash, analyzer string, vs []reassemble.View) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	was := len(s.views)
	s.views = slices.DeleteFunc(s.views, func(v reassemble.View) bool {
		return v.Of == of && v.ByAny(analyzer) && !slices.Contains(vs, v)
	})
	s.news.Tidy += int64(was - len(s.views))
	for _, v := range vs {
		if !slices.Contains(s.views, v) {
			s.views = append(s.views, v)
		}
	}
	return nil
}

func (s *Store) Views(h reassemble.Hash) ([]reassemble.View, error) {
	return s.viewsWhere(func(v reassemble.View) bool { return v.Of == h }), nil
}

func (s *Store) ViewsOf(h reassemble.Hash) ([]reassemble.View, error) {
	return s.viewsWhere(func(v reassemble.View) bool { return v.ID == h }), nil
}

func (s *Store) ViewRows(fn func(reassemble.View) error) error {
	for _, v := range s.viewsWhere(func(reassemble.View) bool { return true }) {
		if err := fn(v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) viewsWhere(keep func(reassemble.View) bool) []reassemble.View {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []reassemble.View
	for _, v := range s.views {
		if keep(v) {
			out = append(out, v)
		}
	}
	return out
}

func (s *Store) Parents(h reassemble.Hash) ([]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []reassemble.Hash
	for target, rs := range s.recipes {
		if slices.ContainsFunc(slices.Collect(maps.Values(rs)), func(r *reassemble.Recipe) bool {
			return slices.ContainsFunc(r.Inputs, func(in reassemble.InputSpec) bool { return in.Ref != nil && in.Ref.ID == h })
		}) {
			out = append(out, target)
		}
	}
	return out, nil
}

// allMembers is every container's members; s.mu is held.
func (s *Store) allMembers() []reassemble.Membership {
	targets := slices.SortedFunc(maps.Keys(s.recipes), func(a, b reassemble.Hash) int { return bytes.Compare(a[:], b[:]) })
	var out []reassemble.Membership
	for _, t := range targets {
		if l := s.listOf(t); l != nil {
			for _, m := range l.Members {
				out = append(out, reassemble.Membership{Container: t, Path: m.Name, Member: m.Member, Size: m.Size, File: m.File})
			}
		}
	}
	return out
}

// listOf is what t lists, nil if nothing; s.mu is held.
func (s *Store) listOf(t reassemble.Hash) *reassemble.MemberList {
	return reassemble.ListMembers(s.byID(t)).Identify(s.id)
}

// heldAs is the hash m is looked for by where it is: the empty file's for one no input is,
// zero for a file with none.
func heldAs(member, file reassemble.Hash) reassemble.Hash {
	if member == (reassemble.Hash{}) {
		return file
	}
	return member
}

// byID is t's recipes in Recipes' order; s.mu is held.
func (s *Store) byID(t reassemble.Hash) []*reassemble.Recipe {
	ids := slices.SortedFunc(maps.Keys(s.recipes[t]), func(a, b reassemble.Hash) int { return bytes.Compare(a[:], b[:]) })
	rs := make([]*reassemble.Recipe, len(ids))
	for i, id := range ids {
		rs[i] = s.recipes[t][id]
	}
	return rs
}

func (s *Store) list(c reassemble.Hash) (*reassemble.MemberList, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.listOf(c); l != nil {
		return l, nil
	}
	return nil, fmt.Errorf("%w: %s", reassemble.ErrNotContainer, c)
}

func (s *Store) MembersIn(_ context.Context, c reassemble.Hash, dir string) (reassemble.Listing, error) {
	l, err := s.list(c)
	if err != nil {
		return reassemble.Listing{}, err
	}
	return l.In(dir)
}

func (s *Store) MemberAt(_ context.Context, c reassemble.Hash, path string) (reassemble.ListedMember, string, error) {
	l, err := s.list(c)
	if err != nil {
		return reassemble.ListedMember{}, "", err
	}
	return l.At(path)
}

func (s *Store) ObjectInfos(_ context.Context, hs []reassemble.Hash) (map[reassemble.Hash]reassemble.ObjectInfo, error) {
	out := make(map[reassemble.Hash]reassemble.ObjectInfo, len(hs))
	for _, h := range hs {
		size, err := s.BlobSize(h)
		s.mu.Lock()
		rs := s.byID(h)
		s.mu.Unlock()
		if err != nil && len(rs) == 0 {
			continue
		}
		o := reassemble.ObjectInfo{Size: size}
		if err != nil {
			o.Size = rs[0].Target.Size
		}
		if l := reassemble.ListMembers(rs); l != nil {
			o.Lists, o.Analyzer = true, l.Analyzer
		}
		out[h] = o
	}
	return out, nil
}

func (s *Store) MemberFiles(_ context.Context, ms []reassemble.ListedMember) ([]reassemble.MemberFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return reassemble.FilesOf(ms, func(hs []reassemble.Hash, fn func(reassemble.Hash, []*reassemble.Recipe)) error {
		for _, h := range hs {
			if rs := s.byID(h); len(rs) > 0 {
				fn(h, rs)
			}
		}
		return nil
	})
}

func (s *Store) RefsOfAll(_ context.Context, hs []reassemble.Hash) (map[reassemble.Hash][]string, error) {
	out, want := map[reassemble.Hash][]string{}, setOf(hs)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range slices.Sorted(maps.Keys(s.refs)) {
		if h := s.refs[name]; want[h] {
			out[h] = append(out[h], name)
		}
	}
	return out, nil
}

func (s *Store) MembershipsOfAll(_ context.Context, hs []reassemble.Hash) (map[reassemble.Hash][]reassemble.HeldMember, error) {
	out, want := map[reassemble.Hash][]reassemble.HeldMember{}, setOf(hs)
	delete(want, reassemble.Hash{}) // that of what no object holds
	s.mu.Lock()
	defer s.mu.Unlock()
	for t := range s.recipes {
		if l := s.listOf(t); l != nil {
			for _, m := range l.Members {
				if h := heldAs(m.Member, m.File); want[h] {
					out[h] = append(out[h], reassemble.HeldMember{Container: t, ListedMember: m})
				}
			}
		}
	}
	for _, ms := range out {
		slices.SortStableFunc(ms, func(a, b reassemble.HeldMember) int {
			return cmp.Or(bytes.Compare(a.Container[:], b.Container[:]), cmp.Compare(a.Name, b.Name))
		})
	}
	return out, nil
}

func (s *Store) EncodingsOf(_ context.Context, hs []reassemble.Hash) (map[reassemble.Hash][]reassemble.EncodedAs, error) {
	out, want := map[reassemble.Hash][]reassemble.EncodedAs{}, setOf(hs)
	s.mu.Lock()
	defer s.mu.Unlock()
	for t := range s.recipes {
		reassemble.Decodes(s.byID(t), func(to reassemble.Hash, l reassemble.Layer) {
			if want[to] {
				out[to] = append(out[to], reassemble.EncodedAs{ID: t, Layer: l})
			}
		})
	}
	for _, es := range out {
		slices.SortStableFunc(es, func(a, b reassemble.EncodedAs) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	}
	return out, nil
}

func setOf(hs []reassemble.Hash) map[reassemble.Hash]bool {
	out := make(map[reassemble.Hash]bool, len(hs))
	for _, h := range hs {
		out[h] = true
	}
	return out
}

func (s *Store) AliasesOf(ctx context.Context, hs []reassemble.Hash, kinds ...reassemble.DigestKind) (map[reassemble.Hash]reassemble.KnownAliases, error) {
	infos, err := s.ObjectInfos(ctx, hs)
	if err != nil {
		return nil, err
	}
	out := make(map[reassemble.Hash]reassemble.KnownAliases, len(infos))
	var files map[reassemble.Hash]bool
	for h := range infos {
		as, err := s.Aliases(h)
		if err != nil {
			return nil, err
		}
		k := reassemble.KnownAliases{Aliases: slices.DeleteFunc(slices.Clone(as), func(a reassemble.Alias) bool { return !slices.Contains(kinds, a.Kind) })}
		s.mu.Lock()
		syn := slices.Contains(s.notes[reassemble.SyntheticNote], h.String()) && !slices.Contains(s.notes[reassemble.RealNote], h.String())
		if syn && files == nil {
			files = s.files()
		}
		if !syn || files[h] {
			k.Pending = reassemble.PendingAliases(s.id, slices.Concat(s.kinds, s.opt), kinds, k.Aliases)
		}
		s.mu.Unlock()
		out[h] = k
	}
	return out, nil
}

// files is every object a ref names or a container lists as a file; s.mu is held.
func (s *Store) files() map[reassemble.Hash]bool {
	out := map[reassemble.Hash]bool{}
	for _, h := range s.refs {
		out[h] = true
	}
	for t := range s.recipes {
		if l := s.listOf(t); l != nil {
			for _, m := range l.Members {
				if (reassemble.Listed{Kind: m.Kind, Analyzer: l.Analyzer}).File() {
					out[m.Member] = true
				}
			}
		}
	}
	return out
}

func (s *Store) MembersMatching(q reassemble.MemberQuery, fn func(reassemble.Membership) bool) error {
	s.mu.Lock()
	ms := s.allMembers()
	s.mu.Unlock()
	if q.Sub == "" {
		slices.SortStableFunc(ms, func(a, b reassemble.Membership) int { return cmp.Compare(b.Size, a.Size) })
	}
	for _, m := range ms {
		if q.Holds(m) && !fn(m) {
			break
		}
	}
	return nil
}

// MembersComplete is always so: members are read from the recipes.
func (s *Store) MembersComplete() (bool, error) { return true, nil }

// NamesComplete is always so, as MembersComplete is.
func (s *Store) NamesComplete() (bool, error) { return true, nil }

func (s *Store) NamesMatching(ctx context.Context, sub string, fn func(string) bool) error {
	sub = strings.ToLower(sub)
	names := map[string]bool{}
	s.eachNamed(func(name string, _ reassemble.HeldMember) {
		if strings.Contains(strings.ToLower(name), sub) {
			names[name] = true
		}
	})
	for name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !fn(name) {
			break
		}
	}
	return nil
}

func (s *Store) MembersNamed(ctx context.Context, names []string, fn func(reassemble.HeldMember) bool) error {
	var out []reassemble.HeldMember
	s.eachNamed(func(name string, m reassemble.HeldMember) {
		if slices.Contains(names, name) {
			out = append(out, m)
		}
	})
	for _, m := range out {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !fn(m) {
			break
		}
	}
	return nil
}

// eachNamed calls fn with each file and directory of every container, by its name.
func (s *Store) eachNamed(fn func(name string, m reassemble.HeldMember)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for t := range s.recipes {
		l := s.listOf(t)
		if l == nil {
			continue
		}
		dirs := map[string]bool{}
		for _, m := range l.Members {
			if m.Apart() {
				continue
			}
			reassemble.EachName(m.Name, func(name string, dir int) {
				at := reassemble.HeldMember{Container: t, ListedMember: m}
				if dir > 0 {
					at.ListedMember = reassemble.ListedMember{Name: m.Name[:dir], Dir: true}
					if dirs[at.Name] {
						return
					}
					dirs[at.Name] = true
				}
				fn(name, at)
			})
		}
	}
}

func (s *Store) MembershipsOf(h reassemble.Hash) ([]reassemble.Membership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []reassemble.Membership
	for _, m := range s.allMembers() {
		if heldAs(m.Member, m.File) == h && h != (reassemble.Hash{}) {
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *Store) RefsMatching(sub string, fn func(string, reassemble.Hash) bool) error {
	s.mu.Lock()
	names := slices.Sorted(maps.Keys(s.refs))
	refs := maps.Clone(s.refs)
	s.mu.Unlock()
	sub = strings.ToLower(sub)
	for _, n := range names {
		if strings.Contains(strings.ToLower(n), sub) && !fn(n, refs[n]) {
			break
		}
	}
	return nil
}

func (s *Store) IDsWithPrefix(prefix string, limit int) ([]reassemble.Hash, error) {
	lo, hi, err := reassemble.PrefixRange(prefix)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	seen := map[reassemble.Hash]bool{}
	for _, m := range s.allMembers() {
		seen[heldAs(m.Member, m.File)] = true
	}
	delete(seen, reassemble.Hash{})
	for _, h := range s.refs {
		seen[h] = true
	}
	s.mu.Unlock()
	var out []reassemble.Hash
	for h := range seen {
		if bytes.Compare(h[:], lo[:]) >= 0 && bytes.Compare(h[:], hi[:]) <= 0 {
			out = append(out, h)
		}
	}
	slices.SortFunc(out, func(a, b reassemble.Hash) int { return bytes.Compare(a[:], b[:]) })
	return out[:min(len(out), limit)], nil
}

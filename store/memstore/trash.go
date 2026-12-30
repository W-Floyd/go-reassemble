package memstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/purge"
)

// trashed is a deletion with what it took, in one of the fields after it.
type trashed struct {
	reassemble.Trashed // Expired as of Trash, not here
	blob               []byte
	recipe             *reassemble.Recipe
	paths              []string
	views              []reassemble.View
}

// throw puts t in trash. mu is held.
func (s *Store) throw(t trashed) {
	s.trashes++
	t.Seq, t.At = s.trashes, time.Now()
	s.trash = append(s.trash, t)
}

func (s *Store) TrashBlob(h reassemble.Hash, why reassemble.Reason) error {
	defer s.changed(h)
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.blobs[h]; ok {
		n := int64(len(b))
		s.throw(trashed{Trashed: reassemble.Trashed{Kind: reassemble.TrashedBlob, Object: h, Size: n, Stored: n, Why: why}, blob: b})
		delete(s.blobs, h)
	}
	return nil
}

// DestroyProven is fsstore's.
func (s *Store) DestroyProven(p purge.Permit, h reassemble.Hash) error {
	p.Check()
	defer s.changed(h)
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blobs, h)
	return nil
}

func (s *Store) TrashRecipe(target, id reassemble.Hash, why reassemble.Reason) error {
	defer s.changed(target)
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.recipes[target]
	r := m[id]
	if r == nil {
		return nil
	}
	b, err := r.Encode()
	if err != nil {
		return err
	}
	s.throw(trashed{Trashed: reassemble.Trashed{Kind: reassemble.TrashedRecipe, Object: target, Recipe: id, Stored: int64(len(b)), Why: why}, recipe: r})
	s.revise(r)
	if why == reassemble.ReasonGC && !r.StorageOnly() { // gone with its object
		s.news.Tidy--
	}
	delete(m, id)
	if len(m) == 0 {
		delete(s.recipes, target)
	}
	return nil
}

// trashForgotten puts the paths and views of gone in trash. mu is held.
func (s *Store) trashForgotten(gone map[reassemble.Hash]bool) {
	paths := map[reassemble.Hash][]string{}
	for _, r := range s.paths {
		if gone[r.h] {
			paths[r.h] = append(paths[r.h], r.key)
		}
	}
	for h, keys := range paths {
		s.throw(trashed{Trashed: reassemble.Trashed{Kind: reassemble.TrashedPaths, Object: h, Why: reassemble.ReasonGC}, paths: keys})
	}
	views := map[reassemble.Hash][]reassemble.View{}
	for _, v := range s.views {
		if gone[v.Of] {
			views[v.Of] = append(views[v.Of], v)
		} else if gone[v.ID] {
			views[v.ID] = append(views[v.ID], v)
		}
	}
	for h, vs := range views {
		s.throw(trashed{Trashed: reassemble.Trashed{Kind: reassemble.TrashedViews, Object: h, Why: reassemble.ReasonGC}, views: vs})
	}
}

func (s *Store) Trash(ctx context.Context, fn func(reassemble.Trashed) error) error {
	s.mu.Lock()
	all, keep := slices.Clone(s.trash), s.keep
	s.mu.Unlock()
	for _, t := range all {
		t.Age = time.Since(t.At)
		t.Expired = t.Age >= keep
		if err := errors.Join(ctx.Err(), fn(t.Trashed)); err != nil {
			return err
		}
	}
	return nil
}

// InTrash is reassemble.TrashReader's.
func (s *Store) InTrash(h reassemble.Hash, size int64) (bool, error) {
	b, err := s.OpenTrashed(h)
	if errors.Is(err, reassemble.ErrNotFound) {
		return false, nil
	}
	return err == nil && b.Size() == size, err
}

// OpenTrashed is reassemble.TrashReader's.
func (s *Store) OpenTrashed(h reassemble.Hash) (reassemble.Blob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.trash {
		if t.Object == h && t.Kind == reassemble.TrashedBlob && t.Why != reassemble.ReasonDamaged && t.Why != reassemble.ReasonReplaced {
			return blob{bytes.NewReader(t.blob)}, nil
		}
	}
	return nil, fmt.Errorf("%w: blob %s in trash", reassemble.ErrNotFound, h)
}

// DestroyTrash is fsstore's.
func (s *Store) DestroyTrash(p purge.Permit, seqs []int64, older *time.Duration) (gone []int64, err error) {
	p.Check()
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.keep
	if older != nil {
		keep = *older
	}
	s.trash = slices.DeleteFunc(s.trash, func(t trashed) bool {
		if !slices.Contains(seqs, t.Seq) || time.Since(t.At) < keep {
			return false
		}
		gone = append(gone, t.Seq)
		return true
	})
	return gone, nil
}

func (s *Store) FlushTrash(p purge.Permit) error { p.Check(); return nil }

// DestroyRefLog is fsstore's.
func (s *Store) DestroyRefLog(p purge.Permit, olds []reassemble.Hash, older *time.Duration) (int, error) {
	p.Check()
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.keep
	if older != nil {
		keep = *older
	}
	n := len(s.refLog)
	s.refLog = slices.DeleteFunc(s.refLog, func(c reassemble.RefChange) bool {
		return slices.Contains(olds, c.Old) && time.Since(c.At) >= keep
	})
	return n - len(s.refLog), nil
}

// TrashedInputs is fsstore's.
func (s *Store) TrashedInputs(_ context.Context, fn func(int64, reassemble.Hash, []reassemble.Hash) error) error {
	s.mu.Lock()
	all := slices.Clone(s.trash)
	s.mu.Unlock()
	for _, t := range all {
		var err error
		if t.recipe != nil {
			var in []reassemble.Hash
			for _, i := range t.recipe.Inputs {
				if i.Ref != nil {
					in = append(in, i.Ref.ID)
				}
			}
			err = fn(t.Seq, t.Object, in)
		}
		for _, v := range t.views {
			err = errors.Join(err, fn(t.Seq, v.Of, []reassemble.Hash{v.ID}))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Restore(seq int64) (bool, error) {
	s.mu.Lock()
	i := slices.IndexFunc(s.trash, func(t trashed) bool { return t.Seq == seq })
	if i < 0 {
		s.mu.Unlock()
		return false, fmt.Errorf("%w: entry %d of trash", reassemble.ErrNotFound, seq)
	}
	t := s.trash[i]
	have := false
	switch t.Kind {
	case reassemble.TrashedBlob:
		if _, have = s.blobs[t.Object]; !have {
			s.newBlob(t.Object)
			s.blobs[t.Object] = t.blob
		}
	case reassemble.TrashedRecipe:
		have = s.recipes[t.Object][t.Recipe] != nil
	}
	if !have {
		s.trash = slices.Delete(s.trash, i, i+1)
	}
	s.mu.Unlock()
	defer s.changed(t.Object)
	if have {
		return false, nil
	}
	if t.recipe != nil {
		if _, err := s.PutRecipe(t.recipe); err != nil {
			return false, err
		}
	}
	for _, k := range t.paths {
		s.AddPath(k, t.Object)
	}
	for _, v := range t.views {
		s.AddView(v)
	}
	return true, nil
}

func (s *Store) TrashTotals() (reassemble.TrashTotals, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var t reassemble.TrashTotals
	for i, x := range s.trash {
		switch x.Kind {
		case reassemble.TrashedBlob:
			t.Blobs++
		case reassemble.TrashedRecipe:
			t.Recipes++
		}
		t.Bytes, t.Stored = t.Bytes+x.Size, t.Stored+x.Stored
		if i == 0 {
			t.Oldest = x.At
		}
	}
	return t, nil
}

package fsstore

import (
	"context"
	"errors"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestRecipesChanged holds each kind of change to what it reports, in both stores, and in
// this one across reopening, an older build's writes and a rollback.
func TestRecipesChanged(t *testing.T) {
	ctx := context.Background()
	by := func(target byte, params, analyzer string) *reassemble.Recipe {
		r := containerOf(target, params, []file{{path: "a"}})
		r.Meta.Analyzer = analyzer
		return r
	}
	one, two := by(1, `{}`, "zip@1"), by(1, `{"v":2}`, "zip@2")
	stream, delta, chunk := by(2, `{}`, "deflate@1"), by(2, `{"d":1}`, "delta"), by(3, `{}`, "delta-chunk")
	bare := by(4, `{}`, "")
	bare.Meta = nil
	idOf := func(r *reassemble.Recipe) reassemble.Hash {
		id, err := r.ID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	type store interface {
		reassemble.Store
		reassemble.MetaReplacer
		reassemble.RecipeChanger
	}
	put := func(r *reassemble.Recipe) func(store) error {
		return func(s store) error { _, err := s.PutRecipe(r); return err }
	}
	del := func(r *reassemble.Recipe) func(store) error {
		return func(s store) error { return s.TrashRecipe(r.Target.ID, idOf(r), "test") }
	}
	fs := func(f func(*Store) error) func(store) error {
		return func(s store) error {
			if s, ok := s.(*Store); ok {
				return f(s)
			}
			return nil
		}
	}
	rollback := errors.New("rollback")
	steps := []struct {
		name string
		do   func(store) error
		want []byte // the targets reported
	}{
		{"nothing", func(store) error { return nil }, nil},
		{"added", put(one), []byte{1}},
		{"added again", put(one), nil},
		{"a stream", put(stream), []byte{2}},
		{"a delta", put(delta), nil},
		{"a delta again", put(delta), nil},
		{"a chunk", put(chunk), nil},
		{"no meta", put(bare), []byte{4}},
		{"revised", put(two), []byte{1}},
		{"relisted", func(s store) error { return s.ReplaceMeta(one.Target.ID, idOf(one), two.Meta) }, []byte{1}},
		{"superseded", del(one), []byte{1}},
		{"deleted again", del(one), nil},
		{"the delta gone", del(delta), nil},
		{"undone, beside another", func(s store) error { return errors.Join(del(stream)(s), put(one)(s)) }, []byte{2, 1}},
		{"in one batch, twice", func(s store) error {
			return s.(reassemble.Batcher).Batch(func() error { return errors.Join(put(stream)(s), del(one)(s), put(one)(s)) })
		}, []byte{2, 1}},
		{"collected", func(s store) error {
			return errors.Join(del(one)(s), del(two)(s), s.Forget([]reassemble.Hash{one.Target.ID}))
		}, []byte{1}},
		{"rolled back", fs(func(s *Store) error {
			_, before, err := s.RecipesChanged(ctx, 0, 100)
			if err != nil {
				return err
			}
			err = s.Batch(func() error {
				if err := put(one)(s); err != nil {
					return err
				}
				if ids, _, err := s.RecipesChanged(ctx, before, 100); err != nil || len(ids) != 0 {
					t.Errorf("a batch's changes given out: %v, %v", ids, err)
				}
				return rollback
			})
			if !errors.Is(err, rollback) {
				return err
			}
			return nil
		}), nil},
		{"by an older build", func(s store) error {
			if s, ok := s.(*Store); ok {
				_, err := s.db.Exec(`UPDATE recipes SET body = body WHERE target = ?`, bare.Target.ID[:])
				return err
			}
			return s.ReplaceMeta(bare.Target.ID, idOf(bare), nil)
		}, []byte{4}},
	}
	dir := t.TempDir()
	disk, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { disk.Close() }()
	for name, s := range map[string]store{"fsstore": disk, "memstore": memstore.New()} {
		if _, ok := s.(reassemble.Batcher); !ok {
			for i := range steps { // the same writes, in no batch
				if steps[i].name == "in one batch, twice" {
					steps[i].do = func(s store) error { return errors.Join(put(stream)(s), del(one)(s), put(one)(s)) }
				}
			}
		}
		var at int64
		for _, st := range steps {
			if d, ok := s.(*Store); ok { // each from where a restarted reader left off
				if err := d.Close(); err != nil {
					t.Fatal(err)
				}
				if disk, err = Open(dir); err != nil {
					t.Fatal(err)
				}
				s = disk
			}
			if err := st.do(s); err != nil {
				t.Fatalf("%s: %s: %v", name, st.name, err)
			}
			var got []byte
			for { // one at a time
				ids, last, err := s.RecipesChanged(ctx, at, 1)
				if err != nil || len(ids) == 0 && last != at || len(ids) > 0 && last <= at {
					t.Fatalf("%s: %s: %v, %d after %d, %v", name, st.name, ids, last, at, err)
				}
				if len(ids) == 0 {
					break
				}
				got, at = append(got, ids[0][0]), last
			}
			if !slices.Equal(got, st.want) {
				t.Errorf("%s: %s: reports %v, want %v", name, st.name, got, st.want)
			}
		}
		if ids, _, err := s.RecipesChanged(ctx, 0, 100); err != nil || len(ids) != 3 {
			t.Errorf("%s: from the start: %v, %v; want each of 3 once", name, ids, err)
		}
	}
	// A store from before the table starts empty, and is counted from then on.
	for _, q := range []string{`DROP TRIGGER recipe_changes_insert`, `DROP TRIGGER recipe_changes_delete`, `DROP TRIGGER recipe_changes_update`, `DROP TABLE recipe_changes`, `DROP TABLE recipe_quiet`} {
		if _, err := disk.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	disk.Close()
	if disk, err = OpenReadOnly(dir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := disk.RecipesChanged(ctx, 0, 1); err == nil {
		t.Error("an older store, read-only, says nothing changed")
	}
	disk.Close()
	if disk, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	if ids, last, err := disk.RecipesChanged(ctx, 0, 1); err != nil || len(ids) != 0 || last != 0 {
		t.Errorf("upgraded: %v, %d, %v", ids, last, err)
	}
	if _, err := disk.PutRecipe(two); err != nil {
		t.Fatal(err)
	}
	if ids, _, err := disk.RecipesChanged(ctx, 0, 1); err != nil || len(ids) != 1 {
		t.Errorf("changed once upgraded: %v, %v", ids, err)
	}
}

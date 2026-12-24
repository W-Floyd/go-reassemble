package fsstore

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/listtest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// named waits for s's names.
func named(t testing.TB, s *Store) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		if done, err := s.NamesComplete(); err != nil || time.Now().After(end) {
			t.Fatalf("names not complete: %v", err)
		} else if done {
			return
		}
	}
}

// beforeNames makes a store what a build before names left.
var beforeNames = []string{
	`DROP TRIGGER listings_unnamed`, `DROP TRIGGER members_named`, `DROP TABLE named`, `DROP TABLE name_trigrams`, `DROP TABLE names`,
	`ALTER TABLE listings DROP COLUMN unnamed`,
}

// namesOnly fails if s has a name no member has, or rows of members gone.
func namesOnly(t *testing.T, s *Store) {
	t.Helper()
	for _, q := range []string{
		`SELECT count(*) FROM names WHERE id NOT IN (SELECT name FROM named)`,
		`SELECT count(*) FROM named WHERE seq NOT IN (SELECT seq FROM members) OR name NOT IN (SELECT id FROM names)`,
		`SELECT (SELECT count(*) FROM names) - (SELECT count(*) FROM name_trigrams_docsize)`,
	} {
		var n int
		if err := s.db.row(q, nil, &n); err != nil || n != 0 {
			t.Errorf("%d, %v: %s", n, err, q)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO name_trigrams (name_trigrams, rank) VALUES ('integrity-check', 1)`); err != nil {
		t.Error(err)
	}
}

// TestFillNames stops the making of a store's names at each of its steps, or writes to its
// containers there: this build, or one that knows no names.
func TestFillNames(t *testing.T) {
	defer func(n int) { maxPostings = n }(maxPostings)
	maxPostings = 100
	var many, less []file
	for i := range 300 {
		many = append(many, file{path: fmt.Sprintf("dir %d/sub/name %d", i%50, i)})
	}
	for i, f := range many { // the first of each directory gone, others new
		if i >= 100 {
			less = append(less, f)
		}
	}
	less = append(less, file{path: "new/sub/name 7"}, file{path: "dir 3/sub/late"})
	id := func(r *reassemble.Recipe) reassemble.Hash { h, _ := r.ID(); return h }
	containers := []*reassemble.Recipe{containerOf(1, `{}`, many[:10]), containerOf(2, `{}`, many), containerOf(3, `{}`, many[5:20])}
	changed := map[byte]*reassemble.Recipe{}
	for _, c := range containers {
		b := c.Target.ID[0]
		changed[b] = containerOf(b, `{"changed":1}`, less)
	}
	const steps = 6 // of maxPostings rows at most: one, four of the second's 400, one
	for _, tt := range []struct {
		name string
		do   func(t *testing.T, s *Store, stop func())
	}{
		{"stopped", func(_ *testing.T, _ *Store, stop func()) { stop() }},
		{"written", func(t *testing.T, s *Store, _ func()) {
			for _, c := range containers {
				if err := s.DeleteRecipe(c.Target.ID, id(c)); err != nil {
					t.Error(err)
				}
				if _, err := s.PutRecipe(changed[c.Target.ID[0]]); err != nil {
					t.Error(err)
				}
			}
		}},
		{"deleted", func(t *testing.T, s *Store, _ func()) {
			if err := s.DeleteRecipe(containers[1].Target.ID, id(containers[1])); err != nil {
				t.Error(err)
			}
		}},
		{"by an older build", func(t *testing.T, s *Store, _ func()) {
			// Its rows, their numbers another container's before, and no word of names.
			for _, q := range []string{
				`UPDATE recipes SET body = body WHERE target <> x'01'`,
				`CREATE TEMP TABLE was AS SELECT seq, container, path, member, size, kind, flags FROM members ORDER BY seq`,
				`DELETE FROM members`,
				`INSERT INTO members (container, path, member, size, kind, flags) SELECT container, path, member, size, kind, flags FROM was ORDER BY seq DESC`,
				`DROP TABLE was`,
				`UPDATE listings SET stale = stale - 1`,
			} {
				if err := s.exec(q); err != nil {
					t.Errorf("%s: %v", q, err)
				}
			}
		}},
	} {
		for step := range steps {
			t.Run(fmt.Sprintf("%s/%d", tt.name, step), func(t *testing.T) {
				dir := t.TempDir()
				s, err := Init(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { s.Close() }()
				s.db.stopBackground()
				for _, c := range containers {
					if _, err := s.PutRecipe(c); err != nil {
						t.Fatal(err)
					}
				}
				if done, err := s.NamesComplete(); !done || err != nil {
					t.Errorf("put, and names complete: %v, %v", done, err)
				}
				tx, err := s.db.Begin()
				if err != nil {
					t.Fatal(err)
				}
				for _, q := range beforeNames {
					if _, err := tx.Exec(q); err != nil {
						t.Fatalf("%s: %v", q, err)
					}
				}
				if err := migrateNames(tx); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				if done, err := s.NamesComplete(); done || err != nil {
					t.Errorf("none made, and names complete: %v, %v", done, err)
				}
				if done, err := s.MembersComplete(); !done || err != nil {
					t.Errorf("names being made, and members complete: %v, %v", done, err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				at := 0
				namesHook = func() {
					if at++; at == step+1 {
						tt.do(t, s, cancel)
					}
				}
				defer func() { namesHook = nil }()
				err = s.fillNames(ctx)
				if at <= step {
					t.Fatalf("%d steps, want more than %d", at, step)
				}
				if tt.name == "stopped" {
					if done, cerr := s.NamesComplete(); cerr != nil || done != (step == steps-1) || err == nil && !done {
						t.Errorf("stopped: %v; complete: %v, %v", err, done, cerr)
					}
					// Of the containers done, and no other.
					var in []byte
					if err := s.MembersNamed(t.Context(), []string{"sub"}, func(m reassemble.HeldMember) bool {
						in = append(in, m.Container[0])
						return true
					}); err != nil {
						t.Error(err)
					}
					slices.Sort(in)
					if in, want := slices.Compact(in), [steps]string{"\x01", "\x01", "\x01", "\x01", "\x01\x02", "\x01\x02\x03"}[step]; string(in) != want {
						t.Errorf("places in containers %v, want %v", in, []byte(want))
					}
					was := at
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					if s, err = Open(dir); err != nil {
						t.Fatal(err)
					}
					named(t, s)
					s.db.stopBackground()
					if at > steps+1 || at < was {
						t.Errorf("%d steps in all, want %d: made again", at, steps)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				if done, err := s.NamesComplete(); !done || err != nil {
					t.Fatalf("names complete: %v, %v", done, err)
				}
				listtest.Check(t, s)
				namesOnly(t, s)
			})
		}
	}
}

// TestNamesInStep has names change with the recipes, in a batch and out of it, and an older
// store without them open read-only.
func TestNamesInStep(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	s.db.stopBackground()
	one := containerOf(1, `{}`, []file{{path: "a/b/one"}, {path: "a/b/two"}, {path: "a/only"}})
	two := containerOf(1, `{"n":2}`, []file{{path: "a/b/two"}, {path: "c/Two"}})
	two.Meta.Analyzer = "test@2"
	put := func(st reassemble.Store, r *reassemble.Recipe) {
		t.Helper()
		if _, err := st.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
	}
	names := func(st *Store) (out []string) {
		t.Helper()
		if done, err := st.NamesComplete(); !done || err != nil {
			t.Fatalf("complete: %v, %v", done, err)
		}
		if err := st.NamesMatching(t.Context(), "", func(n string) bool { out = append(out, n); return true }); err != nil {
			t.Fatal(err)
		}
		slices.Sort(out)
		return out
	}
	check := func(st *Store, want ...string) {
		t.Helper()
		if got := names(st); !slices.Equal(got, want) {
			t.Errorf("names %q, want %q", got, want)
		}
		listtest.Check(t, st)
	}
	put(s, one)
	check(s, "a", "b", "one", "only", "two")
	back := errors.New("back")
	if err := s.BatchScope(func(v reassemble.Store) error {
		put(v, two)
		check(v.(*Store), "Two", "a", "b", "c", "two")
		return back
	}); err != back {
		t.Fatal(err)
	}
	check(s, "a", "b", "one", "only", "two")
	put(s, two)
	check(s, "Two", "a", "b", "c", "two")
	id, _ := two.ID()
	if err := s.DeleteRecipe(two.Target.ID, id); err != nil {
		t.Fatal(err)
	}
	check(s, "a", "b", "one", "only", "two")
	namesOnly(t, s)
	for _, q := range beforeNames {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = OpenReadOnly(dir); err != nil {
		t.Fatal(err)
	}
	if done, err := s.NamesComplete(); done || err != nil {
		t.Errorf("without names, complete: %v, %v", done, err)
	}
	if err := s.NamesMatching(t.Context(), "", nil); err == nil || !strings.Contains(err.Error(), "open it writable once") {
		t.Errorf("without names: %v", err)
	}
	if done, err := s.MembersComplete(); !done || err != nil {
		t.Errorf("without names, members complete: %v, %v", done, err)
	}
	s.Close()
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	named(t, s)
	check(s, "a", "b", "one", "only", "two")

	// From before names, and its rows, which are right, to be looked at again.
	s.db.stopBackground()
	for _, q := range append(slices.Clone(beforeNames), `UPDATE listings SET stale = 1`) {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	named(t, s)
	check(s, "a", "b", "one", "only", "two")
}

// TestFillInBackground opens a store with a listing that cannot be brought up to date, and a
// dataless container whose recipe cannot be read: the rest is still done, and the log says so.
func TestFillInBackground(t *testing.T) {
	var log lockedLog
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	s.db.stopBackground()
	for c := range byte(3) {
		if _, err := s.PutRecipe(containerOf(c+1, `{}`, []file{{path: "in/line", data: "x"}, {path: "f"}})); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{ // an older build's writes, of all but the first; its store's faults
		`UPDATE recipes SET body = body WHERE target > x'02'`,
		`UPDATE listings SET stale = 0`,
		`UPDATE recipes SET body = x'00' WHERE target > x'03'`,
		`UPDATE listings SET stale = 0`,
		`INSERT INTO listings (target, stale) VALUES (x'ff', 1)`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	decodedRecipes = &recipeCache{max: decodedRecipes.max, m: map[reassemble.Hash]*list.Element{}}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	for end, n := time.Now().Add(20*time.Second), 1; n > 0; time.Sleep(time.Millisecond) {
		if err := s.db.row(`SELECT count(*) `+unnamedContainers, nil, &n); err != nil || time.Now().After(end) {
			t.Fatalf("%d containers without names: %v", n, err)
		}
	}
	var in []byte
	if err := s.MembersNamed(t.Context(), []string{"line"}, func(m reassemble.HeldMember) bool {
		if in = append(in, m.Container[0]); string(m.Data) != "x" {
			t.Errorf("%+v, want its data", m)
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if slices.Sort(in); string(in) != "\x01\x02" {
		t.Errorf("found in %v, want 1 and 2", in)
	}
	const failed = `level=WARN msg="bringing listings and names up to date failed; trying again in a minute"`
	for end := time.Now().Add(20 * time.Second); !strings.Contains(log.String(), failed) && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	for _, want := range []string{
		`msg="listing stale containers: started"`, `msg="indexing names: started"`, `msg="indexing names: done"`,
		`level=WARN msg="indexing names: left a container whose recipe cannot be read"`, "container=03000000",
		failed, "fsstore: 1-byte hash",
	} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log has no %s:\n%s", want, log.String())
		}
	}
}

type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestNamesStop has fn or ctx stop each search, on both stores.
func TestNamesStop(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for name, st := range map[string]interface {
		reassemble.Store
		reassemble.MemberIndex
	}{"fsstore": s, "memstore": memstore.New()} {
		if _, err := st.PutRecipe(containerOf(1, `{}`, []file{{path: "abc/abc"}, {path: "abcd/abc"}, {path: "abcde"}})); err != nil {
			t.Fatal(err)
		}
		for what, look := range map[string]func(ctx context.Context, fn func() bool) error{
			"names": func(ctx context.Context, fn func() bool) error {
				return st.NamesMatching(ctx, "abc", func(string) bool { return fn() })
			},
			"few letters": func(ctx context.Context, fn func() bool) error {
				return st.NamesMatching(ctx, "a", func(string) bool { return fn() })
			},
			"places": func(ctx context.Context, fn func() bool) error {
				return st.MembersNamed(ctx, []string{"abc"}, func(reassemble.HeldMember) bool { return fn() })
			},
		} {
			n := 0
			if err := look(t.Context(), func() bool { n++; return n < 2 }); err != nil || n != 2 {
				t.Errorf("%s: %s: %d after a stop at 2: %v", name, what, n, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := look(ctx, func() bool { return true }); !errors.Is(err, context.Canceled) {
				t.Errorf("%s: %s: ctx done: %v", name, what, err)
			}
		}
	}
}

// BenchmarkNames looks for what is called Image where most paths have that in a directory's
// name: 20 containers of 10,000 files.
func BenchmarkNames(b *testing.B) {
	s, err := Init(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if err := s.Batch(func() error {
		for c := range byte(20) {
			files := []file{{path: "boot/Image"}}
			for i := range 10_000 {
				files = append(files, file{path: fmt.Sprintf("res/images/%d/file %d.bin", i/100, i)})
			}
			if _, err := s.PutRecipe(containerOf(c+1, `{}`, files)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	for name, find := range map[string]func() (int, error){
		"MembersMatching": func() (n int, err error) {
			err = s.MembersMatching(reassemble.MemberQuery{Sub: "Image", MaxSize: -1, Inline: true}, func(m reassemble.Membership) bool {
				if m.Path == "Image" || strings.HasSuffix(m.Path, "/Image") {
					n++
				}
				return true
			})
			return n, err
		},
		"MembersNamed": func() (n int, err error) {
			var names []string
			if err := s.NamesMatching(b.Context(), "Image", func(name string) bool {
				if name == "Image" {
					names = append(names, name)
				}
				return true
			}); err != nil {
				return 0, err
			}
			err = s.MembersNamed(b.Context(), names, func(reassemble.HeldMember) bool { n++; return true })
			return n, err
		},
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if n, err := find(); err != nil || n != 20 {
					b.Fatalf("%d found: %v", n, err)
				}
			}
		})
	}
}

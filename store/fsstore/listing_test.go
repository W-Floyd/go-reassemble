package fsstore

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/listtest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// beforeListings makes a store what a build before listings left.
var beforeListings = []string{
	`DROP TRIGGER listings_recipe_insert`, `DROP TRIGGER listings_recipe_delete`, `DROP TRIGGER listings_recipe_update`, `DROP TABLE listings`,
	`DROP INDEX members_path`, `DROP INDEX members_apart`, `CREATE INDEX members_container ON members (container)`,
	`ALTER TABLE members DROP COLUMN kind`, `ALTER TABLE members DROP COLUMN flags`,
}

type file struct {
	path, kind string
	data       string // "": a reference
	empty      bool
	none       bool // one of Meta.Empty
}

func containerOf(target byte, params string, files []file) *reassemble.Recipe {
	r := &reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: reassemble.Hash{target}, Size: 10 + int64(target)}, Op: "splice@1", Params: []byte(params), Inputs: []reassemble.InputSpec{}, Meta: &reassemble.Meta{Analyzer: "test@" + fmt.Sprint(target)}}
	for i, f := range files {
		if f.none {
			r.Meta.Empty = append(r.Meta.Empty, reassemble.EmptyFile{Path: f.path})
			continue
		}
		in := reassemble.RefTo(reassemble.Hash{0xf0, byte(i), byte(i >> 8)}, int64(i))
		if f.data != "" {
			in = reassemble.InputSpec{Data: []byte(f.data)}
		}
		r.Meta.Entries = append(r.Meta.Entries, reassemble.Entry{Input: len(r.Inputs), Path: f.path, Kind: f.kind, Empty: f.empty})
		r.Inputs = append(r.Inputs, in)
	}
	return r
}

// TestListings lists awkward paths alike from rows, from recipes, before the store's rows are
// made, and across changes by this build and by one that knows nothing of listings.
func TestListings(t *testing.T) {
	defer func(n int) { maxRows = n }(maxRows)
	maxRows = 7 // the awkward ones over several groups
	var deep []file
	for i := range 100 { // more than skipAfter in one subdirectory
		deep = append(deep, file{path: fmt.Sprintf("d/e/%03d", i)}, file{path: fmt.Sprintf("d/%03d/x", i)})
	}
	awkward := append([]file{
		{path: "a"}, {path: "a-b"}, {path: "a/b"}, {path: "a/c/d", kind: "deflate"}, {path: "a0"}, {path: "a.x"},
		{path: "/etc/x"}, {path: "/"}, {path: "s//t"}, {path: "s/u"}, {path: "é/ü"}, {path: "\U0010ffff/z"}, {path: "\U0010ffff"},
		{path: "case/Image"}, {path: "Case/image"}, {path: "deep/deep/deep"}, {path: "s/deep/x"}, {path: "blank", data: ""},
		{path: "twice", data: "1"}, {path: "twice"}, {path: "twice", none: true}, {path: "zip/"}, {path: "zip/f", kind: "deflate", empty: true},
		{path: ""}, {path: "%_"}, {path: "x/y/image#ext4-metadata", kind: "ext4-metadata"}, {path: "in/line", kind: "deflate", data: "z"}, {path: "e/m/pty", none: true},
		{path: "bad/\xff\xfe"}, {path: "nul/a\x00b"}, {path: `quote/"\'`, kind: `"'`},
	}, deep...)
	containers := []*reassemble.Recipe{
		containerOf(1, `{}`, awkward),
		containerOf(2, `{}`, []file{{path: "all/inline", data: "x"}}),
		containerOf(3, `{}`, []file{{path: "only/empty", none: true}}),
		containerOf(4, `{}`, nil),
	}
	for _, i := range []int{1, 3} { // "a", twice more: as it is, and as if deflated
		containers[0].Inputs[i] = containers[0].Inputs[0]
	}
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	reopen := func(open func(string) (*Store, error)) {
		t.Helper()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err = open(dir); err != nil {
			t.Fatal(err)
		}
	}
	stale := func() (n int) {
		t.Helper()
		if err := s.db.row(`SELECT count(*) FROM listings WHERE stale <> 0`, nil, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec := func(qs ...string) {
		t.Helper()
		for _, q := range qs {
			if _, err := s.db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	filled := func() {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); stale() > 0; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d listings still stale", stale())
			}
		}
		named(t, s)
	}
	check := func(when string, want int) {
		t.Helper()
		if n, _ := listtest.Check(t, s); n != want || t.Failed() {
			t.Fatalf("%s: %d containers, want %d", when, n, want)
		}
	}
	for _, r := range containers {
		if _, err := s.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
	}
	if n := stale(); n != 0 {
		t.Fatalf("%d listings stale once put", n)
	}
	check("put", 3)
	mem := memstore.New()
	for _, r := range containers {
		if _, err := mem.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
	}
	listtest.Check(t, mem)
	var searched int
	s.MembersMatching(reassemble.MemberQuery{MaxSize: -1}, func(m reassemble.Membership) bool { searched++; return true })
	if want := len(awkward) + 2; searched != want {
		t.Errorf("search finds %d members, want %d", searched, want)
	}
	complete := func(want bool) {
		t.Helper()
		if ok, err := s.MembersComplete(); ok != want || err != nil {
			t.Errorf("members complete: %v, %v, want %v", ok, err, want)
		}
	}
	complete(true)
	exec(`UPDATE listings SET stale = 1 WHERE target = (SELECT max(target) FROM listings)`)
	complete(false)
	exec(`UPDATE listings SET stale = 1`)
	check("from recipes", 3)
	reopen(OpenReadOnly)
	check("from recipes, read-only", 3)
	complete(false)
	reopen(Open)
	filled()
	complete(true)
	check("filled", 3)

	// Changed by a build before listings, whose rows say less.
	other := containerOf(1, `{"a":1}`, []file{{path: "new", kind: "deflate"}, {path: "in", data: "x"}})
	exec(`DELETE FROM members`, `UPDATE recipes SET body = body`, `INSERT INTO members (container, path, member, size) SELECT target, 'new', x'', 0 FROM recipes`)
	if n := stale(); n != len(containers) {
		t.Errorf("%d listings stale after another build's writes, want %d", n, len(containers))
	}
	check("changed by another build", 3)
	reopen(Open)
	filled()
	check("filled after another build", 3)

	exec(beforeListings...)
	reopen(Open)
	check("migrated or being", 3)
	filled()
	check("migrated", 3)
	if ok, err := indexed(t.Context(), s.db.rd); !ok || err != nil {
		t.Errorf("no index: %v", err)
	}

	// As a build that kept files inline left it, with no empty object.
	exec(`ALTER TABLE members ADD COLUMN data BLOB`, `CREATE INDEX members_inline ON members (container) WHERE flags & 2`,
		`CREATE TRIGGER members_data AFTER UPDATE OF stale ON listings WHEN NEW.stale > OLD.stale BEGIN UPDATE members SET data = NULL WHERE container = NEW.target AND flags & 2; END`,
		`UPDATE members SET flags = flags | 2, data = x'78' WHERE member = x'' AND flags & 1 = 0`, `DELETE FROM blobs`)
	check("files inline", 3)
	reopen(OpenReadOnly)
	check("files inline, read-only", 3)
	reopen(Open)
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		if n, err := s.BlobSize(s.id.Sum(nil)); err == nil && n == 0 {
			break
		} else if time.Now().After(end) {
			t.Fatalf("no empty object: %v", err)
		}
	}
	check("files once inline", 3)
	var n int
	if err := s.db.row(`SELECT count(*) FROM sqlite_master WHERE name IN ('members_inline', 'members_data')`, nil, &n); err != nil || n != 0 {
		t.Errorf("%d of the inline files' index and trigger left (%v)", n, err)
	}

	// In a batch, seen by it alone; the meta replaced; the recipe that lists deleted.
	back := errors.New("back")
	if err := s.BatchScope(func(v reassemble.Store) error {
		if _, err := v.PutRecipe(other); err != nil {
			return err
		}
		listtest.Check(t, v.(*Store))
		return back
	}); err != back {
		t.Fatal(err)
	}
	check("rolled back", 3)
	id, _ := containers[0].ID()
	if err := s.ReplaceMeta(containers[0].Target.ID, id, containerOf(1, `{}`, append(awkward[1:12:12], awkward[12:]...)).Meta); err != nil {
		t.Fatal(err)
	}
	check("meta replaced", 3)
	for i, r := range containers {
		id, _ := r.ID()
		if err := s.TrashRecipe(r.Target.ID, id, "test"); err != nil {
			t.Fatal(err)
		}
		check("deleted", max(0, 2-i))
	}
	var left int
	if err := s.db.row(`SELECT (SELECT count(*) FROM listings) + (SELECT count(*) FROM members)`, nil, &left); err != nil || left != 0 {
		t.Errorf("%d rows left (%v)", left, err)
	}
}

// TestAbove looks up what holds objects that several containers share, out of path order, any
// of the containers being stale.
func TestAbove(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.db.stopBackground()
	mem := memstore.New()
	put := func(r *reassemble.Recipe) {
		t.Helper()
		for _, st := range []reassemble.Store{s, mem} {
			if _, err := st.PutRecipe(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	const shared = 0xf0 // the first byte of members' IDs
	for c := range byte(3) {
		r := containerOf(c+1, `{}`, []file{{path: "z"}, {path: "m", kind: "deflate"}, {path: "in", data: "x"}, {path: "a", kind: "zipcrypto-0-0badcafe-1-1234"}, {path: "none", none: true}, {path: "z", kind: "deflate"}})
		for _, i := range []int{1, 3, 4} {
			r.Inputs[i] = r.Inputs[0]
		}
		put(r)
	}
	for v := range 4 { // decoded by the latest version's alone
		put(&reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: reassemble.Hash{0x51}, Size: 9}, Op: "zlib@1", Params: []byte(`{}`),
			Inputs: []reassemble.InputSpec{reassemble.RefTo(reassemble.Hash{shared, byte(v)}, 9)}, Meta: &reassemble.Meta{Analyzer: fmt.Sprint("a@", v+1)}})
	}
	put(&reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: reassemble.Hash{0x50}, Size: 9}, Op: "zipcrypto@1", Params: []byte(`{}`), Inputs: []reassemble.InputSpec{reassemble.RefTo(reassemble.Hash{shared, 3}, 9)}})
	for _, name := range []string{"b", "c", "a"} {
		for _, st := range []reassemble.Store{s, mem} {
			if err := st.SetRef(name, reassemble.Hash{shared}); err != nil {
				t.Fatal(err)
			}
		}
	}
	listtest.Check(t, mem)
	for _, st := range []listtest.Store{s, mem} {
		es, err := st.EncodingsOf(t.Context(), []reassemble.Hash{{shared, 3}, {shared}})
		if want := (map[reassemble.Hash][]reassemble.EncodedAs{{shared, 3}: {{ID: reassemble.Hash{0x50}, Layer: reassemble.Encrypted}, {ID: reassemble.Hash{0x51}, Layer: reassemble.Compressed}}}); err != nil || !reflect.DeepEqual(es, want) {
			t.Errorf("%T: encodings %+v, %v, want %+v", st, es, err, want)
		}
	}
	for stale := range 8 { // a bit for each container, whose rows then say less
		for c := range 3 {
			h := reassemble.Hash{byte(c + 1)}
			if err := s.syncMembers(h); err != nil {
				t.Fatal(err)
			}
			if stale>>c&1 == 0 {
				continue
			}
			for _, q := range []string{`UPDATE listings SET stale = 1 WHERE target = ?`, `DELETE FROM members WHERE container = ? AND path <> 'm'`, `UPDATE members SET kind = 'wrong' WHERE container = ?`} {
				if _, err := s.db.Exec(q, h[:]); err != nil {
					t.Fatal(err)
				}
			}
		}
		if n, _ := listtest.Check(t, s); n != 3 || t.Failed() {
			t.Fatalf("%03b stale: %d containers", stale, n)
		}
	}
}

// TestFillListingsResumes stops the fill part way: what it did stays, and the next goes on.
func TestFillListingsResumes(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	const n = 700 // some groups
	if err := s.Batch(func() error {
		for i := range n {
			r := containerOf(1, fmt.Sprintf(`{"n":%d}`, i), []file{{path: "f"}})
			r.Target.ID = reassemble.Hash{byte(i >> 8), byte(i)}
			if _, err := s.PutRecipe(r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.db.stopBackground()
	if _, err := s.db.Exec(`UPDATE listings SET stale = 1`); err != nil {
		t.Fatal(err)
	}
	stale := func() (n int) { s.db.row(`SELECT count(*) FROM listings WHERE stale <> 0`, nil, &n); return n }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fillHook = func() { cancel() }
	defer func() { fillHook = nil }()
	if err := s.fillListings(ctx); !errors.Is(err, context.Canceled) && (err == nil || !strings.Contains(err.Error(), "interrupt")) {
		t.Fatalf("stopped: %v", err)
	}
	if got := stale(); got != n-256 {
		t.Errorf("stopped after a group: %d stale, want %d", got, n-256)
	}
	fillHook = nil
	if err := s.fillListings(t.Context()); err != nil || stale() != 0 {
		t.Errorf("gone on: %v, %d stale", err, stale())
	}
	listtest.Check(t, s)
}

// BenchmarkListing lists a container of 130,000 files as an ext4 image has them: warm, and
// cold, from a store just opened (the system's cache of its file stays).
func BenchmarkListing(b *testing.B) {
	dir := b.TempDir()
	s, err := Init(dir)
	if err != nil {
		b.Fatal(err)
	}
	var files []file
	for i := range 130000 { // 26 at the top, 52 directories in each, 96 or 97 files in those
		files = append(files, file{path: fmt.Sprintf("top%c/some directory %02d/file with a name %06d.bin", 'a'+i%26, i/26%52, i)})
	}
	r := containerOf(1, `{}`, files)
	start := time.Now()
	if err := s.Batch(func() error { _, err := s.PutRecipe(r); return err }); err != nil {
		b.Fatal(err)
	}
	b.Logf("put in %v", time.Since(start))
	for _, bb := range []struct {
		name string
		do   func() (int, error)
		want int
	}{
		{"top", func() (int, error) { l, err := s.MembersIn(b.Context(), r.Target.ID, ""); return len(l.Entries), err }, 26},
		{"directories", func() (int, error) {
			l, err := s.MembersIn(b.Context(), r.Target.ID, "topc")
			return len(l.Entries), err
		}, 52},
		{"files", func() (int, error) {
			l, err := s.MembersIn(b.Context(), r.Target.ID, "topc/some directory 07")
			return len(l.Entries), err
		}, 97},
		{"path", func() (int, error) {
			m, _, err := s.MemberAt(b.Context(), r.Target.ID, files[77777].path)
			return int(m.Size), err
		}, 77777},
		{"info", func() (int, error) {
			m, err := s.ObjectInfos(b.Context(), []reassemble.Hash{r.Target.ID})
			return len(m), err
		}, 1},
	} {
		run := func(b *testing.B, before func()) {
			for b.Loop() {
				before()
				if n, err := bb.do(); err != nil || n != bb.want {
					b.Fatalf("%d, want %d: %v", n, bb.want, err)
				}
			}
		}
		b.Run(bb.name+"/warm", func(b *testing.B) { run(b, func() {}) })
		b.Run(bb.name+"/cold", func(b *testing.B) {
			run(b, func() {
				b.StopTimer()
				defer b.StartTimer()
				if err := s.Close(); err != nil {
					b.Fatal(err)
				}
				if s, err = Open(dir); err != nil {
					b.Fatal(err)
				}
			})
		})
	}
	s.Close()
}

// TestListedByVersion opens a store whose listing was made when the first recipe was listed.
func TestListedByVersion(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	for _, v := range []int{1, 4} {
		r := containerOf(1, fmt.Sprintf(`{"v":%d}`, v), []file{{path: fmt.Sprint("of ", v)}})
		r.Meta.Analyzer = fmt.Sprint("a@", v)
		if _, err := s.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{`UPDATE listings SET analyzer = 'a@1'`, `UPDATE members SET path = 'of 1'`, `DELETE FROM settings WHERE key = 'listed-by'`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if ro, err := OpenReadOnly(dir); err == nil {
		ro.Close()
		t.Error("opened read-only, listing the older")
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	listtest.Check(t, s)
	for n := 1; n > 0; time.Sleep(time.Millisecond) {
		if err := s.db.row(`SELECT count(*) FROM listings WHERE stale <> 0`, nil, &n); err != nil {
			t.Fatal(err)
		}
	}
	listtest.Check(t, s)
	if l, err := s.MembersIn(t.Context(), reassemble.Hash{1}, ""); err != nil || l.Analyzer != "a@4" || len(l.Entries) != 1 || l.Entries[0].Name != "of 4" {
		t.Errorf("lists %+v, %v", l, err)
	}
}

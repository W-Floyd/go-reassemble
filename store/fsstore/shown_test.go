package fsstore

import (
	"container/list"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/listtest"
	"github.com/W-Floyd/go-reassemble/internal/sqliteuri"
)

// shownStore has a container of n files in directories of per: a third plain, a third
// deflated, a third encrypted and deflated, each file with an alias of every kind.
func shownStore(tb testing.TB, n, per int) (*Store, reassemble.Hash) {
	tb.Helper()
	s, err := Init(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { s.Close() })
	id := func(kind byte, i int) (h reassemble.Hash) {
		binary.BigEndian.PutUint32(h[:], uint32(i)*2654435761) // spread, as hashes are
		h[4], h[5] = kind, 1
		return h
	}
	c := &reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: reassemble.Hash{1}, Size: 1}, Op: "splice@1", Params: []byte(`{}`), Meta: &reassemble.Meta{Analyzer: "zip@1"}}
	if err := s.Batch(func() error {
		wrap := func(target, in reassemble.Hash, op string) error {
			_, err := s.PutRecipe(&reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: target, Size: 50}, Op: op, Params: []byte(`{}`),
				Inputs: []reassemble.InputSpec{reassemble.RefTo(in, 100), {Data: make([]byte, 40)}}, Meta: &reassemble.Meta{Analyzer: "deflate@7", Created: "2026-01-01T00:00:00Z"}})
			return err
		}
		for i := range n {
			plain, member, kind := id('p', i), id('p', i), ""
			if i%3 > 0 {
				member, kind = id('d', i), "deflate"
				if err := wrap(member, plain, "preflate@1"); err != nil {
					return err
				}
			}
			if i%3 > 1 {
				inner := member
				member, kind = id('z', i), "zipcrypto-8-0badcafe-100-1234"
				if err := wrap(member, inner, "zipcrypto@1"); err != nil {
					return err
				}
			}
			var as []reassemble.Alias
			for k, kind := range reassemble.AllAliasKinds() {
				as = append(as, reassemble.Alias{Kind: kind, Digest: append(plain[:8:8], byte(k))})
			}
			if err := s.AddAliases(plain, 100, as); err != nil {
				return err
			}
			if err := s.exec(`INSERT INTO blobs (id, size, zstd, data, stored) VALUES (?, 100, 0, x'00', 1)`, plain[:]); err != nil {
				return err
			}
			c.Meta.Entries = append(c.Meta.Entries, reassemble.Entry{Input: i, Path: fmt.Sprintf("dir%04d/file%06d.bin", i/per, i), Kind: kind})
			c.Inputs = append(c.Inputs, reassemble.RefTo(member, 50))
		}
		_, err := s.PutRecipe(c)
		return err
	}); err != nil {
		tb.Fatal(err)
	}
	return s, c.Target.ID
}

// perEntry looks up of each of ms what a listing shows of it, one at a time.
func perEntry(tb testing.TB, s *Store, ms []reassemble.ListedMember) (digests int) {
	for _, m := range ms {
		h := m.Member
		for _, ops := range [][]string{{"zipcrypto@1"}, {"preflate@1"}} {
			if m.Kind == "" || m.Kind == "deflate" && ops[0] == "zipcrypto@1" {
				continue
			}
			rs, err := s.Recipes(h)
			if err != nil {
				tb.Fatal(err)
			}
			for _, r := range rs {
				if slices.Contains(ops, r.Op) {
					h = r.Inputs[0].Ref.ID
				}
			}
		}
		if _, err := s.ObjectInfos(tb.Context(), []reassemble.Hash{h}); err != nil {
			tb.Fatal(err)
		}
		as, err := s.Aliases(h)
		if err != nil {
			tb.Fatal(err)
		}
		for _, a := range as {
			if a.Kind == reassemble.KindSHA256 || a.Kind == reassemble.KindMD5 || a.Kind == reassemble.KindSHA1 {
				digests++
			}
		}
	}
	return digests
}

// shown looks up of all of ms what perEntry does.
func shown(tb testing.TB, s *Store, ms []reassemble.ListedMember) (digests int) {
	fs, err := s.MemberFiles(tb.Context(), ms)
	if err != nil {
		tb.Fatal(err)
	}
	hs := make([]reassemble.Hash, len(fs))
	for i, f := range fs {
		hs[i] = f.Member
	}
	if _, err := s.ObjectInfos(tb.Context(), hs); err != nil {
		tb.Fatal(err)
	}
	as, err := s.AliasesOf(tb.Context(), hs, reassemble.KindSHA256, reassemble.KindMD5, reassemble.KindSHA1)
	if err != nil {
		tb.Fatal(err)
	}
	for _, h := range hs {
		digests += len(as[h].Aliases)
	}
	return digests
}

func BenchmarkShown(b *testing.B) {
	const n = 10_000
	for _, per := range []int{4, 100, n} {
		s, c := shownStore(b, n, per)
		for _, way := range []struct {
			name string
			look func(testing.TB, *Store, []reassemble.ListedMember) int
		}{{"each", perEntry}, {"batched", shown}} {
			b.Run(fmt.Sprintf("%s/%d a directory", way.name, per), func(b *testing.B) {
				for b.Loop() {
					decodedRecipes = &recipeCache{max: decodedRecipes.max, m: map[reassemble.Hash]*list.Element{}}
					digests := 0
					top, err := s.MembersIn(b.Context(), c, "")
					if err != nil {
						b.Fatal(err)
					}
					for _, d := range top.Entries {
						l, err := s.MembersIn(b.Context(), c, d.Name)
						if err != nil {
							b.Fatal(err)
						}
						digests += way.look(b, s, l.Entries)
					}
					if digests != 3*n {
						b.Fatalf("%d digests", digests)
					}
				}
			})
		}
	}
}

// counted is a driver that counts the statements run on its connections.
type counted struct {
	d   driver.Driver
	dsn string
	n   *atomic.Int64
}

func (c counted) Driver() driver.Driver { return c.d }
func (c counted) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.d.Open(c.dsn)
	return countedConn{conn, c.n}, err
}

type countedConn struct {
	driver.Conn
	n *atomic.Int64
}

func (c countedConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, o)
}

func (c countedConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.n.Add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c countedConn) Prepare(q string) (driver.Stmt, error) {
	st, err := c.Conn.Prepare(q)
	return countedStmt{st, c.n}, err
}

type countedStmt struct {
	driver.Stmt
	n *atomic.Int64
}

func (s countedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	s.n.Add(1)
	return s.Stmt.(driver.StmtQueryContext).QueryContext(ctx, args)
}

// TestShownQueries has a directory cost as many queries of 1,000 entries as of 10.
func TestShownQueries(t *testing.T) {
	var ns []int64
	for _, entries := range []int{10, 1000} {
		w, c := shownStore(t, entries, entries)
		s, err := OpenReadOnly(w.dir) // which reads nothing in the background, to be counted
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var n atomic.Int64
		rd := s.db.rd
		s.db.rd = &readDB{DB: sql.OpenDB(counted{rd.Driver(), sqliteuri.File(filepath.Join(s.dir, "store.db")) + readPragmas, &n})}
		if err := s.db.rd.keep(); err != nil {
			t.Fatal(err)
		}
		l, err := s.MembersIn(t.Context(), c, "dir0000")
		if err != nil || len(l.Entries) != entries {
			t.Fatalf("%d entries, want %d: %v", len(l.Entries), entries, err)
		}
		if got := shown(t, s, l.Entries); got != 3*entries {
			t.Errorf("%d digests, want %d", got, 3*entries)
		}
		var hs []reassemble.Hash
		for _, m := range l.Entries {
			hs = append(hs, m.Member)
		}
		if _, held, _ := aboveAll(t, s, hs); held != entries {
			t.Errorf("%d memberships, want %d", held, entries)
		}
		ns = append(ns, n.Load())
		s.db.rd.Close()
		s.db.rd = rd
		listtest.Check(t, s)
	}
	t.Logf("%d queries", ns)
	if ns[0] == 0 || ns[0] != ns[1] {
		t.Errorf("%d queries for 10 entries, %d for 1,000", ns[0], ns[1])
	}
}

// TestAliasesOfGone leaves out an object deleted as its aliases were made, whose rows stay.
func TestAliasesOfGone(t *testing.T) {
	s, c := shownStore(t, 9, 9)
	gone := reassemble.Hash{0xee}
	if err := s.AddAliases(gone, 1, []reassemble.Alias{{Kind: reassemble.KindMD5, Digest: []byte{1}}}); err != nil {
		t.Fatal(err)
	}
	as, err := s.AliasesOf(t.Context(), []reassemble.Hash{gone, c}, reassemble.KindMD5)
	if _, ok := as[gone]; ok || err != nil || len(as) != 1 || len(as[c].Pending) != 1 {
		t.Errorf("%+v, %v, want the container's alone, pending", as, err)
	}
}

// TestEachID has the query give back the IDs it is passed, whatever is in them.
func TestEachID(t *testing.T) {
	s, _ := shownStore(t, 1, 1)
	many := make([]reassemble.Hash, 5000)
	for i := range many {
		binary.BigEndian.PutUint32(many[i][28:], uint32(i)) // the first all zeros
	}
	text := reassemble.Hash([]byte("00,00]\"',\xff\xfe\x00\xc3 0,0 abcdefghijklmn"))
	for _, hs := range [][]reassemble.Hash{nil, {text}, {text, {}, text}, many} {
		var got []reassemble.Hash
		if err := s.db.rows(eachID, []any{idList(hs)}, func(rows *sql.Rows) error {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return err
			}
			h, err := hashOf(b)
			got = append(got, h)
			return err
		}); err != nil || !slices.Equal(got, hs) {
			t.Errorf("%d IDs: got %d, %v", len(hs), len(got), err)
		}
	}
}

// TestShownPlans has each query seek by the IDs it is given.
func TestShownPlans(t *testing.T) {
	s, c := shownStore(t, 9, 9)
	for _, tt := range []struct {
		q    string
		args []any
		want []string // the steps but for those of the list and of sorting
	}{
		{aliasesIn, []any{`["md5"]`}, []string{"SEARCH aliases USING COVERING INDEX aliases_id (id=?)"}},
		{refsIn, nil, []string{"SEARCH refs USING INDEX refs_id (id=?)"}},
		{membersOfIn, []any{true}, []string{"SEARCH m USING INDEX members_member (member=?)", "SEARCH l USING PRIMARY KEY (target=?)"}},
		{staleHolders, nil, []string{"SEARCH i USING PRIMARY KEY (input=?)", "SEARCH l USING PRIMARY KEY (target=?)"}},
		{smallParents, nil, []string{"SEARCH i USING PRIMARY KEY (input=?)", "SEARCH n USING COVERING INDEX recipe_inputs_recipe (target=? AND recipe=?)", "SEARCH r USING INDEX sqlite_autoindex_recipes_1 (target=? AND id=?)"}},
	} {
		var got []string
		if err := s.db.rows(`EXPLAIN QUERY PLAN `+tt.q, append([]any{idList([]reassemble.Hash{c})}, tt.args...), func(rows *sql.Rows) error {
			var a, b, x int
			var step string
			err := rows.Scan(&a, &b, &x, &step)
			if (strings.HasPrefix(step, "SEARCH") || strings.HasPrefix(step, "SCAN")) && step != "SCAN CONSTANT ROW" && !strings.Contains(step, "json_each") && !strings.Contains(step, "(subquery") {
				got = append(got, step)
			}
			return err
		}); err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%s\nplan %q, %v, want %q", tt.q, got, err, tt.want)
		}
	}
}

// aboveEach looks up what holds each of hs, one at a time.
func aboveEach(tb testing.TB, s *Store, hs []reassemble.Hash) (refs, held, encoded int) {
	must := func(err error) {
		if err != nil {
			tb.Fatal(err)
		}
	}
	for _, h := range hs {
		names, err := s.RefsOf(h)
		must(err)
		refs += len(names)
		ms, err := s.MembershipsOf(h)
		must(err)
		for _, m := range ms {
			at, _, err := s.MemberAt(tb.Context(), m.Container, m.Path)
			must(err)
			if at.Member == h {
				held++
			}
		}
		ps, err := s.Parents(h)
		must(err)
		infos, err := s.ObjectInfos(tb.Context(), ps)
		must(err)
		for _, p := range ps {
			if infos[p].Lists {
				continue
			}
			rs, err := s.Recipes(p)
			must(err)
			reassemble.Decodes(rs, func(to reassemble.Hash, _ reassemble.Layer) {
				if to == h {
					encoded++
				}
			})
		}
	}
	return refs, held, encoded
}

// aboveAll looks up of all of hs what aboveEach does.
func aboveAll(tb testing.TB, s *Store, hs []reassemble.Hash) (refs, held, encoded int) {
	names, err := s.RefsOfAll(tb.Context(), hs)
	if err != nil {
		tb.Fatal(err)
	}
	ms, err := s.MembershipsOfAll(tb.Context(), hs)
	if err != nil {
		tb.Fatal(err)
	}
	es, err := s.EncodingsOf(tb.Context(), hs)
	if err != nil {
		tb.Fatal(err)
	}
	for _, h := range hs {
		refs, held, encoded = refs+len(names[h]), held+len(ms[h]), encoded+len(es[h])
	}
	return refs, held, encoded
}

// aboveOf is n objects spread over a shownStore of size's: files, a third of them held as
// they are, two thirds in a layer. Each has a ref.
func aboveOf(tb testing.TB, s *Store, size, n int) (hs []reassemble.Hash) {
	tb.Helper()
	if err := s.Batch(func() error {
		for k := range n {
			var h reassemble.Hash
			binary.BigEndian.PutUint32(h[:], uint32(k*(size/n))*2654435761)
			h[4], h[5] = 'p', 1
			hs = append(hs, h)
			if err := s.SetRef(fmt.Sprintf("file/%06d", k), h); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		tb.Fatal(err)
	}
	return hs
}

func BenchmarkAbove(b *testing.B) {
	const size, n = 100_000, 1000 // of size/n apart, a third are of each kind
	s, _ := shownStore(b, size, 100)
	hs := aboveOf(b, s, size, n)
	for _, way := range []struct {
		name string
		look func(testing.TB, *Store, []reassemble.Hash) (int, int, int)
	}{{"each", aboveEach}, {"batched", aboveAll}} {
		b.Run(way.name, func(b *testing.B) {
			for b.Loop() {
				decodedRecipes = &recipeCache{max: decodedRecipes.max, m: map[reassemble.Hash]*list.Element{}}
				if r, h, e := way.look(b, s, hs); r != n || h != 334 || e != 666 {
					b.Fatalf("%d refs, %d memberships, %d encodings", r, h, e)
				}
			}
		})
	}
}

// TestAboveStops has a done ctx stop each lookup.
func TestAboveStops(t *testing.T) {
	s, _ := shownStore(t, 9, 9)
	hs := aboveOf(t, s, 9, 9)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for name, look := range map[string]func() error{
		"RefsOfAll":        func() error { _, err := s.RefsOfAll(ctx, hs); return err },
		"MembershipsOfAll": func() error { _, err := s.MembershipsOfAll(ctx, hs); return err },
		"EncodingsOf":      func() error { _, err := s.EncodingsOf(ctx, hs); return err },
	} {
		if err := look(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestShownAtOnce has more readers than connections, as the store is written to.
func TestShownAtOnce(t *testing.T) {
	const n = 300
	s, c := shownStore(t, n, n)
	l, err := s.MembersIn(t.Context(), c, "dir0000")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 * readConns {
		wg.Go(func() {
			for range 10 {
				if got := shown(t, s, l.Entries); got != 3*n {
					t.Errorf("%d digests, want %d", got, 3*n)
				}
				if rs, err := s.Recipes(c); err != nil || len(rs) != 1 {
					t.Errorf("%d recipes, %v", len(rs), err)
				}
			}
		})
	}
	for i := range 50 {
		if err := s.AddNote("x", []string{fmt.Sprint(i)}); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
}

// BenchmarkReaders looks up many objects at a time from several goroutines at once.
func BenchmarkReaders(b *testing.B) {
	defer func(n int) { readConns = n }(readConns)
	readConns = 32
	const n, each = 60_000, 500
	s, c := shownStore(b, n, n)
	top, err := s.MembersIn(b.Context(), c, "dir0000")
	if err != nil {
		b.Fatal(err)
	}
	fs, err := s.MemberFiles(b.Context(), top.Entries)
	if err != nil {
		b.Fatal(err)
	}
	for _, way := range []struct {
		name string
		look func(hs []reassemble.Hash) (int, error)
	}{
		{"ObjectInfos", func(hs []reassemble.Hash) (int, error) {
			m, err := s.ObjectInfos(b.Context(), hs)
			return len(m), err
		}},
		{"AliasesOf", func(hs []reassemble.Hash) (int, error) {
			m, err := s.AliasesOf(b.Context(), hs, reassemble.KindSHA256, reassemble.KindMD5, reassemble.KindSHA1)
			return len(m), err
		}},
	} {
		for _, readers := range []int{1, 4, 8, 16, 32} {
			b.Run(fmt.Sprintf("%s/%d", way.name, readers), func(b *testing.B) {
				var left atomic.Int64
				left.Store(int64(b.N))
				var wg sync.WaitGroup
				for r := range readers {
					wg.Go(func() {
						rnd := rand.New(rand.NewPCG(1, uint64(r)))
						hs := make([]reassemble.Hash, each)
						for left.Add(-1) >= 0 {
							for i := range hs {
								hs[i] = fs[rnd.IntN(len(fs))].Member
							}
							if got, err := way.look(hs); err != nil || got == 0 {
								b.Error(got, err)
								return
							}
						}
					})
				}
				wg.Wait()
				b.ReportMetric(float64(b.N)*each/b.Elapsed().Seconds()/1000, "klookups/s")
			})
		}
	}
}

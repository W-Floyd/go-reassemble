package fsstore

import (
	"container/list"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"fmt"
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
	var plan string
	if err := s.db.rows(`EXPLAIN QUERY PLAN `+aliasesIn, []any{idList([]reassemble.Hash{c}), `["md5"]`}, func(rows *sql.Rows) error {
		var a, b, x int
		var step string
		err := rows.Scan(&a, &b, &x, &step)
		plan += step + "\n"
		return err
	}); err != nil || !strings.Contains(plan, "aliases_id (id=?)") {
		t.Errorf("seeks an object more than once: %v\n%s", err, plan)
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

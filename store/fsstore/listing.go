package fsstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// listingsSchema has a row for each target of a recipe: its size, and the analyzer of the
// recipe its members rows are of, NULL if it lists none. Triggers count, by any process, the
// changes to its recipes its rows do not have yet: while stale is not 0 it is listed from
// the recipes themselves. An older build's writes, and a store's from before the table, are
// so too, until fillListings gets to them.
const listingsSchema = `
CREATE TABLE IF NOT EXISTS listings (target BLOB PRIMARY KEY, size INTEGER, analyzer TEXT, stale INTEGER NOT NULL) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS listings_recipe_insert AFTER INSERT ON recipes BEGIN
  INSERT INTO listings (target, stale) VALUES (NEW.target, 1) ON CONFLICT (target) DO UPDATE SET stale = stale + 1;
END;
CREATE TRIGGER IF NOT EXISTS listings_recipe_delete AFTER DELETE ON recipes BEGIN
  INSERT INTO listings (target, stale) VALUES (OLD.target, 1) ON CONFLICT (target) DO UPDATE SET stale = stale + 1;
END;
CREATE TRIGGER IF NOT EXISTS listings_recipe_update AFTER UPDATE ON recipes BEGIN
  INSERT INTO listings (target, stale) VALUES (NEW.target, 1) ON CONFLICT (target) DO UPDATE SET stale = stale + 1;
END;
`

// listingIndexes seek a directory in a container, and find what it has Apart. They take the
// place of members_container.
const listingIndexes = `
CREATE INDEX IF NOT EXISTS members_path ON members (container, path);
CREATE INDEX IF NOT EXISTS members_apart ON members (container) WHERE flags >= 4;
DROP INDEX IF EXISTS members_container;
`

// inlineIndexes finds the rows inline, few if any, and forgets their data when a recipe of
// their container changes: an older build, making the rows again, would leave it.
const inlineIndexes = `
CREATE INDEX IF NOT EXISTS members_inline ON members (container) WHERE flags & 2;
CREATE TRIGGER IF NOT EXISTS members_data AFTER UPDATE OF stale ON listings WHEN NEW.stale > OLD.stale BEGIN
  UPDATE members SET data = NULL WHERE container = NEW.target AND flags & 2;
END;
`

// dataless is whether a container has inline rows without their data, an older build's: it is
// listed from its recipe until fillNames, which that build left it to as well, makes them again.
// Without the + it could read every row in the store by its size.
const dataless = `SELECT EXISTS (SELECT 1 FROM members WHERE container = ? AND flags & 2 AND data IS NULL AND +size > 0)`

// members.flags. No object is a row inline: search has it only if asked (MemberQuery.Inline).
const (
	flagEmpty  = 1
	flagInline = 2
	flagApart  = 4 // members_apart's
)

func flagsOf(m reassemble.ListedMember) (f int) {
	if m.Empty {
		f |= flagEmpty
	}
	if m.Inline {
		f |= flagInline
	}
	if m.Apart() {
		f |= flagApart
	}
	return f
}

// listedByQuery is 1 if listings are made by reassemble.ListedRecipe's rule.
const listedByQuery = `SELECT count(*) FROM settings WHERE key = 'listed-by' AND value = 'version'`

const dataColumn = `SELECT count(*) FROM pragma_table_info('members') WHERE name = 'data'`

// migrateListings gives a store made before listings the table, every target stale, and
// members its new columns: quick, whatever its size. The rest is fillListings'.
func migrateListings(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('members') WHERE name = 'flags'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE members ADD COLUMN kind TEXT NOT NULL DEFAULT ''; ALTER TABLE members ADD COLUMN flags INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	if err := tx.QueryRow(dataColumn).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE members ADD COLUMN data BLOB`); err != nil {
			return err
		}
	}
	if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'listings'`).Scan(&n); err != nil {
		return err
	}
	if _, err := tx.Exec(listingsSchema); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`INSERT INTO listings (target, stale) SELECT DISTINCT target, 1 FROM recipes`); err != nil {
			return err
		}
	}
	// Listings made when the first recipe was listed, whatever its analyzer's version: stale
	// where there is a choice.
	if err := tx.QueryRow(listedByQuery).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`UPDATE listings SET stale = stale + 1 WHERE target IN (SELECT target FROM recipes GROUP BY target HAVING count(*) > 1);
INSERT INTO settings VALUES ('listed-by', 'version')`); err != nil {
			return err
		}
	}
	// With no rows, or no index they are found by already, they are made here.
	var rows int
	if err := tx.QueryRow(`SELECT (SELECT count(*) FROM (SELECT 1 FROM members LIMIT 1)), (SELECT count(*) FROM sqlite_master WHERE name = 'members_container')`).Scan(&rows, &n); err != nil {
		return err
	}
	if rows == 0 || n == 0 {
		if _, err := tx.Exec(listingIndexes); err != nil {
			return err
		}
	}
	if rows == 0 {
		if _, err := tx.Exec(inlineIndexes); err != nil {
			return err
		}
	}
	return nil
}

// fillHook, for tests, is called after each group fillListings commits.
var fillHook func()

// fillListings makes the indexes a store from before them lacks, then brings every stale
// listing up to date, a group to a transaction: stopped, by the store closing or a crash,
// the next writable open goes on. Until it is done, lists read recipes.
func (s *Store) fillListings(ctx context.Context) error {
	if err := s.indexListings(ctx); err != nil {
		return err
	}
	var total int
	if err := s.db.rd.QueryRowContext(ctx, `SELECT count(*) FROM listings WHERE stale <> 0`).Scan(&total); err != nil || total == 0 {
		return err
	}
	f := startFilling("listing stale containers", s.dir, total)
	after := []byte{}
	for {
		var group []reassemble.Hash
		err := scanRowsCtx(ctx, s.db.rd, `SELECT target FROM listings WHERE target > ? AND stale <> 0 ORDER BY target LIMIT 256`, []any{after}, func(rows *sql.Rows) error {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return err
			}
			h, err := hashOf(b)
			group = append(group, h)
			return err
		})
		if err != nil {
			return err
		}
		if len(group) == 0 {
			f.log("done")
			return nil
		}
		last := group[len(group)-1]
		// Decoded before the write lock is taken, and then found by syncMembers in the cache.
		var sound []reassemble.Hash
		members := 0
		for _, h := range group {
			if err := ctx.Err(); err != nil {
				return err
			}
			rs, err := scanRecipes(s.db.rd, recipesOfTarget, []any{h[:]})
			if err != nil { // left stale: listing it says what is wrong
				slog.Warn("listing stale containers: left one whose recipe cannot be read", "store", s.dir, "container", h, "err", err)
				continue
			}
			sound = append(sound, h)
			if l := reassemble.ListMembers(rs); l != nil {
				members += len(l.Members)
			}
			if members > 20000 {
				last = h
				break
			}
		}
		if err := s.BatchScope(func(v reassemble.Store) error {
			for _, h := range sound {
				if err := v.(*Store).syncMembers(h); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		after = last[:]
		f.done, f.rows = f.done+len(sound), f.rows+members
		f.tick()
		if fillHook != nil {
			fillHook()
		}
	}
}

// indexListings makes the indexes of listings. It holds the write lock throughout: 1 s a
// million members on an M4 Max.
func (s *Store) indexListings(ctx context.Context) error {
	ok, err := indexed(ctx, s.db.rd)
	if err != nil {
		return err
	}
	var inline int
	if err := s.db.rd.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name = 'members_inline'`).Scan(&inline); err != nil || ok && inline > 0 {
		return err
	}
	start := time.Now()
	slog.Info("making the indexes of listings", "store", s.dir)
	s.db.wlock.Lock()
	defer s.db.wlock.Unlock()
	tx, err := s.db.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, listingIndexes+inlineIndexes); err != nil {
		return err
	}
	s.db.writes.Add(1)
	if err := tx.Commit(); err != nil {
		return err
	}
	slog.Info("made the indexes of listings", "store", s.dir, "elapsed", time.Since(start).Round(time.Millisecond))
	return nil
}

// filling logs a background step: its start, its end, and how far it is every fillEvery.
type filling struct {
	what, store       string
	done, total, rows int
	start, logged     time.Time
}

// fillEvery is how often a filling logs how far it is.
var fillEvery = 30 * time.Second

func startFilling(what, store string, total int) *filling {
	now := time.Now()
	slog.Info(what+": started", "store", store, "containers", total)
	return &filling{what: what, store: store, total: total, start: now, logged: now}
}

func (f *filling) tick() {
	if time.Since(f.logged) >= fillEvery {
		f.logged = time.Now()
		f.log("going on")
	}
}

func (f *filling) log(how string) {
	slog.Info(f.what+": "+how, "store", f.store, "containers", f.done, "of", f.total, "rows", f.rows, "elapsed", time.Since(f.start).Round(time.Millisecond))
}

// indexed reports whether listingIndexes are made.
func indexed(ctx context.Context, on querier) (bool, error) {
	var n int
	err := on.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name = 'members_path'`).Scan(&n)
	return n > 0, err
}

// fillInBackground runs fillListings, then fillNames, until the store closes, trying again
// after a failure: another process may hold the write lock.
func (s *Store) fillInBackground() {
	defer s.db.bg.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-s.db.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	for {
		// Names do not wait for listings that fail.
		err := errors.Join(s.fillListings(ctx), s.fillNames(ctx))
		if err == nil || ctx.Err() != nil {
			return
		}
		slog.Warn("bringing listings and names up to date failed; trying again in a minute", "store", s.dir, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// syncMembers brings target's member rows and listing up to date with its recipes, writing
// only the paths that differ: each row costs its path's index.
func (s *Store) syncMembers(target reassemble.Hash) error {
	b := s.db.cur()
	if b == nil {
		return s.BatchScope(func(v reassemble.Store) error { return v.(*Store).syncMembers(target) })
	}
	b.syncMu.Lock()
	defer b.syncMu.Unlock()
	// A write first, so that the reads below are of the transaction that writes.
	if err := s.exec(`UPDATE listings SET stale = stale WHERE target = ?`, target[:]); err != nil {
		return err
	}
	var stale, unnamed int64
	if err := s.db.row(`SELECT coalesce(max(stale), 0), coalesce(max(unnamed), 0) FROM listings WHERE target = ?`, []any{target[:]}, &stale, &unnamed); err != nil {
		return err
	}
	rs, err := s.recipes(recipesOfTarget, target[:])
	if err != nil {
		return err
	}
	l := reassemble.ListMembers(rs)
	if l == nil {
		if err := s.exec(`DELETE FROM members WHERE container = ?`, target[:]); err != nil {
			return err
		}
	} else if changed, err := s.syncRows(target, l.Members); err != nil {
		return err
	} else if changed && unnamed <= stale { // else fillNames is to do it all
		if err := s.syncNames(target); err != nil {
			return err
		}
	}
	if len(rs) == 0 {
		return s.exec(`DELETE FROM listings WHERE target = ? AND stale = ?`, target[:], stale)
	}
	var analyzer any
	if l != nil {
		analyzer = l.Analyzer
	}
	// What another writer has changed since is left counted.
	return s.exec(`INSERT INTO listings (target, size, analyzer, stale, unnamed) VALUES (?1, ?2, ?3, 0, 0) ON CONFLICT (target) DO UPDATE SET size = ?2, analyzer = ?3, stale = stale - ?4, unnamed = unnamed - ?4`,
		target[:], rs[0].Target.Size, analyzer, stale)
}

type memberRow struct {
	seq    int64
	path   string
	member []byte
	size   int64
	kind   string
	flags  int
	data   []byte
}

func (r *memberRow) is(m reassemble.ListedMember) bool {
	return r.size == m.Size && string(r.member) == string(memberID(m.Member))
}

// syncRows makes container's rows ms, those of one path in ms' order, and reports whether
// they were not.
func (s *Store) syncRows(container reassemble.Hash, ms []reassemble.ListedMember) (changed bool, err error) {
	want := make(map[string][]int, len(ms))
	for i, m := range ms {
		want[m.Name] = append(want[m.Name], i)
	}
	var drop []int64
	var change []memberRow
	var group []memberRow // of one path
	end := func() {
		if len(group) == 0 {
			return
		}
		is := want[group[0].path]
		same := len(is) == len(group)
		for i := 0; same && i < len(is); i++ {
			same = group[i].is(ms[is[i]])
		}
		for i, r := range group {
			if !same {
				drop = append(drop, r.seq)
			} else if m := ms[is[i]]; r.kind != m.Kind || r.flags != flagsOf(m) || !bytes.Equal(r.data, m.Data) {
				r.kind, r.flags, r.data = m.Kind, flagsOf(m), m.Data
				change = append(change, r)
			}
		}
		if same {
			delete(want, group[0].path)
		}
		group = group[:0]
	}
	err = s.db.rows(`SELECT seq, path, member, size, kind, flags, data FROM members WHERE container = ? ORDER BY path, seq`, []any{container[:]}, func(rows *sql.Rows) error {
		var r memberRow
		if err := rows.Scan(&r.seq, &r.path, &r.member, &r.size, &r.kind, &r.flags, &r.data); err != nil {
			return err
		}
		if len(group) > 0 && group[0].path != r.path {
			end()
		}
		group = append(group, r)
		return nil
	})
	if err != nil {
		return false, err
	}
	end()
	for _, seq := range drop {
		if err := s.exec(`DELETE FROM members WHERE seq = ?`, seq); err != nil {
			return false, err
		}
	}
	for _, r := range change {
		if err := s.exec(`UPDATE members SET kind = ?, flags = ?, data = ? WHERE seq = ?`, r.kind, r.flags, r.data, r.seq); err != nil {
			return false, err
		}
	}
	for _, m := range ms {
		if _, ok := want[m.Name]; !ok {
			continue
		}
		if err := s.exec(`INSERT INTO members (container, path, member, size, kind, flags, data) VALUES (?, ?, ?, ?, ?, ?, ?)`, container[:], m.Name, memberID(m.Member), m.Size, m.Kind, flagsOf(m), m.Data); err != nil {
			return false, err
		}
	}
	return len(drop)+len(change)+len(want) > 0, nil
}

func (s *Store) MembersIn(ctx context.Context, c reassemble.Hash, dir string) (out reassemble.Listing, err error) {
	err = s.lister(ctx, c, func(on querier, l *reassemble.MemberList, whole bool) (err error) {
		if !whole {
			if l.Members, err = level(ctx, on, c, dir); err != nil {
				return err
			}
			if err = withData(on, c, l); err != nil {
				return err
			}
		}
		out, err = l.In(dir)
		return err
	})
	return out, err
}

func (s *Store) MemberAt(ctx context.Context, c reassemble.Hash, path string) (m reassemble.ListedMember, rest string, err error) {
	err = s.lister(ctx, c, func(on querier, l *reassemble.MemberList, whole bool) (err error) {
		if !whole {
			if l.Members, err = along(ctx, on, c, path); err != nil {
				return err
			}
			if err = withData(on, c, l); err != nil {
				return err
			}
		}
		m, rest, err = l.At(path)
		return err
	})
	return m, rest, err
}

// lister runs fn at one snapshot with c's list: whole, from its recipes, if its rows are not
// up to date; else without members, which fn reads.
func (s *Store) lister(ctx context.Context, c reassemble.Hash, fn func(on querier, l *reassemble.MemberList, whole bool) error) error {
	return s.db.snapshot(nil, func(on querier) error {
		var analyzer sql.NullString
		var stale int64
		err := on.QueryRowContext(ctx, `SELECT analyzer, stale FROM listings WHERE target = ?`, c[:]).Scan(&analyzer, &stale)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		ready := true
		if stale == 0 && analyzer.Valid {
			if ready, err = indexed(ctx, on); err != nil {
				return err
			}
		}
		if stale != 0 || !ready {
			rs, err := scanRecipes(on, recipesOfTarget, []any{c[:]})
			if err != nil {
				return err
			}
			if l := reassemble.ListMembers(rs); l != nil {
				return fn(on, l, true)
			}
		} else if analyzer.Valid {
			return fn(on, &reassemble.MemberList{Analyzer: analyzer.String}, false)
		}
		return fmt.Errorf("%w: %s", reassemble.ErrNotContainer, c)
	})
}

// withData lists all of c from its recipes in l's place if a row of l is dataless.
func withData(on querier, c reassemble.Hash, l *reassemble.MemberList) error {
	if !slices.ContainsFunc(l.Members, func(m reassemble.ListedMember) bool { return m.Inline && m.Data == nil }) {
		return nil
	}
	rs, err := scanRecipes(on, recipesOfTarget, []any{c[:]})
	if err != nil {
		return err
	}
	if whole := reassemble.ListMembers(rs); whole != nil {
		*l = *whole
	}
	return nil
}

const listedCols = `SELECT path, member, size, kind, flags, data FROM members WHERE container = ?`

func scanListed(rows *sql.Rows) (m reassemble.ListedMember, err error) {
	var id []byte
	var flags int
	if err := rows.Scan(&m.Name, &id, &m.Size, &m.Kind, &flags, &m.Data); err != nil {
		return m, err
	}
	err = listedAs(&m, id, flags)
	return m, err
}

// listedAs fills in m from the columns of its row that are not fields of it.
func listedAs(m *reassemble.ListedMember, id []byte, flags int) (err error) {
	m.Empty, m.Inline = flags&flagEmpty != 0, flags&flagInline != 0
	if m.Inline && m.Size == 0 {
		m.Data = []byte{} // scanned as nil
	}
	if len(id) > 0 {
		m.Member, err = hashOf(id)
	}
	return err
}

// skipAfter is how many rows of one subdirectory are read before seeking past the rest.
const skipAfter = 16

// level reads the rows directly in dir of c, and one or a few of each directory there: rows
// are in byte order of path, so all under "x/" sort before "x0".
func level(ctx context.Context, on querier, c reassemble.Hash, dir string) ([]reassemble.ListedMember, error) {
	var out []reassemble.ListedMember
	keep := func(rows *sql.Rows) error {
		m, err := scanListed(rows)
		out = append(out, m)
		return err
	}
	prefix, bound := "", any([]byte{}) // a blob sorts after any text
	if dir != "" {
		prefix, bound = dir+"/", dir+"0"
	} else if err := scanRowsCtx(ctx, on, listedCols+` AND flags >= 4`, []any{c[:]}, keep); err != nil {
		return nil, err
	}
	st, err := on.PrepareContext(ctx, listedCols+` AND path >= ? AND path < ? AND flags < 4 ORDER BY path, seq`)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	for from, more := prefix, true; more; {
		if from, more, err = levelFrom(ctx, st, c, prefix, from, bound, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// levelFrom is level from path from on, until it has read enough of one subdirectory: there
// is then more, from next, the first path that can follow it.
func levelFrom(ctx context.Context, st *sql.Stmt, c reassemble.Hash, prefix, from string, bound any, out *[]reassemble.ListedMember) (next string, more bool, err error) {
	rows, err := st.QueryContext(ctx, c[:], from, bound)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	in, n := "", 0
	for rows.Next() {
		m, err := scanListed(rows)
		if err != nil {
			return "", false, err
		}
		seg, _, nested := strings.Cut(m.Name[len(prefix):], "/")
		if nested && seg != "" && seg == in {
			if n++; n == skipAfter {
				return prefix + seg + "0", true, nil
			}
			continue
		}
		if in, n = "", 0; nested {
			in = seg
		}
		*out = append(*out, m)
	}
	return "", false, rows.Err()
}

// along reads the rows of path in c, one under it, and those it is under.
func along(ctx context.Context, on querier, c reassemble.Hash, path string) ([]reassemble.ListedMember, error) {
	var out []reassemble.ListedMember
	keep := func(rows *sql.Rows) error {
		m, err := scanListed(rows)
		out = append(out, m)
		return err
	}
	if err := scanRowsCtx(ctx, on, listedCols+` AND path = ? ORDER BY seq`, []any{c[:], path}, keep); err != nil || len(out) > 0 {
		return out, err
	}
	if err := scanRowsCtx(ctx, on, listedCols+` AND path >= ? AND path < ? AND flags < 4 LIMIT 1`, []any{c[:], path + "/", path + "0"}, keep); err != nil || len(out) > 0 {
		return out, err
	}
	// The furthest first: one seek unless c's own files are not that deep.
	for i := strings.LastIndexByte(path, '/'); i > 0; i = strings.LastIndexByte(path[:i], '/') {
		if err := scanRowsCtx(ctx, on, listedCols+` AND path = ? AND flags < 4 ORDER BY seq`, []any{c[:], path[:i]}, keep); err != nil || len(out) > 0 {
			return out, err
		}
	}
	return out, nil
}

const recipesOfTarget = `SELECT target, id, body FROM recipes WHERE target = ? ORDER BY id`

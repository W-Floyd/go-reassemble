package fsstore

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// namesSchema indexes the distinct names in members' paths (reassemble.EachName), and where
// each is. A named row is a file, upto 0, by its members row, or a directory, the path's first
// upto bytes, by the first row under it. 10M members have 175,000 names.
//
// Triggers keep it from outliving members rows, and names from outliving named's, whichever
// build deletes them. listings.unnamed counts changes to a container that named may lack, as
// stale does for members: a build that knows no names leaves it, for fillNames.
const namesSchema = `
CREATE TABLE IF NOT EXISTS names (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE VIRTUAL TABLE IF NOT EXISTS name_trigrams USING fts5(name, content='names', content_rowid='id', tokenize='trigram');
CREATE TRIGGER IF NOT EXISTS names_insert AFTER INSERT ON names BEGIN
  INSERT INTO name_trigrams (rowid, name) VALUES (NEW.id, NEW.name);
END;
CREATE TRIGGER IF NOT EXISTS names_delete AFTER DELETE ON names BEGIN
  INSERT INTO name_trigrams (name_trigrams, rowid, name) VALUES ('delete', OLD.id, OLD.name);
END;
CREATE TABLE IF NOT EXISTS named (name INTEGER NOT NULL, seq INTEGER NOT NULL, upto INTEGER NOT NULL, PRIMARY KEY (name, seq, upto)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS named_seq ON named (seq);
CREATE TRIGGER IF NOT EXISTS named_delete AFTER DELETE ON named WHEN NOT EXISTS (SELECT 1 FROM named WHERE name = OLD.name) BEGIN
  DELETE FROM names WHERE id = OLD.name;
END;
CREATE TRIGGER IF NOT EXISTS members_named AFTER DELETE ON members BEGIN
  DELETE FROM named WHERE seq = OLD.seq;
END;
CREATE TRIGGER IF NOT EXISTS listings_unnamed AFTER UPDATE OF stale ON listings WHEN NEW.stale > OLD.stale BEGIN
  UPDATE listings SET unnamed = unnamed + 1 WHERE target = NEW.target;
END;
`

const unnamedColumn = `SELECT count(*) FROM pragma_table_info('listings') WHERE name = 'unnamed'`

// migrateNames makes the tables, empty: quick, whatever the store's size. The rest is
// fillNames'.
func migrateNames(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(unnamedColumn).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		// A new container's one change is both's; one there already lacks a change more.
		if _, err := tx.Exec(`ALTER TABLE listings ADD COLUMN unnamed INTEGER NOT NULL DEFAULT 1; UPDATE listings SET unnamed = stale + 1 WHERE stale <> 0`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(namesSchema)
	return err
}

// unnamedContainers are those fillNames is to do: what lists nothing has no names.
const unnamedContainers = `FROM listings WHERE unnamed <> 0 AND stale = 0 AND analyzer IS NOT NULL`

// posting is a row of named, by the name itself.
type posting struct {
	name      string
	seq, upto int64
}

// postingsLacked is how named differs from container's members rows.
func postingsLacked(ctx context.Context, on querier, container reassemble.Hash) (add, drop []posting, err error) {
	type place struct{ seq, upto int64 }
	at := map[place]int{} // in add
	dirs := map[string]bool{}
	if err := scanRowsCtx(ctx, on, `SELECT seq, path FROM members WHERE container = ? AND flags < 4 ORDER BY seq`, []any{container[:]}, func(rows *sql.Rows) error {
		var seq int64
		var path string
		if err := rows.Scan(&seq, &path); err != nil {
			return err
		}
		reassemble.EachName(path, func(name string, dir int) {
			if dir > 0 {
				if dirs[path[:dir]] {
					return
				}
				dirs[path[:dir]] = true
			}
			at[place{seq, int64(dir)}] = len(add)
			add = append(add, posting{name, seq, int64(dir)})
		})
		return nil
	}); err != nil {
		return nil, nil, err
	}
	has := make([]bool, len(add))
	if err := scanRowsCtx(ctx, on, `SELECT d.seq, d.upto FROM members m CROSS JOIN named d ON d.seq = m.seq WHERE m.container = ?`, []any{container[:]}, func(rows *sql.Rows) error {
		var p place
		if err := rows.Scan(&p.seq, &p.upto); err != nil {
			return err
		}
		if i, ok := at[p]; ok {
			has[i] = true
		} else {
			drop = append(drop, posting{seq: p.seq, upto: p.upto})
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	lacked := add[:0]
	for i, p := range add {
		if !has[i] {
			lacked = append(lacked, p)
		}
	}
	return lacked, drop, nil
}

// maxPostings is how many rows of named are written at once.
var maxPostings = 5000

// writePostings makes the changes postingsLacked found.
func (s *Store) writePostings(add, drop []posting) error {
	for _, p := range drop {
		if err := s.exec(`DELETE FROM named WHERE seq = ? AND upto = ?`, p.seq, p.upto); err != nil {
			return err
		}
	}
	for len(add) > 0 {
		n := min(len(add), maxPostings)
		rows := make([][3]any, n)
		for i, p := range add[:n] {
			rows[i] = [3]any{hex.EncodeToString([]byte(p.name)), p.seq, p.upto} // hex: JSON has only UTF-8
		}
		b, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		if err := s.exec(`INSERT OR IGNORE INTO names (name) SELECT DISTINCT CAST(unhex(value ->> 0) AS TEXT) FROM json_each(?)`, string(b)); err != nil {
			return err
		}
		if err := s.exec(`INSERT OR IGNORE INTO named SELECT n.id, value ->> 1, value ->> 2 FROM json_each(?) CROSS JOIN names n ON n.name = CAST(unhex(value ->> 0) AS TEXT)`, string(b)); err != nil {
			return err
		}
		add = add[n:]
	}
	return nil
}

// syncNames brings container's names up to date with its rows, in the batch that wrote them.
func (s *Store) syncNames(container reassemble.Hash) error {
	var add, drop []posting
	if err := s.db.read(nil, func(on querier) (err error) {
		add, drop, err = postingsLacked(ctx, on, container)
		return err
	}); err != nil {
		return err
	}
	return s.writePostings(add, drop)
}

// namesHook, for tests, is called after each group of rows fillNames commits.
var namesHook func()

// fillNames makes the names of every container that lacks them, some rows to a transaction:
// stopped, the next writable open goes on. A container written to meanwhile is looked at again.
func (s *Store) fillNames(ctx context.Context) error {
	var total int
	if err := s.db.rd.QueryRowContext(ctx, `SELECT count(*) `+unnamedContainers).Scan(&total); err != nil || total == 0 {
		return err
	}
	f := startFilling("indexing names", s.dir, total)
	// More than once over: a container already passed may have been written to by an older build.
	for after, found := []byte{}, false; ; {
		var b []byte
		err := s.db.rd.QueryRowContext(ctx, `SELECT target `+unnamedContainers+` AND target > ? ORDER BY target LIMIT 1`, after).Scan(&b)
		if errors.Is(err, sql.ErrNoRows) {
			if !found {
				break
			}
			after, found = []byte{}, false
			continue
		}
		if err != nil {
			return err
		}
		after, found = b, true
		h, err := hashOf(b)
		if err != nil {
			return err
		}
		for named := false; !named; {
			var n int
			if named, n, err = s.fillNamesOf(ctx, h); err != nil {
				return err
			}
			f.rows += n
			f.tick()
		}
		f.done++
		f.total = max(f.total, f.done)
	}
	f.log("done")
	return nil
}

// fillNamesOf writes what container's names lack, reading it before it takes the write lock.
// It stops, not done, when the container changes: its rows' numbers may be another's now.
func (s *Store) fillNamesOf(ctx context.Context, container reassemble.Hash) (done bool, wrote int, err error) {
	if err := s.fillData(ctx, container); err != nil {
		return false, 0, err
	}
	const state = `SELECT coalesce((SELECT unnamed ` + unnamedContainers + ` AND target = ?), 0)`
	var unnamed int64
	var add, drop []posting
	if err := s.db.snapshotRead(func(on querier) error {
		if err := on.QueryRowContext(ctx, state, container[:]).Scan(&unnamed); err != nil || unnamed == 0 {
			return err
		}
		add, drop, err = postingsLacked(ctx, on, container)
		return err
	}); err != nil || unnamed == 0 {
		return err == nil, 0, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return false, wrote, err
		}
		a, d := add[:min(len(add), maxPostings)], drop[:min(len(drop), maxPostings)]
		add, drop = add[len(a):], drop[len(d):]
		last, changed := len(add)+len(drop) == 0, false
		if err := s.BatchScope(func(v reassemble.Store) error {
			s := v.(*Store)
			// A write first, so that the read is of the transaction that writes.
			if err := s.exec(`UPDATE listings SET unnamed = unnamed WHERE target = ?`, container[:]); err != nil {
				return err
			}
			var now int64
			if err := s.db.row(state, []any{container[:]}, &now); err != nil {
				return err
			}
			if changed = now != unnamed; changed {
				return nil
			}
			if err := s.writePostings(a, d); err != nil || !last {
				return err
			}
			return s.exec(`UPDATE listings SET unnamed = 0 WHERE target = ?`, container[:])
		}); err != nil || changed {
			return false, wrote, err
		}
		wrote += len(a) + len(d)
		if namesHook != nil {
			namesHook()
		}
		if last {
			return true, wrote, nil
		}
	}
}

// fillData makes container's rows again if they are dataless. One whose recipe cannot be read
// it leaves stale, which is no longer fillNames'.
func (s *Store) fillData(ctx context.Context, container reassemble.Hash) error {
	var is bool
	if err := s.db.rd.QueryRowContext(ctx, dataless, container[:]).Scan(&is); err != nil || !is {
		return err
	}
	if err := s.exec(`UPDATE listings SET stale = stale + 1 WHERE target = ?`, container[:]); err != nil {
		return err
	}
	if _, err := scanRecipes(s.db.rd, recipesOfTarget, []any{container[:]}); err != nil {
		slog.Warn("indexing names: left a container whose recipe cannot be read", "store", s.dir, "container", container, "err", err)
		return nil
	}
	return s.syncMembers(container)
}

// hasNames reports whether the store has the tables: one open read-only may be from before them.
func hasNames(ctx context.Context, on querier) (bool, error) {
	var n int
	err := on.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name = 'listings_unnamed'`).Scan(&n)
	return n > 0, err
}

func (s *Store) readNames(ctx context.Context, fn func(on querier) error) error {
	err := s.db.snapshot(nil, func(on querier) error {
		if ok, err := hasNames(ctx, on); err != nil {
			return err
		} else if !ok {
			return errors.New("fsstore: the store predates its index of names: open it writable once to migrate it")
		}
		return fn(on)
	})
	if errors.Is(err, errStop) {
		return nil
	}
	return err
}

// NamesComplete reads every row of listings, as MembersComplete does.
func (s *Store) NamesComplete() (complete bool, err error) {
	err = s.db.read(nil, func(on querier) error {
		if ok, err := hasNames(ctx, on); err != nil || !ok {
			return err
		}
		return on.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM listings WHERE stale <> 0 OR unnamed <> 0 AND analyzer IS NOT NULL)`).Scan(&complete)
	})
	return complete, err
}

const (
	namesHolding = `SELECT n.name FROM name_trigrams t CROSS JOIN names n ON n.id = t.rowid WHERE name_trigrams MATCH ?`
	membersNamed = `SELECT m.container, m.path, m.member, m.size, m.kind, m.flags, m.data, d.upto FROM names n CROSS JOIN named d ON d.name = n.id CROSS JOIN members m ON m.seq = d.seq CROSS JOIN listings l ON l.target = m.container
WHERE n.name IN (SELECT CAST(unhex(value) AS TEXT) FROM json_each(?)) AND l.stale = 0 AND l.unnamed = 0`
)

func (s *Store) NamesMatching(ctx context.Context, sub string, fn func(name string) bool) error {
	return s.readNames(ctx, func(on querier) error {
		q, args, match := `SELECT name FROM names`, []any(nil), containsFold(sub)
		if utf8.RuneCountInString(sub) >= 3 { // what the trigram index answers
			q, args, match = namesHolding, []any{`"` + strings.ReplaceAll(sub, `"`, `""`) + `"`}, nil
		}
		return scanRowsCtx(ctx, on, q, args, func(rows *sql.Rows) error {
			var name string
			if err := rows.Scan(&name); err != nil || match != nil && !match(name) {
				return err
			}
			if !fn(name) {
				return errStop
			}
			return nil
		})
	})
}

func (s *Store) MembersNamed(ctx context.Context, names []string, fn func(reassemble.HeldMember) bool) error {
	list := make([]string, len(names))
	for i, n := range names {
		list[i] = hex.EncodeToString([]byte(n)) // JSON has only UTF-8
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.readNames(ctx, func(on querier) error {
		return scanRowsCtx(ctx, on, membersNamed, []any{string(b)}, func(rows *sql.Rows) error {
			var c sql.RawBytes
			var id []byte
			var m reassemble.HeldMember
			var flags int
			var upto int64
			err := rows.Scan(&c, &m.Name, &id, &m.Size, &m.Kind, &flags, &m.Data, &upto)
			if err != nil {
				return err
			}
			if m.Container, err = hashOf(c); err != nil {
				return err
			}
			if upto > 0 {
				if upto > int64(len(m.Name)) {
					return fmt.Errorf("fsstore: %s: directory of %d bytes of %q", m.Container, upto, m.Name)
				}
				m.ListedMember = reassemble.ListedMember{Name: m.Name[:upto], Dir: true}
			} else if err := listedAs(&m.ListedMember, id, flags); err != nil {
				return err
			}
			if !fn(m) {
				return errStop
			}
			return nil
		})
	})
}

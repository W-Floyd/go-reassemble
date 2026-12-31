package fsstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/killpoint"
)

// keepSchema is what deletion is undone from. aged is store time (tick) and wall the clock's,
// for people, both in nanoseconds.
const keepSchema = `
CREATE TABLE IF NOT EXISTS clock (id INTEGER PRIMARY KEY CHECK (id = 1), aged INTEGER NOT NULL, seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ref_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, old BLOB NOT NULL, new BLOB, wall INTEGER NOT NULL, aged INTEGER NOT NULL); -- new NULL: deleted
`

// migrateKeep gives a store of format 1 keepSchema's tables, and this format: an older build,
// whose deletions are final and whose GC ignores the ref log, then refuses it.
func migrateKeep(tx *sql.Tx) error {
	if _, err := tx.Exec(keepSchema + trashSchema); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO clock VALUES (1, 0, ?)`, wallNow().UnixNano()); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, Format)); err != nil {
		return err
	}
	_, _, err := tick(tx)
	return err
}

var wallNow = time.Now // tests set it

const retentionKey = "retention"

func retention(on querier) (time.Duration, error) {
	var v string
	err := on.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, retentionKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return reassemble.DefaultRetention, nil
	} else if err != nil {
		return 0, err
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("fsstore: retention %q: %w", v, err)
	}
	return d, nil
}

// maxTick bounds what one look at the clock can add to store time, a fraction of the
// retention, so a clock set years ahead expires nothing by itself. A store opened less often
// ages slower than the clock.
func maxTick(retention time.Duration) time.Duration { return retention / 10 }

const agedNow = `aged + min(max(?1 - seen, 0), ?2)`

// tick moves store time on by what the clock has gone since the last tick, never back, and
// returns it with the clock's.
func tick(on querier) (aged, wall int64, err error) {
	keep, err := retention(on)
	if err != nil {
		return 0, 0, err
	}
	wall = wallNow().UnixNano()
	err = on.QueryRowContext(ctx, `UPDATE clock SET aged = `+agedNow+`, seen = ?1 RETURNING aged`, wall, int64(maxTick(keep))).Scan(&aged)
	return aged, wall, err
}

// storeTime is what tick would return now, with the retention, writing nothing.
func storeTime(on querier) (aged int64, keep time.Duration, err error) {
	if keep, err = retention(on); err != nil {
		return 0, 0, err
	}
	err = on.QueryRowContext(ctx, `SELECT `+agedNow+` FROM clock`, wallNow().UnixNano(), int64(maxTick(keep))).Scan(&aged)
	return aged, keep, err
}

// tickEvery is how often an open store ticks, or oftener if its retention is short.
const tickEvery = time.Hour

// ticks ticks while d is open, as opening it did: a tick adds no more than maxTick.
func (d *db) ticks() {
	defer d.bg.Done()
	for {
		wait := time.Minute
		if keep, err := retention(d.rd); err == nil {
			wait = min(tickEvery, max(maxTick(keep)/2, wait))
		}
		t := time.NewTimer(wait)
		select {
		case <-d.stop:
			t.Stop()
			return
		case <-t.C:
		}
		d.alone(func(on querier) error { _, _, err := tick(on); return err }) // or the next does
	}
}

// alone runs fn in a transaction of its own, whatever batch is open. fn writes no blob's or
// recipe's row.
func (d *db) alone(fn func(on querier) error) error {
	d.wlock.Lock()
	defer d.wlock.Unlock()
	tx, err := d.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	killpoint.Here()
	defer killpoint.Here()
	return tx.Commit()
}

func (s *Store) Retention() (time.Duration, error) {
	var keep time.Duration
	err := s.db.read(nil, func(on querier) (err error) {
		keep, err = retention(on)
		return err
	})
	return keep, err
}

func (s *Store) SetRetention(keep time.Duration) error {
	if keep < 0 {
		return fmt.Errorf("fsstore: retention %s", keep)
	}
	return s.db.writeAll(nil, func(on querier, _ *batch) (int64, error) {
		// Time until now counts by the retention there was.
		if _, _, err := tick(on); err != nil {
			return 0, err
		}
		_, err := on.ExecContext(ctx, `INSERT INTO settings VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, retentionKey, keep.String())
		return 0, err
	})
}

func (s *Store) SetRef(name string, h reassemble.Hash) error {
	if err := reassemble.ValidRefName(name); err != nil {
		return fmt.Errorf("fsstore: %w", err)
	}
	return s.moveRef(name, &h)
}

func (s *Store) DeleteRef(name string) error { return s.moveRef(name, nil) }

// moveRef sets name to h, or deletes it if h is nil, and logs what it named.
func (s *Store) moveRef(name string, h *reassemble.Hash) error {
	return s.db.writeAll(nil, func(on querier, _ *batch) (int64, error) {
		var old []byte
		err := on.QueryRowContext(ctx, `SELECT id FROM refs WHERE name = ?`, name).Scan(&old)
		switch none := errors.Is(err, sql.ErrNoRows); {
		case err != nil && !none:
			return 0, err
		case none && h == nil:
			return 0, fmt.Errorf("%w: ref %s", reassemble.ErrNotFound, name)
		case !none && h != nil && string(old) == string(h[:]):
			return 0, nil
		case !none:
			aged, wall, err := tick(on)
			if err != nil {
				return 0, err
			}
			var to any
			if h != nil {
				to = h[:]
			}
			if _, err := on.ExecContext(ctx, `INSERT INTO ref_log (name, old, new, wall, aged) VALUES (?, ?, ?, ?, ?)`, name, old, to, wall, aged); err != nil {
				return 0, err
			}
		}
		if h == nil {
			_, err = on.ExecContext(ctx, `DELETE FROM refs WHERE name = ?`, name)
		} else { // not OR REPLACE, which the triggers' own writes would take on
			_, err = on.ExecContext(ctx, `INSERT INTO refs VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET id = excluded.id`, name, h[:])
		}
		return 0, err
	})
}

func (s *Store) RefLog() ([]reassemble.RefChange, error) {
	var out []reassemble.RefChange
	err := s.db.read(nil, func(on querier) error {
		now, keep, err := storeTime(on)
		if err != nil {
			return err
		}
		return scanRows(on, `SELECT name, old, new, wall, aged FROM ref_log ORDER BY seq`, nil, func(rows *sql.Rows) error {
			var c reassemble.RefChange
			var old, to []byte
			var wall, aged int64
			err := rows.Scan(&c.Name, &old, &to, &wall, &aged)
			if err == nil {
				c.Old, err = hashOf(old)
			}
			if err == nil && to != nil {
				var h reassemble.Hash
				h, err = hashOf(to)
				c.New = &h
			}
			c.At, c.Age, c.Kept = time.Unix(0, wall), time.Duration(now-aged), now-aged < int64(keep)
			out = append(out, c)
			return err
		})
	})
	return out, err
}

// writeAll runs fn's statements together, and no other call's between them: in the batch's transaction, b, begun if it has
// none, or else in one of their own, b nil. of are the objects whose blob or recipe rows it
// writes, and it returns how many. If it fails in a batch, all of the batch does: what it had
// written by then must not commit alone.
func (d *db) writeAll(of []reassemble.Hash, fn func(on querier, b *batch) (int64, error)) error {
	if d.ro {
		return ErrReadOnly
	}
	defer func() {
		d.writes.Add(1)
		if len(of) > 0 {
			d.dataWrites.Add(1)
		}
	}()
	for {
		b := d.cur()
		if b == nil {
			d.wlock.Lock()
			defer d.wlock.Unlock()
			tx, err := d.DB.BeginTx(context.Background(), nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			n, err := fn(tx, nil)
			if err != nil {
				return err
			}
			return d.commit(tx, of, n)
		}
		if b.tx.Load() == nil {
			if err := d.begin(b); errors.Is(err, errEnded) {
				continue
			} else if err != nil {
				return err
			}
		}
		b.stmtMu.RLock()
		tx := b.tx.Load()
		if tx == nil { // committed meanwhile
			b.stmtMu.RUnlock()
			continue
		}
		defer b.stmtMu.RUnlock()
		b.writing.Add(1)
		defer b.wroteNow()
		b.allMu.Lock()
		defer b.allMu.Unlock()
		n, err := fn(tx, b)
		if err != nil {
			if !errors.Is(err, reassemble.ErrNotFound) {
				b.broken.CompareAndSwap(nil, &err)
			}
			return err
		}
		b.mark(of, n)
		return nil
	}
}

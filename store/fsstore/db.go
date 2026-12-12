package fsstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	_ "modernc.org/sqlite" // pure Go: cgo stays confined to preflate

	reassemble "github.com/W-Floyd/go-reassemble"
)

// store.db holds everything but large blobs: a file per small object cost a filesystem
// block each, and a directory walk to list them (spike/storebench, 1M objects: 13.3 GB and
// 4 min to list recipes as files, 7.8 GB and 0.4 s here).
//
// Settings, from the same spike at 200k objects (4.5k objects/s with SQLite's defaults,
// 14.5k with these):
//   - synchronous=NORMAL: in WAL mode a power loss can drop the last commits, never
//     corrupt the file; a crashed process loses nothing.
//   - wal_autocheckpoint=100000 pages (400 MB): the default 4 MB copied each commit's
//     scattered B-tree pages back into the database almost every commit.
//   - a 256 MB page cache: digest keys are random, so every insert lands on a different page.
const dsnPragmas = "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
	"&_pragma=wal_autocheckpoint(100000)&_pragma=cache_size(-262144)&_txlock=immediate"

const schema = `
CREATE TABLE IF NOT EXISTS blobs (sha256 BLOB PRIMARY KEY, size INTEGER NOT NULL, zstd INTEGER NOT NULL, data BLOB); -- data NULL: a file
CREATE TABLE IF NOT EXISTS recipes (target BLOB NOT NULL, id BLOB NOT NULL, body BLOB NOT NULL, PRIMARY KEY (target, id));
CREATE TABLE IF NOT EXISTS md5 (digest BLOB NOT NULL, sha256 BLOB NOT NULL, PRIMARY KEY (digest, sha256)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sha1 (digest BLOB NOT NULL, sha256 BLOB NOT NULL, PRIMARY KEY (digest, sha256)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS paths (seq INTEGER PRIMARY KEY, key TEXT NOT NULL, sha256 BLOB NOT NULL, UNIQUE (key, sha256));
CREATE INDEX IF NOT EXISTS paths_key ON paths (key, seq);
CREATE TABLE IF NOT EXISTS heads (head BLOB NOT NULL, size INTEGER NOT NULL, sha256 BLOB NOT NULL, PRIMARY KEY (head, size, sha256)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS refs (name TEXT PRIMARY KEY, sha256 BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS analyzed (sha256 BLOB NOT NULL, kind TEXT NOT NULL, tried TEXT NOT NULL, PRIMARY KEY (sha256, kind)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS notes (ns TEXT NOT NULL, val TEXT NOT NULL, PRIMARY KEY (ns, val)) WITHOUT ROWID;
`

// applicationID marks the file as a store ("rasm").
const applicationID = 0x7261736d

type querier interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type db struct {
	*sql.DB
	batchMu sync.Mutex
	tx      atomic.Pointer[sql.Tx]

	// Large blobs' bytes are files, outside the transaction; their rows are in it. A batch
	// syncs the files it wrote before committing, so no row (nor recipe) outlives its file
	// after a power loss, and deletes the files it removed only once the commit is durable,
	// so a rollback or a power loss cannot leave a row without its file, or an object with
	// neither its blob nor the recipe that replaced it.
	pendingMu sync.Mutex
	toSync    []string
	toRemove  map[reassemble.Hash]bool
}

func (d *db) deferSync(p string) bool {
	if d.tx.Load() == nil {
		return false
	}
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	d.toSync = append(d.toSync, p)
	return true
}

func (d *db) deferRemove(h reassemble.Hash) bool {
	if d.tx.Load() == nil {
		return false
	}
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	if d.toRemove == nil {
		d.toRemove = map[reassemble.Hash]bool{}
	}
	d.toRemove[h] = true
	return true
}

func (d *db) cancelRemove(h reassemble.Hash) {
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	delete(d.toRemove, h)
}

func (d *db) takePending() ([]string, map[reassemble.Hash]bool) {
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	sync, remove := d.toSync, d.toRemove
	d.toSync, d.toRemove = nil, nil
	return sync, remove
}

func openDB(dir string, create bool) (*db, error) {
	conn, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "store.db")+dsnPragmas)
	if err != nil {
		return nil, err
	}
	// One writer at a time anyway; one connection also means a batch's reads see its writes.
	conn.SetMaxOpenConns(1)
	d := &db{DB: conn}
	if err := d.init(create); err != nil {
		conn.Close()
		return nil, fmt.Errorf("fsstore: %s: %w", dir, err)
	}
	return d, nil
}

func (d *db) init(create bool) error {
	var app, version int
	if err := d.QueryRow(`PRAGMA application_id`).Scan(&app); err != nil {
		return err
	}
	if err := d.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	switch {
	case app == 0 && version == 0 && create:
		_, err := d.Exec(schema + fmt.Sprintf(`PRAGMA application_id=%d; PRAGMA user_version=%d;`, applicationID, Format))
		return err
	case app != applicationID:
		return fmt.Errorf("not a store")
	case version < 1 || version > Format:
		return fmt.Errorf("format %d is not supported", version)
	}
	return nil
}

// q is the open batch, if any, so writes inside it are visible to reads inside it.
func (d *db) q() querier {
	if tx := d.tx.Load(); tx != nil {
		return tx
	}
	return d.DB
}

// Batch commits fn's writes together, or none if it fails. Writes from other goroutines
// while it runs join it.
func (s *Store) Batch(fn func() error) error {
	d := s.db
	d.batchMu.Lock()
	defer d.batchMu.Unlock()
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	d.tx.Store(tx)
	err = fn()
	d.tx.Store(nil)
	toSync, toRemove := d.takePending()
	if err == nil {
		err = syncPaths(toSync)
	}
	if err != nil {
		tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.removeDurable(toRemove)
}

// removeDurable removes the files of blobs whose rows a commit deleted, once it is durable.
func (s *Store) removeDurable(hs map[reassemble.Hash]bool) error {
	if len(hs) == 0 {
		return nil
	}
	// A checkpoint syncs the log first: with synchronous=NORMAL, a commit alone is not
	// yet durable. One another process's reader holds back is not complete, and the files
	// stay, rowless: they only waste space.
	var busy, logged, done int
	if err := s.db.QueryRow(`PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &logged, &done); err != nil {
		return err
	}
	if busy != 0 || done < logged {
		return nil
	}
	for h := range hs {
		if err := s.removeFiles(h); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) exec(q string, args ...any) error {
	_, err := s.db.q().ExecContext(ctx, q, args...)
	return err
}

func (s *Store) hashes(q string, args ...any) ([]reassemble.Hash, error) {
	rows, err := s.db.q().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []reassemble.Hash
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		h, err := hashOf(b)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func hashOf(b []byte) (reassemble.Hash, error) {
	var h reassemble.Hash
	if len(b) != len(h) {
		return h, fmt.Errorf("fsstore: %d-byte hash", len(b))
	}
	copy(h[:], b)
	return h, nil
}

// index records d's MD5 and SHA-1, in the same batch as the object it indexes.
func (s *Store) index(d reassemble.Digests) error {
	if err := s.exec(`INSERT INTO md5 VALUES (?, ?) ON CONFLICT DO NOTHING`, d.MD5[:], d.SHA256[:]); err != nil {
		return err
	}
	return s.exec(`INSERT INTO sha1 VALUES (?, ?) ON CONFLICT DO NOTHING`, d.SHA1[:], d.SHA256[:])
}

func (s *Store) AddPath(key string, h reassemble.Hash) error {
	return s.exec(`INSERT INTO paths (key, sha256) VALUES (?, ?) ON CONFLICT DO NOTHING`, key, h[:])
}

func (s *Store) Paths(key string) ([]reassemble.Hash, error) {
	return s.hashes(`SELECT sha256 FROM paths WHERE key = ? ORDER BY seq`, key)
}

// PathGroups reads every group first: with one connection, fn could not write while the
// rows were open.
func (s *Store) PathGroups(fn func([]reassemble.Hash) error) error {
	rows, err := s.db.q().QueryContext(ctx, `SELECT key, sha256 FROM paths ORDER BY key, seq`)
	if err != nil {
		return err
	}
	var groups [][]reassemble.Hash
	last := ""
	for rows.Next() {
		var key string
		var b []byte
		if err := rows.Scan(&key, &b); err != nil {
			rows.Close()
			return err
		}
		h, err := hashOf(b)
		if err != nil {
			rows.Close()
			return err
		}
		if len(groups) == 0 || key != last {
			groups = append(groups, nil)
			last = key
		}
		groups[len(groups)-1] = append(groups[len(groups)-1], h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, g := range groups {
		if err := fn(g); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AddHead(head reassemble.Hash, size int64, h reassemble.Hash) error {
	return s.exec(`INSERT INTO heads VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, head[:], size, h[:])
}

func (s *Store) Heads(head reassemble.Hash, size int64) ([]reassemble.Hash, error) {
	return s.hashes(`SELECT sha256 FROM heads WHERE head = ? AND size = ?`, head[:], size)
}

// tried is a newline-separated, sorted set: one row per opaque object, not per analyzer.
func (s *Store) Tried(h reassemble.Hash, kind string) ([]string, error) {
	var tried string
	err := s.db.q().QueryRowContext(ctx, `SELECT tried FROM analyzed WHERE sha256 = ? AND kind = ?`, h[:], kind).Scan(&tried)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return strings.Split(tried, "\n"), nil
}

func (s *Store) AddTried(h reassemble.Hash, kind string, keys []string) error {
	tried, err := s.Tried(h, kind)
	if err != nil {
		return err
	}
	tried = append(tried, keys...)
	slices.Sort(tried)
	return s.exec(`INSERT INTO analyzed VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET tried = excluded.tried`,
		h[:], kind, strings.Join(slices.Compact(tried), "\n"))
}

func (s *Store) Note(ns string) ([]string, error) {
	rows, err := s.db.q().QueryContext(ctx, `SELECT val FROM notes WHERE ns = ?`, ns)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) AddNote(ns string, values []string) error {
	for _, v := range values {
		if err := s.exec(`INSERT INTO notes VALUES (?, ?) ON CONFLICT DO NOTHING`, ns, v); err != nil {
			return err
		}
	}
	return nil
}

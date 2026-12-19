package fsstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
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
const dsnPragmas = "?_pragma=busy_timeout(600000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
	"&_pragma=wal_autocheckpoint(100000)&_pragma=cache_size(-262144)&_txlock=immediate"

const schema = `
CREATE TABLE IF NOT EXISTS blobs (id BLOB PRIMARY KEY, size INTEGER NOT NULL, zstd INTEGER NOT NULL, data BLOB, stored INTEGER); -- data NULL: a file; stored: its bytes on disk, NULL until known
CREATE TABLE IF NOT EXISTS recipes (target BLOB NOT NULL, id BLOB NOT NULL, body BLOB NOT NULL, PRIMARY KEY (target, id));
CREATE TABLE IF NOT EXISTS paths (seq INTEGER PRIMARY KEY, key TEXT NOT NULL, id BLOB NOT NULL, UNIQUE (key, id));
CREATE INDEX IF NOT EXISTS paths_key ON paths (key, seq);
CREATE TABLE IF NOT EXISTS signatures (id BLOB PRIMARY KEY, sig BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bands (band INTEGER NOT NULL, id BLOB NOT NULL, PRIMARY KEY (band, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS anchors (key INTEGER NOT NULL, id BLOB NOT NULL, PRIMARY KEY (key, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS anchors_id ON anchors (id);
CREATE TABLE IF NOT EXISTS heads (head BLOB NOT NULL, size INTEGER NOT NULL, id BLOB NOT NULL, PRIMARY KEY (head, size, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS refs (name TEXT PRIMARY KEY, id BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS analyzed (id BLOB NOT NULL, kind TEXT NOT NULL, tried TEXT NOT NULL, PRIMARY KEY (id, kind)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS notes (ns TEXT NOT NULL, val TEXT NOT NULL, PRIMARY KEY (ns, val)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS views (of BLOB NOT NULL, id BLOB NOT NULL, name TEXT NOT NULL, by TEXT NOT NULL, PRIMARY KEY (of, id, name, by)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS views_id ON views (id);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS aliases (kind TEXT NOT NULL, digest BLOB NOT NULL, size INTEGER NOT NULL, id BLOB NOT NULL, PRIMARY KEY (kind, digest, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS aliases_id ON aliases (id);
CREATE TABLE IF NOT EXISTS trees (dir TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS chunktables (id BLOB PRIMARY KEY, tbl BLOB NOT NULL); -- rowid: tables run to MBs
CREATE TABLE IF NOT EXISTS recipe_inputs (input BLOB NOT NULL, target BLOB NOT NULL, recipe BLOB NOT NULL, PRIMARY KEY (input, target, recipe)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS recipe_inputs_recipe ON recipe_inputs (target, recipe);
CREATE TABLE IF NOT EXISTS pins (owner TEXT NOT NULL, id BLOB NOT NULL, until INTEGER NOT NULL, PRIMARY KEY (owner, id)) WITHOUT ROWID; -- until: Unix ns
`

// totalsSchema keeps blobs' totals in step by triggers, so a write by any process, inside the
// transaction that makes it, moves them, and a rollback or a crash takes them back. unknown
// counts the blobs with no stored size, those of a store from before it was kept.
const totalsSchema = `
CREATE TABLE IF NOT EXISTS totals (id INTEGER PRIMARY KEY CHECK (id = 1), blobs INTEGER NOT NULL, bytes INTEGER NOT NULL, stored INTEGER NOT NULL, unknown INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS totals_insert AFTER INSERT ON blobs BEGIN
  UPDATE totals SET blobs = blobs + 1, bytes = bytes + NEW.size, stored = stored + coalesce(NEW.stored, 0), unknown = unknown + (NEW.stored IS NULL);
END;
CREATE TRIGGER IF NOT EXISTS totals_delete AFTER DELETE ON blobs BEGIN
  UPDATE totals SET blobs = blobs - 1, bytes = bytes - OLD.size, stored = stored - coalesce(OLD.stored, 0), unknown = unknown - (OLD.stored IS NULL);
END;
CREATE TRIGGER IF NOT EXISTS totals_update AFTER UPDATE OF stored ON blobs BEGIN
  UPDATE totals SET stored = stored - coalesce(OLD.stored, 0) + coalesce(NEW.stored, 0), unknown = unknown - (OLD.stored IS NULL) + (NEW.stored IS NULL);
END;
`

// migrateTotals gives a store made before stored sizes the column and the totals, once; all
// in one transaction, so two processes opening it together do it once.
func migrateTotals(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('blobs') WHERE name = 'stored'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE blobs ADD COLUMN stored INTEGER`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS totals (id INTEGER PRIMARY KEY CHECK (id = 1), blobs INTEGER NOT NULL, bytes INTEGER NOT NULL, stored INTEGER NOT NULL, unknown INTEGER NOT NULL)`); err != nil {
		return err
	}
	// Seeded from the rows before the triggers exist; present already, left as it is.
	if _, err := tx.Exec(`INSERT OR IGNORE INTO totals SELECT 1, count(*), coalesce(sum(size), 0), coalesce(sum(stored), 0), coalesce(sum(stored IS NULL), 0) FROM blobs`); err != nil {
		return err
	}
	_, err := tx.Exec(totalsSchema)
	return err
}

// applicationID marks the file as a store ("rasm").
const applicationID = 0x7261736d

type querier interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type db struct {
	*sql.DB
	// rd serves reads while no batch is open, several at once: DB is one connection, so that
	// a batch's reads see its writes, and concurrent builds' blob reads queued on it (8,000
	// small blobs read 64 ahead: 1 ms each, waiting).
	rd *sql.DB
	// ver is a connection of rd's kept for PRAGMA data_version, which counts commits by
	// other connections, this process's writer included, as seen from that one connection.
	ver   *sql.Conn
	verMu sync.Mutex
	// writes counts this process's writes and batch ends: a batch's reads see its uncommitted
	// writes, and a rollback takes them back, neither of which data_version sees.
	writes atomic.Uint64
	// dirty are the objects whose blob or recipe rows the open batch has written: their reads
	// stay on it, to see its writes; every other object's rows read the same on rd, the batch
	// being the only writer, so builds within an ingest read on rd too.
	dirtyMu sync.Mutex
	dirty   map[reassemble.Hash]bool
	batchMu sync.Mutex
	// batching is set while a Batch runs. Its transaction, tx, is begun by its first write
	// and ended by each commit (Checkpoint), so that between commits the write lock is free
	// for other processes: a long batch interleaves with their writes rather than holding
	// them off until it ends.
	batching atomic.Bool
	beginMu  sync.Mutex
	// connMu is held by a statement on DB's one connection outside a transaction, and by
	// begin while it takes that connection for one: begin then waits for stmtMu, which such
	// a statement holds while it waits for the connection.
	connMu sync.Mutex
	tx     atomic.Pointer[sql.Tx]
	// stmtMu is held shared by each statement, and alone by a batch's start and end: a
	// statement from another goroutine runs wholly inside a batch or wholly outside it,
	// never on a transaction ended under it (database/sql cancels such a statement's rows).
	stmtMu sync.RWMutex

	// Large blobs' bytes are files, outside the transaction; their rows are in it. A batch
	// syncs the files it wrote before committing, so no row (nor recipe) outlives its file
	// after a power loss, and deletes the files it removed only once the commit is durable,
	// so a rollback or a power loss cannot leave a row without its file, or an object with
	// neither its blob nor the recipe that replaced it.
	pendingMu sync.Mutex
	toSync    []string
	toRemove  map[reassemble.Hash]bool
}

// deferSync and deferRemove check for a batch under pendingMu, which the batch's end holds
// as it ends: what they add is either in its lists or done at once.
func (d *db) deferSync(p string) bool {
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	if !d.batching.Load() {
		return false
	}
	d.toSync = append(d.toSync, p)
	return true
}

func (d *db) deferRemove(h reassemble.Hash) bool {
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	if !d.batching.Load() {
		return false
	}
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

// endBatch ends the open batch for statements, and takes what it deferred.
func (d *db) endBatch() ([]string, map[reassemble.Hash]bool) {
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	d.tx.Store(nil)
	d.batching.Store(false)
	sync, remove := d.toSync, d.toRemove
	d.toSync, d.toRemove = nil, nil
	return sync, remove
}

func openDB(dir string, create *Settings) (*db, error) {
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
	// WAL lets readers run beside the writer; a smaller page cache each, there being several.
	if d.rd, err = sql.Open("sqlite", "file:"+filepath.Join(dir, "store.db")+readPragmas); err != nil {
		conn.Close()
		return nil, err
	}
	d.rd.SetMaxOpenConns(readConns + 1)
	d.rd.SetMaxIdleConns(readConns + 1)
	if d.ver, err = d.rd.Conn(ctx); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// generation changes whenever what reads see may have.
func (d *db) generation() (reassemble.Generation, error) {
	d.verMu.Lock()
	defer d.verMu.Unlock()
	var v uint64
	if err := d.ver.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&v); err != nil {
		return reassemble.Generation{}, err
	}
	return reassemble.Generation{v, d.writes.Load()}, nil
}

const readPragmas = "?_pragma=busy_timeout(10000)&_pragma=query_only(1)&_pragma=cache_size(-32768)"

// readConns bounds rd's reads, ver aside: enough for build-ahead's concurrent blob reads.
var readConns = min(8, runtime.GOMAXPROCS(0))

func (d *db) Close() error {
	if d.ver != nil {
		d.ver.Close()
	}
	err := d.rd.Close()
	if cerr := d.DB.Close(); err == nil {
		err = cerr
	}
	return err
}

// reader is where a read goes: the open batch, so it sees the batch's writes, else rd.
// Callers hold stmtMu shared.
func (d *db) reader() querier {
	if tx := d.tx.Load(); tx != nil {
		return tx
	}
	return d.rd
}

// readerOf is where a read of only hs's blob and recipe rows goes: rd unless the open batch
// has written one of them. Callers hold stmtMu shared.
func (d *db) readerOf(hs []reassemble.Hash) querier {
	tx := d.tx.Load()
	if tx == nil {
		return d.rd
	}
	d.dirtyMu.Lock()
	defer d.dirtyMu.Unlock()
	for _, h := range hs {
		if d.dirty[h] {
			return tx
		}
	}
	return d.rd
}

// clean forgets what the batch wrote, once committed or rolled back. stmtMu is held alone.
func (d *db) clean() {
	d.dirtyMu.Lock()
	d.dirty = nil
	d.dirtyMu.Unlock()
}

// rowOf is row for a read of only hs's blob and recipe rows.
func (d *db) rowOf(hs []reassemble.Hash, q string, args []any, dest ...any) error {
	d.stmtMu.RLock()
	defer d.stmtMu.RUnlock()
	return d.readerOf(hs).QueryRowContext(ctx, q, args...).Scan(dest...)
}

// rowsOf is rows for a read of only hs's blob and recipe rows.
func (d *db) rowsOf(hs []reassemble.Hash, q string, args []any, fn func(*sql.Rows) error) error {
	d.stmtMu.RLock()
	defer d.stmtMu.RUnlock()
	return scanRows(d.readerOf(hs), q, args, fn)
}

// init checks the file is a store, creating one with settings create if it is empty and
// create is not nil.
func (d *db) init(create *Settings) error {
	var app, version int
	if err := d.QueryRow(`PRAGMA application_id`).Scan(&app); err != nil {
		return err
	}
	if err := d.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	switch {
	case app == 0 && version == 0 && create != nil:
		tx, err := d.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(schema + fmt.Sprintf(`PRAGMA application_id=%d; PRAGMA user_version=%d;`, applicationID, Format)); err != nil {
			return err
		}
		if err := migrateTotals(tx); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO settings VALUES ('hash', ?), ('aliases', ?), ('aliases-optional', ?)`, string(create.Hash), joinKinds(create.Aliases), joinKinds(create.OptionalAliases)); err != nil {
			return err
		}
		return tx.Commit()
	case app != applicationID:
		return fmt.Errorf("not a store")
	case version < 1 || version > Format:
		return fmt.Errorf("format %d is not supported", version)
	}
	// Every statement is IF NOT EXISTS: a table added since the store was made is created.
	// The blobs table is not recreated, so a store from before stored sizes is migrated.
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		return err
	}
	if err := migrateTotals(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// q is the open batch, if any, so writes inside it are visible to reads inside it. Callers
// hold stmtMu shared.
func (d *db) q() querier {
	if tx := d.tx.Load(); tx != nil {
		return tx
	}
	return d.DB
}

func (d *db) exec(q string, args ...any) error {
	_, err := d.write(nil, q, args...)
	return err
}

// execCount is exec, returning how many rows q changed.
func (d *db) execCount(q string, args ...any) (int64, error) {
	res, err := d.write(nil, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// write runs q: in the batch's transaction, begun if it has none, or else on its own. of
// are the objects whose blob or recipe rows q writes: marked in the same hold of stmtMu, which
// a commit waits for, so a read that follows finds the rows in the transaction that has them.
func (d *db) write(of []reassemble.Hash, q string, args ...any) (sql.Result, error) {
	for {
		if d.batching.Load() && d.tx.Load() == nil {
			if err := d.begin(); err != nil {
				return nil, err
			}
		}
		release, held := d.onConn()
		d.stmtMu.RLock()
		tx := d.tx.Load()
		// Without a transaction, only on the connection with connMu, and not in a batch.
		if tx == nil && (d.batching.Load() || !held) {
			d.stmtMu.RUnlock()
			release()
			continue
		}
		res, err := d.q().ExecContext(ctx, q, args...)
		release()
		if err == nil && tx != nil && len(of) > 0 {
			d.dirtyMu.Lock()
			if d.dirty == nil {
				d.dirty = map[reassemble.Hash]bool{}
			}
			for _, h := range of {
				d.dirty[h] = true
			}
			d.dirtyMu.Unlock()
		}
		d.writes.Add(1)
		d.stmtMu.RUnlock()
		return res, err
	}
}

// onConn holds connMu if no transaction is open, so that a statement on the connection does
// not start as begin takes it; release lets it go. A transaction may open or end before the
// caller takes stmtMu: it checks held against what it finds then.
func (d *db) onConn() (release func(), held bool) {
	if d.tx.Load() != nil {
		return func() {}, false
	}
	d.connMu.Lock()
	return d.connMu.Unlock, true
}

// begin opens the batch's transaction, waiting for the write lock as long as the busy
// timeout allows, without holding stmtMu: reads go on meanwhile.
func (d *db) begin() error {
	d.beginMu.Lock()
	defer d.beginMu.Unlock()
	if !d.batching.Load() || d.tx.Load() != nil {
		return nil
	}
	d.connMu.Lock()
	defer d.connMu.Unlock()
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	d.stmtMu.Lock()
	d.tx.Store(tx)
	d.stmtMu.Unlock()
	return nil
}

// row scans the one row q selects into dest.
func (d *db) row(q string, args []any, dest ...any) error {
	d.stmtMu.RLock()
	defer d.stmtMu.RUnlock()
	return d.reader().QueryRowContext(ctx, q, args...).Scan(dest...)
}

// rowMain is row on the writer's connection: for pragmas rd's read-only connections refuse.
func (d *db) rowMain(q string, args []any, dest ...any) error {
	for {
		release, held := d.onConn()
		d.stmtMu.RLock()
		if d.tx.Load() == nil && !held { // committed meanwhile
			d.stmtMu.RUnlock()
			release()
			continue
		}
		err := d.q().QueryRowContext(ctx, q, args...).Scan(dest...)
		d.stmtMu.RUnlock()
		release()
		return err
	}
}

// rows calls fn with each row q selects, to scan.
func (d *db) rows(q string, args []any, fn func(*sql.Rows) error) error {
	d.stmtMu.RLock()
	defer d.stmtMu.RUnlock()
	return scanRows(d.reader(), q, args, fn)
}

func scanRows(on querier, q string, args []any, fn func(*sql.Rows) error) error {
	rows, err := on.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Batch commits fn's writes together, or none if it fails, but for those Checkpoint
// committed meanwhile. Writes from other goroutines while it runs join it; their reads see
// its writes. The write lock is taken by its first write and held until a Checkpoint or its
// end, not for the whole batch.
func (s *Store) Batch(fn func() error) error {
	d := s.db
	d.batchMu.Lock()
	defer d.batchMu.Unlock()
	d.batching.Store(true)
	err := fn()
	// Held through the commit: a statement outside the batch would wait for the one
	// connection, which the commit would wait for.
	d.beginMu.Lock()
	d.stmtMu.Lock()
	tx := d.tx.Load()
	toSync, toRemove := d.endBatch()
	if err == nil {
		err = syncPaths(toSync)
	}
	if tx != nil {
		if err != nil {
			tx.Rollback()
		} else {
			err = tx.Commit()
		}
	}
	d.clean()
	d.writes.Add(1)
	d.stmtMu.Unlock()
	d.beginMu.Unlock()
	if err != nil {
		return err
	}
	return s.removeDurable(toRemove)
}

// Checkpoint commits the open batch's writes so far and frees the write lock until the
// batch writes again, so a long batch stopped keeps its work and other processes' writes
// get in between: a recipe is written after its inputs, so what one commits is whole, and
// what the batch then never names is garbage for GC. Outside a batch, or with nothing
// written since the last, it does nothing.
func (s *Store) Checkpoint() error {
	d := s.db
	d.beginMu.Lock()
	defer d.beginMu.Unlock()
	d.stmtMu.Lock()
	defer d.stmtMu.Unlock()
	tx := d.tx.Load()
	if tx == nil {
		return nil
	}
	// Files removed stay listed for the batch's end: removing them waits on a WAL
	// checkpoint, which a transaction of the batch's would hold up.
	d.pendingMu.Lock()
	toSync := d.toSync
	d.toSync = nil
	d.pendingMu.Unlock()
	if err := syncPaths(toSync); err != nil {
		d.pendingMu.Lock() // not committed: the batch's end still owes them
		d.toSync = append(toSync, d.toSync...)
		d.pendingMu.Unlock()
		return err
	}
	err := tx.Commit()
	d.tx.Store(nil)
	d.clean() // committed, or, failed, rolled back: either way rd's view is the store's
	return err
}

func (s *Store) removeDurable(hs map[reassemble.Hash]bool) error {
	if len(hs) == 0 {
		return nil
	}
	// A checkpoint syncs the log first: with synchronous=NORMAL, a commit alone is not
	// yet durable. One another process's reader holds back is not complete, and the files
	// stay, rowless: they only waste space.
	var busy, logged, done int
	if err := s.db.rowMain(`PRAGMA wal_checkpoint(PASSIVE)`, nil, &busy, &logged, &done); err != nil {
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

func (s *Store) exec(q string, args ...any) error { return s.db.exec(q, args...) }

func (s *Store) execCount(q string, args ...any) (int64, error) { return s.db.execCount(q, args...) }

func (s *Store) hashes(q string, args ...any) ([]reassemble.Hash, error) {
	var out []reassemble.Hash
	err := s.db.rows(q, args, func(rows *sql.Rows) error {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return err
		}
		h, err := hashOf(b)
		out = append(out, h)
		return err
	})
	return out, err
}

func hashOf(b []byte) (reassemble.Hash, error) {
	var h reassemble.Hash
	if len(b) != len(h) {
		return h, fmt.Errorf("fsstore: %d-byte hash", len(b))
	}
	copy(h[:], b)
	return h, nil
}

func (s *Store) AddPath(key string, h reassemble.Hash) error {
	return s.exec(`INSERT INTO paths (key, id) VALUES (?, ?) ON CONFLICT DO NOTHING`, key, h[:])
}

func (s *Store) Paths(key string) ([]reassemble.Hash, error) {
	return s.hashes(`SELECT id FROM paths WHERE key = ? ORDER BY seq`, key)
}

// PathRows reads every row first: with one connection, fn could not write while the rows
// were open.
func (s *Store) PathRows(fn func(string, reassemble.Hash) error) error {
	type row struct {
		key string
		h   reassemble.Hash
	}
	var all []row
	err := s.db.rows(`SELECT key, id FROM paths ORDER BY seq`, nil, func(rows *sql.Rows) error {
		var r row
		var b []byte
		err := rows.Scan(&r.key, &b)
		if err == nil {
			r.h, err = hashOf(b)
		}
		all = append(all, r)
		return err
	})
	if err != nil {
		return err
	}
	for _, r := range all {
		if err := fn(r.key, r.h); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AddSignature(h reassemble.Hash, sig []byte, bands []uint64) error {
	if err := s.exec(`INSERT INTO signatures VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET sig = excluded.sig`, h[:], sig); err != nil {
		return err
	}
	for _, b := range bands {
		if err := s.exec(`INSERT INTO bands VALUES (?, ?) ON CONFLICT DO NOTHING`, int64(b), h[:]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AddChunkTable(h reassemble.Hash, t []byte) error {
	return s.exec(`INSERT INTO chunktables VALUES (?, ?) ON CONFLICT DO NOTHING`, h[:], t)
}

func (s *Store) ChunkTable(h reassemble.Hash) ([]byte, error) {
	var t []byte
	err := s.db.row(`SELECT tbl FROM chunktables WHERE id = ?`, []any{h[:]}, &t)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

func (s *Store) Signature(h reassemble.Hash) ([]byte, error) {
	var sig []byte
	err := s.db.row(`SELECT sig FROM signatures WHERE id = ?`, []any{h[:]}, &sig)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return sig, err
}

func (s *Store) Similar(bands []uint64, limit int) ([]reassemble.Hash, error) {
	if len(bands) == 0 || limit <= 0 {
		return nil, nil
	}
	args := make([]any, 0, len(bands)+1)
	for _, b := range bands {
		args = append(args, int64(b))
	}
	args = append(args, limit)
	return s.hashes(`SELECT id FROM bands WHERE band IN (?`+strings.Repeat(`, ?`, len(bands)-1)+
		`) GROUP BY id ORDER BY COUNT(*) DESC, id LIMIT ?`, args...)
}

func (s *Store) AddAnchors(h reassemble.Hash, keys []uint64) error {
	if err := s.exec(`DELETE FROM anchors WHERE id = ?`, h[:]); err != nil {
		return err
	}
	for _, k := range keys {
		if err := s.exec(`INSERT INTO anchors VALUES (?, ?) ON CONFLICT DO NOTHING`, int64(k), h[:]); err != nil {
			return err
		}
	}
	return nil
}

// AnchorHolders takes the keys as one JSON array: a large object's run past SQLite's limit
// on parameters.
func (s *Store) AnchorHolders(keys []uint64, common, limit int) ([]reassemble.Hash, error) {
	if len(keys) == 0 || limit <= 0 {
		return nil, nil
	}
	ks := make([]int64, len(keys))
	for i, k := range keys {
		ks[i] = int64(k)
	}
	j, err := json.Marshal(ks)
	if err != nil {
		return nil, err
	}
	return s.hashes(`WITH q(key) AS (SELECT DISTINCT value FROM json_each(?)),
		k AS (SELECT a.key FROM anchors a JOIN q ON a.key = q.key GROUP BY a.key HAVING COUNT(*) <= ?)
		SELECT a.id FROM anchors a JOIN k ON a.key = k.key GROUP BY a.id ORDER BY COUNT(*) DESC, a.id LIMIT ?`,
		string(j), common, limit)
}

func (s *Store) AddHead(head reassemble.Hash, size int64, h reassemble.Hash) error {
	return s.exec(`INSERT INTO heads VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, head[:], size, h[:])
}

func (s *Store) Heads(head reassemble.Hash, size int64) ([]reassemble.Hash, error) {
	return s.hashes(`SELECT id FROM heads WHERE head = ? AND size = ?`, head[:], size)
}

// tried is a newline-separated, sorted set: one row per opaque object, not per analyzer.
func (s *Store) Tried(h reassemble.Hash, kind string) ([]string, error) {
	var tried string
	err := s.db.row(`SELECT tried FROM analyzed WHERE id = ? AND kind = ?`, []any{h[:], kind}, &tried)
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
	var out []string
	err := s.db.rows(`SELECT val FROM notes WHERE ns = ?`, []any{ns}, func(rows *sql.Rows) error {
		var v string
		err := rows.Scan(&v)
		out = append(out, v)
		return err
	})
	return out, err
}

func (s *Store) AddNote(ns string, values []string) error {
	for _, v := range values {
		if err := s.exec(`INSERT INTO notes VALUES (?, ?) ON CONFLICT DO NOTHING`, ns, v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) DeleteNote(ns, v string) error {
	return s.exec(`DELETE FROM notes WHERE ns = ? AND val = ?`, ns, v)
}

func joinKinds(ks []reassemble.DigestKind) string {
	ss := make([]string, len(ks))
	for i, k := range ks {
		ss[i] = string(k)
	}
	return strings.Join(ss, ",")
}

func (s *Store) setting(key string) (string, error) {
	var v string
	err := s.db.row(`SELECT value FROM settings WHERE key = ?`, []any{key}, &v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("fsstore: no %s setting", key)
	}
	return v, err
}

func (s *Store) AliasKinds() ([]reassemble.DigestKind, error) {
	v, err := s.setting("aliases")
	if err != nil {
		return nil, err
	}
	return reassemble.ParseAliasKinds(v)
}

func (s *Store) SetAliasKinds(kinds []reassemble.DigestKind) error {
	for _, k := range kinds {
		if !reassemble.IsAliasKind(k) {
			return fmt.Errorf("fsstore: %q is not an alias kind", k)
		}
	}
	return s.exec(`INSERT OR REPLACE INTO settings VALUES ('aliases', ?)`, joinKinds(kinds))
}

func (s *Store) OptionalAliasKinds() ([]reassemble.DigestKind, error) {
	v, err := s.setting("aliases-optional")
	if err != nil {
		return nil, err
	}
	return reassemble.ParseAliasKinds(v)
}

func (s *Store) SetOptionalAliasKinds(kinds []reassemble.DigestKind) error {
	for _, k := range kinds {
		if !reassemble.IsAliasKind(k) {
			return fmt.Errorf("fsstore: %q is not an alias kind", k)
		}
	}
	return s.exec(`INSERT OR REPLACE INTO settings VALUES ('aliases-optional', ?)`, joinKinds(kinds))
}

func (s *Store) AddAliases(h reassemble.Hash, size int64, as []reassemble.Alias) error {
	for _, a := range as {
		if err := s.exec(`INSERT INTO aliases VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, string(a.Kind), a.Digest, size, h[:]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Aliases(h reassemble.Hash) ([]reassemble.Alias, error) {
	var out []reassemble.Alias
	err := s.db.rows(`SELECT kind, digest FROM aliases WHERE id = ?`, []any{h[:]}, func(rows *sql.Rows) error {
		var a reassemble.Alias
		var kind string
		err := rows.Scan(&kind, &a.Digest)
		a.Kind = reassemble.DigestKind(kind)
		out = append(out, a)
		return err
	})
	return out, err
}

func (s *Store) AddView(v reassemble.View) error {
	return s.exec(`INSERT INTO views VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, v.Of[:], v.ID[:], v.Name, v.By)
}

func (s *Store) Views(h reassemble.Hash) ([]reassemble.View, error) {
	return s.views(`SELECT of, id, name, by FROM views WHERE of = ?`, h[:])
}

func (s *Store) ViewsOf(h reassemble.Hash) ([]reassemble.View, error) {
	return s.views(`SELECT of, id, name, by FROM views WHERE id = ?`, h[:])
}

func (s *Store) ViewRows(fn func(reassemble.View) error) error {
	vs, err := s.views(`SELECT of, id, name, by FROM views`)
	if err != nil {
		return err
	}
	for _, v := range vs {
		if err := fn(v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) views(q string, args ...any) ([]reassemble.View, error) {
	var out []reassemble.View
	err := s.db.rows(q, args, func(rows *sql.Rows) error {
		var of, id []byte
		var v reassemble.View
		if err := rows.Scan(&of, &id, &v.Name, &v.By); err != nil {
			return err
		}
		var err error
		if v.Of, err = hashOf(of); err != nil {
			return err
		}
		v.ID, err = hashOf(id)
		out = append(out, v)
		return err
	})
	return out, err
}

// Trees are the directories kept as browsable trees of this store (package tree), absolute.
func (s *Store) Trees() ([]string, error) {
	var out []string
	err := s.db.rows(`SELECT dir FROM trees ORDER BY dir`, nil, func(rows *sql.Rows) error {
		var d string
		err := rows.Scan(&d)
		out = append(out, d)
		return err
	})
	return out, err
}

// AddTree records dir as a tree to keep in step with the store.
func (s *Store) AddTree(dir string) error {
	return s.exec(`INSERT INTO trees VALUES (?) ON CONFLICT DO NOTHING`, dir)
}

// RemoveTree forgets dir as a tree; its files stay.
func (s *Store) RemoveTree(dir string) error { return s.exec(`DELETE FROM trees WHERE dir = ?`, dir) }

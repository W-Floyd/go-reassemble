package fsstore

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // pure Go: cgo stays confined to preflate

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/killpoint"
	_ "github.com/W-Floyd/go-reassemble/internal/pagecache"
	"github.com/W-Floyd/go-reassemble/internal/sqliteuri"
)

// store.db holds everything but large blobs: a file per small object cost a filesystem
// block each, and a directory walk to list them (spike/storebench, 1M objects: 13.3 GB and
// 4 min to list recipes as files, 7.8 GB and 0.4 s here).
//
// Settings, from the same spike at 200k objects (4.5k objects/s with SQLite's defaults,
// 14.5k with these):
//   - synchronous=NORMAL: in WAL mode a power loss can drop the last commits, never
//     corrupt the file; a crashed process loses nothing.
//   - wal_autocheckpoint=0: the default 4 MB copied each commit's scattered B-tree pages
//     back into the database almost every commit, and any automatic one runs inside a
//     commit, holding the write lock through its fsync of store.db; checkpoints runs them.
//   - a 256 MB page cache: digest keys are random, so every insert lands on a different page.
//   - journal_size_limit=256 MB: what a WAL grew to under readers is cut back to that when
//     it next starts over, not kept. Writers that leave it no pause are cutWAL's.
//   - temp_store=MEMORY: what undoes one statement is otherwise written to a file, by each
//     that fires a trigger: 7% of ingesting 12,000 small files. Not in spilling.
const dsnPragmas = "?_pragma=busy_timeout(600000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
	"&_pragma=wal_autocheckpoint(0)&_pragma=cache_size(-262144)&_pragma=journal_size_limit(268435456)" +
	"&_pragma=temp_store(MEMORY)&_txlock=immediate"

const schema = `
CREATE TABLE IF NOT EXISTS blobs (id BLOB PRIMARY KEY, size INTEGER NOT NULL, zstd INTEGER NOT NULL, data BLOB, stored INTEGER); -- data NULL: a file; stored: its bytes on disk, NULL until known
CREATE TABLE IF NOT EXISTS recipes (target BLOB NOT NULL, id BLOB NOT NULL, body BLOB NOT NULL, PRIMARY KEY (target, id));
CREATE TABLE IF NOT EXISTS paths (seq INTEGER PRIMARY KEY, key TEXT NOT NULL, id BLOB NOT NULL, UNIQUE (key, id));
CREATE INDEX IF NOT EXISTS paths_key ON paths (key, seq);
CREATE TABLE IF NOT EXISTS signatures (id BLOB PRIMARY KEY, sig BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sig_anchors (id BLOB PRIMARY KEY, anchors BLOB NOT NULL); -- rowid: MBs, which a WITHOUT ROWID row's every seek would read
CREATE TABLE IF NOT EXISTS bands (band INTEGER NOT NULL, id BLOB NOT NULL, PRIMARY KEY (band, id)) WITHOUT ROWID;
DROP TABLE IF EXISTS anchors; -- every key of every object: anchor_keys holds a sample, rebuilt from signatures
CREATE TABLE IF NOT EXISTS anchor_keys (key INTEGER NOT NULL, id BLOB NOT NULL, scale INTEGER NOT NULL, PRIMARY KEY (key, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS anchor_keys_id ON anchor_keys (id);
CREATE TABLE IF NOT EXISTS heads (head BLOB NOT NULL, size INTEGER NOT NULL, id BLOB NOT NULL, PRIMARY KEY (head, size, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS refs (name TEXT PRIMARY KEY, id BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS refs_id ON refs (id);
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

// planGenSchema counts, by triggers, the changes to what plans are made from, blobs' and
// recipes' rows, by any process: data_version counts every commit, and a read's pin, a
// note or a journal entry emptied the archive's plan cache each time.
const planGenSchema = `
CREATE TABLE IF NOT EXISTS plan_gen (id INTEGER PRIMARY KEY CHECK (id = 1), n INTEGER NOT NULL);
INSERT OR IGNORE INTO plan_gen VALUES (1, 0);
CREATE TRIGGER IF NOT EXISTS plan_gen_blob_insert AFTER INSERT ON blobs BEGIN UPDATE plan_gen SET n = n + 1; END;
CREATE TRIGGER IF NOT EXISTS plan_gen_blob_delete AFTER DELETE ON blobs BEGIN UPDATE plan_gen SET n = n + 1; END;
CREATE TRIGGER IF NOT EXISTS plan_gen_recipe_insert AFTER INSERT ON recipes BEGIN UPDATE plan_gen SET n = n + 1; END;
CREATE TRIGGER IF NOT EXISTS plan_gen_recipe_delete AFTER DELETE ON recipes BEGIN UPDATE plan_gen SET n = n + 1; END;
CREATE TRIGGER IF NOT EXISTS plan_gen_recipe_update AFTER UPDATE ON recipes BEGIN UPDATE plan_gen SET n = n + 1; END;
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
	// Seeded from the rows before the triggers exist, and only then: it reads all of blobs.
	if err := tx.QueryRow(`SELECT count(*) FROM totals`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		_, err := tx.Exec(totalsSchema)
		return err
	}
	if _, err := tx.Exec(`INSERT INTO totals SELECT 1, count(*), coalesce(sum(size), 0), coalesce(sum(stored), 0), coalesce(sum(stored IS NULL), 0) FROM blobs`); err != nil {
		return err
	}
	_, err := tx.Exec(totalsSchema)
	return err
}

// membersTable and membersIndexes are each container's members (reassemble.ListMembers), for
// lists (listing.go) and search: rows a container, not a path from every ref, so a container
// many refs share costs its members once. seq keeps rowids stable for member_paths, a trigram
// index of the paths, which triggers keep in step.
const membersTable = `
CREATE TABLE IF NOT EXISTS members (seq INTEGER PRIMARY KEY, container BLOB NOT NULL, path TEXT NOT NULL, member BLOB NOT NULL, size INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT '', flags INTEGER NOT NULL DEFAULT 0);
`

const membersIndexes = `
CREATE INDEX IF NOT EXISTS members_member ON members (member);
CREATE INDEX IF NOT EXISTS members_size ON members (size);
CREATE VIRTUAL TABLE IF NOT EXISTS member_paths USING fts5(path, content='members', content_rowid='seq', tokenize='trigram');
CREATE TRIGGER IF NOT EXISTS members_insert AFTER INSERT ON members BEGIN
  INSERT INTO member_paths (rowid, path) VALUES (NEW.seq, NEW.path);
END;
CREATE TRIGGER IF NOT EXISTS members_delete AFTER DELETE ON members BEGIN
  INSERT INTO member_paths (member_paths, rowid, path) VALUES ('delete', OLD.seq, OLD.path);
END;
`

// migrateMembers gives a store made before the members table one, filled from its recipes, in
// init's transaction: the table exists only filled. The indexes come after the rows, which
// builds them in one pass: 8 minutes for a store of 2.98M members, once.
func migrateMembers(tx *sql.Tx) error {
	var n, sized int
	if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'members'`).Scan(&n); err != nil {
		return err
	}
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('members') WHERE name = 'size'`).Scan(&sized); err != nil {
		return err
	}
	if n > 0 && sized == 0 { // made before sizes: made again
		if _, err := tx.Exec(`DROP TRIGGER members_insert; DROP TRIGGER members_delete; DROP TABLE member_paths; DROP TABLE members`); err != nil {
			return err
		}
		n = 0
	}
	if _, err := tx.Exec(membersTable); err != nil {
		return err
	}
	if n == 0 {
		if err := fillMembers(tx); err != nil {
			return err
		}
		if _, err := tx.Exec(`CREATE VIRTUAL TABLE member_paths USING fts5(path, content='members', content_rowid='seq', tokenize='trigram');
INSERT INTO member_paths (member_paths) VALUES ('rebuild')`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(membersIndexes)
	return err
}

// refNamesTable and refNamesIndexes index refs' names by trigram for search, as member_paths
// does members' paths: names are copied to ref_names, whose seq is stable for the index.
const refNamesTable = `
CREATE TABLE IF NOT EXISTS ref_names (seq INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
`

const refNamesIndexes = `
CREATE VIRTUAL TABLE IF NOT EXISTS ref_name_trigrams USING fts5(name, content='ref_names', content_rowid='seq', tokenize='trigram');
CREATE TRIGGER IF NOT EXISTS ref_names_insert AFTER INSERT ON ref_names BEGIN
  INSERT INTO ref_name_trigrams (rowid, name) VALUES (NEW.seq, NEW.name);
END;
CREATE TRIGGER IF NOT EXISTS ref_names_delete AFTER DELETE ON ref_names BEGIN
  INSERT INTO ref_name_trigrams (ref_name_trigrams, rowid, name) VALUES ('delete', OLD.seq, OLD.name);
END;
CREATE TRIGGER IF NOT EXISTS refs_name_insert AFTER INSERT ON refs BEGIN
  INSERT OR IGNORE INTO ref_names (name) VALUES (NEW.name);
END;
CREATE TRIGGER IF NOT EXISTS refs_name_delete AFTER DELETE ON refs BEGIN
  DELETE FROM ref_names WHERE name = OLD.name;
END;
`

// migrateRefNames gives a store made before ref_names it, filled from refs, as
// migrateMembers does members.
func migrateRefNames(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'ref_names'`).Scan(&n); err != nil {
		return err
	}
	if _, err := tx.Exec(refNamesTable); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`INSERT INTO ref_names (name) SELECT name FROM refs ORDER BY name;
CREATE VIRTUAL TABLE ref_name_trigrams USING fts5(name, content='ref_names', content_rowid='seq', tokenize='trigram');
INSERT INTO ref_name_trigrams (ref_name_trigrams) VALUES ('rebuild')`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(refNamesIndexes); err != nil {
		return err
	}
	// SetRef once left the index a stale entry each time it moved a ref.
	var names, indexed int
	if err := tx.QueryRow(`SELECT (SELECT count(*) FROM ref_names), (SELECT count(*) FROM ref_name_trigrams_docsize)`).Scan(&names, &indexed); err != nil || names == indexed {
		return err
	}
	_, err := tx.Exec(`INSERT INTO ref_name_trigrams (ref_name_trigrams) VALUES ('rebuild')`)
	return err
}

// fillMembers inserts each container's members from its recipes, a page of targets at a time:
// a page is read before its rows are written.
func fillMembers(tx *sql.Tx) error {
	ins, err := tx.Prepare(`INSERT INTO members (container, path, member, size) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	after := []byte{}
	for {
		var page []*reassemble.Recipe
		rows, err := tx.Query(`SELECT target, id, body FROM recipes WHERE target IN (SELECT DISTINCT target FROM recipes WHERE target > ? ORDER BY target LIMIT 1000) ORDER BY target, id`, after)
		if err != nil {
			return err
		}
		for rows.Next() {
			var target, id, z []byte
			if err := rows.Scan(&target, &id, &z); err != nil {
				rows.Close()
				return err
			}
			r, err := decodeRecipe(target, id, z)
			if err != nil {
				rows.Close()
				return err
			}
			page = append(page, r)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		for i := 0; i < len(page); {
			j := i
			for j < len(page) && page[j].Target.ID == page[i].Target.ID {
				j++
			}
			for _, m := range reassemble.FirstMembers(page[i:j]) {
				if _, err := ins.Exec(m.Container[:], m.Path, memberID(m.Member), m.Size); err != nil {
					return err
				}
			}
			i = j
		}
		last := page[len(page)-1].Target.ID
		after = last[:]
	}
}

// applicationID marks the file as a store ("rasm").
const applicationID = 0x7261736d

type querier interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	PrepareContext(context.Context, string) (*sql.Stmt, error)
}

// db is a handle on the store's file: the shared connections (base) and the batch its writes
// belong to. The store's own handle has none, but for the one Store.Batch makes ambient;
// a view (Store.BatchScope) has a batch of its own, so that separate work in one process
// commits and rolls back separately.
type db struct {
	*base
	own *batch
}

type base struct {
	*sql.DB
	// rd serves reads, several at once, outside any batch's transaction: they see what is
	// committed. Each batch's transaction is on a connection of DB's of its own, so that a
	// batch's reads see its writes and no other's.
	rd *readDB
	// ver is a connection of rd's kept for PRAGMA data_version, which counts commits by
	// other connections, this process's writers included, as seen from that one connection.
	ver   *sql.Conn
	verMu sync.Mutex
	// writes counts this process's writes and batch ends: a batch's reads see its uncommitted
	// writes, and a rollback takes them back, neither of which data_version sees.
	writes atomic.Uint64
	// dataWrites counts those of blobs' and recipes' rows, and batch ends.
	dataWrites atomic.Uint64
	noPlanGen  bool
	noNews     bool // a read-only store from before news
	// rollbacks counts batches that ended uncommitted: plans may have been made of their writes.
	rollbacks atomic.Uint64
	changes   changeLog
	// wlock queues this process's writers for SQLite's single write lock, first come first
	// served: a batch holds it from its first write to its next commit (Checkpoint) or its
	// end, so with several open they take turns at each commit, rather than the one that
	// commits taking it again before the others, polling SQLite's busy handler, can.
	wlock fairLock
	wal   string // the write-ahead log's path
	ro    bool   // OpenReadOnly's: both connections are read-only, and writes fail before them
	// ambient is the batch Store.Batch opened: writes through the store's own handle join it.
	ambient atomic.Pointer[batch]
	batchMu sync.Mutex // one ambient batch at a time

	soon soonPins
	// ckMu is held by a checkpoint: settleFiles's must not find another's under way.
	ckMu sync.Mutex
	stop chan struct{} // closed to stop the goroutines below
	bg   sync.WaitGroup
	quit sync.Once
}

// batch is a group of writes that commits or rolls back together. Its transaction, tx, is
// begun by its first write, holding wlock, and ended by each commit (Checkpoint), so that
// between commits the write lock is free for other writers: a long batch interleaves with
// theirs rather than holding them off until it ends.
//
// Large blobs' bytes are files, outside the transaction; their rows are in it. A batch
// syncs the files it wrote before committing, so no row (nor recipe) outlives its file
// after a power loss, and moves the files it deleted to trash only once the commit is durable,
// so a rollback or a power loss cannot leave a row without its file, or an object with
// neither its blob nor the recipe that replaced it.
type batch struct {
	id      uint64
	beginMu sync.Mutex // one begin at a time, and not as the batch ends or commits
	// stmtMu is held shared by each statement, and alone by a commit and the batch's end: a
	// statement runs wholly inside a transaction, never on one ended under it (database/sql
	// cancels such a statement's rows).
	stmtMu sync.RWMutex
	tx     atomic.Pointer[sql.Tx]
	wanted chan struct{} // sent to while its transaction holds up another writer
	done   atomic.Bool   // ended: later writes through its handle are the store's own
	// dirty are the objects whose blob or recipe rows the batch has written: their reads
	// stay on its transaction, to see its writes; every other object's rows read the same on
	// rd, so builds within an ingest read on rd too.
	dirtyMu sync.Mutex
	dirty   map[reassemble.Hash]bool
	// changed is how many of those rows its transaction has written: plan_gen's triggers' count.
	changed int64
	broken  atomic.Pointer[error] // writeAll's, which left the batch half a change: it cannot commit

	syncMu sync.Mutex // one syncMembers at a time
	allMu  sync.Mutex // one writeAll at a time: its goroutines share the transaction

	pendingMu sync.Mutex
	toSync    []string
	files     bool // it deleted the rows of files (settleFiles)
	purged    []string
}

// fairLock is a mutex that hands itself to its waiters in the order they came, and may be
// released by another goroutine than took it.
type fairLock struct {
	mu   sync.Mutex
	held bool
	q    []chan struct{}
	want chan<- struct{} // the holder's, sent to while others wait
}

func (l *fairLock) Lock() {
	l.mu.Lock()
	if !l.held {
		l.held = true
		l.mu.Unlock()
		return
	}
	c := make(chan struct{})
	l.q = append(l.q, c)
	l.tell()
	l.mu.Unlock()
	<-c
}

// tell has the holder know that others wait. mu is held.
func (l *fairLock) tell() {
	if l.want != nil && len(l.q) > 0 {
		select {
		case l.want <- struct{}{}:
		default: // it has yet to take the last
		}
	}
}

// tellOn has the holder told on want, until it unlocks.
func (l *fairLock) tellOn(want chan<- struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.want = want
	l.tell()
}

func (l *fairLock) Unlock() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.want = nil
	if len(l.q) == 0 {
		l.held = false
		return
	}
	close(l.q[0]) // it holds the lock now: held stays set
	l.q = l.q[1:]
}

var batchSeq atomic.Uint64

func newBatch() *batch { return &batch{id: batchSeq.Add(1), wanted: make(chan struct{}, 1)} }

// cur is the batch d's writes belong to, if any.
func (d *db) cur() *batch {
	if b := d.own; b != nil && !b.done.Load() {
		return b
	}
	if b := d.ambient.Load(); b != nil && !b.done.Load() {
		return b
	}
	return nil
}

// deferSync has b sync p before it next commits. stmtMu is held.
func (b *batch) deferSync(p string) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	b.toSync = append(b.toSync, p)
}

// end marks b ended for statements, and takes what it deferred.
func (b *batch) end() (sync []string, files bool) {
	b.pendingMu.Lock()
	defer b.pendingMu.Unlock()
	b.done.Store(true)
	sync, files = b.toSync, b.files
	b.toSync, b.files = nil, false
	return sync, files
}

func openDB(dir string, create *Settings, ro bool) (*db, error) {
	file, pragmas, rdPragmas := sqliteuri.File(filepath.Join(dir, "store.db")), dsnPragmas, readPragmas
	if ro {
		pragmas, rdPragmas = roPragmas, roPragmas
	}
	conn, err := sql.Open("sqlite", file+pragmas)
	if err != nil {
		return nil, err
	}
	// A connection for each open batch's transaction, and for a lone write.
	d := &db{base: &base{DB: conn, ro: ro, wal: filepath.Join(dir, "store.db-wal")}}
	if ro {
		if err = d.check(); err == nil {
			var n int
			err = d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'plan_gen'`).Scan(&n)
			d.noPlanGen = n == 0
			if err == nil {
				err = d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'news'`).Scan(&n)
				d.noNews = n == 0
			}
		}
	} else {
		err = d.init(create)
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("fsstore: %s: %w", dir, err)
	}
	// WAL lets readers run beside the writer; a smaller page cache each, there being several.
	rd, err := sql.Open("sqlite", file+rdPragmas)
	if err != nil {
		conn.Close()
		return nil, err
	}
	rd.SetMaxOpenConns(readConns + 1)
	rd.SetMaxIdleConns(readConns + 1)
	d.rd = &readDB{DB: rd}
	if err = d.rd.keep(); err == nil {
		d.ver, err = d.rd.Conn(ctx)
	}
	if err != nil {
		d.Close()
		return nil, fmt.Errorf("fsstore: %s: %w", dir, err)
	}
	d.stop = make(chan struct{})
	if !ro {
		d.soon.kick = make(chan struct{}, 1)
		d.bg.Add(4)
		go d.checkpoints()
		go d.cutWAL()
		go d.ticks()
		go d.flushPins()
	}
	return d, nil
}

// checkpointEvery is how often checkpoints folds the write-ahead log into store.db.
var checkpointEvery = 30 * time.Second

// walMax is how long the write-ahead log may grow before it is cut, checked every walEvery;
// a reader in the way is waited for no longer than cutWait, writers waiting too.
var (
	walMax   int64 = 256 << 20
	walEvery       = time.Second
	cutWait        = 250 * time.Millisecond
)

// cutWAL cuts the log once it is past walMax. SQLite begins it again only when a write finds
// all of it copied and no reader in it, which writers one after another never leave time for:
// one ingest's grew to 6.4 GB, checkpoints copying it all the while.
func (d *db) cutWAL() {
	defer d.bg.Done()
	wait := walEvery
	for {
		select {
		case <-d.stop:
			return
		case <-time.After(wait):
		}
		if fi, err := os.Stat(d.wal); err != nil || fi.Size() <= walMax {
			wait = walEvery
		} else if cut, err := d.truncateWAL(); err == nil && cut {
			wait = walEvery
		} else {
			wait = min(2*wait, max(checkpointEvery, walEvery))
		}
	}
}

func (d *db) truncateWAL() (cut bool, err error) {
	d.ckMu.Lock()
	defer d.ckMu.Unlock()
	// Most of it, while writers go on.
	if _, err := d.DB.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`); err != nil {
		return false, err
	}
	c, err := d.DB.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, fmt.Sprintf(`PRAGMA busy_timeout=%d`, cutWait.Milliseconds())); err != nil {
		return false, err
	}
	defer c.ExecContext(ctx, `PRAGMA busy_timeout=600000`) // dsnPragmas'
	d.wlock.Lock()
	defer d.wlock.Unlock()
	var busy, logged, done int
	err = c.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logged, &done)
	return busy == 0, err
}

// checkpoints runs a PASSIVE checkpoint every checkpointEvery that has had writes, on a
// connection of its own: SQLite's write lock stays free, so writers go on meanwhile.
func (d *db) checkpoints() {
	defer d.bg.Done()
	t := time.NewTicker(checkpointEvery)
	defer t.Stop()
	last := d.writes.Load()
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
		}
		if w := d.writes.Load(); w != last {
			d.ckMu.Lock()
			var busy, log, done int
			err := d.DB.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &log, &done)
			d.ckMu.Unlock()
			// Not all of it, readers' snapshots holding frames back: the next tries again,
			// written to or not. Counted done once, a WAL grew to 12 GB under reads.
			if err == nil && done >= log {
				last = w
			}
		}
	}
}

// stopBackground stops checkpoints, and flushPins once it has written what it holds.
func (d *db) stopBackground() {
	d.quit.Do(func() {
		if d.stop != nil {
			close(d.stop)
			d.bg.Wait()
		}
	})
}

// generation changes whenever what reads see may have.
func (d *db) generation() (reassemble.Generation, error) {
	d.verMu.Lock()
	defer d.verMu.Unlock()
	var v uint64
	q := `SELECT n FROM plan_gen`
	if d.noPlanGen { // a read-only store from before plan_gen
		q = `PRAGMA data_version`
	}
	if err := d.ver.QueryRowContext(ctx, q).Scan(&v); err != nil {
		return reassemble.Generation{}, err
	}
	// A batch's reads see its uncommitted writes, which no other batch's do: what it plans
	// from them is its own, not the generation any other reads at.
	if b := d.cur(); b != nil && b.tx.Load() != nil {
		return reassemble.Generation{v, (d.dataWrites.Load() ^ b.id*0x9e3779b97f4a7c15) | 1<<63}, nil
	}
	return reassemble.Generation{v, d.rollbacks.Load()}, nil
}

// changeLog is what this process's last commits changed of blobs' and recipes' rows. SQLite
// has one writer at a time, so commits whose plan_gen counts meet had none of another
// process's between them.
type changeLog struct {
	mu  sync.Mutex
	cs  []change // in order
	len int      // of their hs in all
}

type change struct {
	from, to uint64 // plan_gen before and after
	hs       []reassemble.Hash
}

// maxChanges bounds changeLog.len.
const maxChanges = 1 << 16

func (l *changeLog) add(c change) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cs = append(l.cs, c)
	l.len += len(c.hs)
	k := 0
	for ; l.len > maxChanges; k++ {
		l.len -= len(l.cs[k].hs)
	}
	l.cs = slices.Delete(l.cs, 0, k)
}

// undo takes back the commit to gen to, which failed.
func (l *changeLog) undo(to uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.cs); n > 0 && l.cs[n-1].to == to {
		l.len -= len(l.cs[n-1].hs)
		l.cs = l.cs[:n-1]
	}
}

func (l *changeLog) between(from, to uint64) ([]reassemble.Hash, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var hs []reassemble.Hash
	i, _ := slices.BinarySearchFunc(l.cs, from, func(c change, v uint64) int { return cmp.Compare(c.from, v) })
	for ; from != to; i++ {
		if i >= len(l.cs) || l.cs[i].from != from || l.cs[i].to > to {
			return nil, false
		}
		hs = append(hs, l.cs[i].hs...)
		from = l.cs[i].to
	}
	return hs, true
}

func (s *Store) PlanChanges(from, to reassemble.Generation) ([]reassemble.Hash, bool) {
	if from[1] != to[1] || s.db.noPlanGen {
		return nil, false
	}
	return s.db.changes.between(from[0], to[0])
}

func (s *Store) Uncommitted() bool {
	b := s.db.cur()
	return b != nil && b.tx.Load() != nil
}

// commit commits tx, which changed n blob or recipe rows, those of hs. wlock is held. They
// are logged first: a reader of the generation it makes finds them.
func (d *db) commit(tx *sql.Tx, hs []reassemble.Hash, n int64) error {
	killpoint.Here()
	defer killpoint.Here()
	if n == 0 {
		return tx.Commit()
	}
	var to uint64
	if err := tx.QueryRowContext(ctx, `SELECT n FROM plan_gen`).Scan(&to); err != nil {
		tx.Rollback()
		return err
	}
	d.changes.add(change{to - uint64(n), to, hs})
	err := tx.Commit()
	if err != nil {
		d.changes.undo(to)
		d.rollbacks.Add(1)
	}
	return err
}

const readPragmas = "?_pragma=busy_timeout(10000)&_pragma=query_only(1)&_pragma=cache_size(-32768)"

// roPragmas open store.db read-only (mode=ro): it still reads the write-ahead log, through
// the shared-memory index beside it, which is not the store's data.
const roPragmas = "?mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)&_pragma=cache_size(-32768)"

// ErrReadOnly is a write to a store opened by OpenReadOnly.
var ErrReadOnly = errors.New("fsstore: the store is open read-only")

// schemaNames are what init creates: tables, indexes and triggers.
var schemaNames = regexp.MustCompile(`IF NOT EXISTS (\w+)`)

// check is init for a read-only store: it migrates nothing, so the store must have what
// this build's schema has.
func (d *db) check() error {
	var app, version int
	if err := d.QueryRow(`PRAGMA application_id`).Scan(&app); err != nil {
		return err
	}
	if err := d.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if app != applicationID {
		return fmt.Errorf("not a store")
	}
	if version != Format {
		return fmt.Errorf("format %d, not %d: open it writable once to migrate it", version, Format)
	}
	for _, m := range schemaNames.FindAllStringSubmatch(schema+totalsSchema+membersTable+membersIndexes+listingsSchema+refNamesTable+refNamesIndexes+keepSchema+trashSchema, -1) {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = ?`, m[1]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("it predates %s: open it writable once to migrate it", m[1])
		}
	}
	var n int
	if err := d.QueryRow(listedByQuery).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return errors.New("its listings predate analyzer versions: open it writable once to migrate it")
	}
	return nil
}

// readConns bounds rd's reads, ver aside: enough for build-ahead's concurrent blob reads, and
// lookups of many objects go on getting faster to about this many.
var readConns = min(16, runtime.GOMAXPROCS(0))

// keptQueries are asked so often of so few objects that preparing them was much of their cost.
var keptQueries = []string{recipesOfTarget, recipesIn, blobsIn, damagedIn, listingsIn, aliasSettings, storedIn, aliasesIn, syntheticIn, refsIn, membersOfIn, staleHolders, smallParents}

// readDB is a DB whose keptQueries stay prepared on each connection. They are prepared as it
// opens: to do so within a transaction would take a second connection, which readers that
// each hold one could all wait for.
type readDB struct {
	*sql.DB
	kept map[string]*sql.Stmt
}

func (d *readDB) keep() error {
	d.kept = map[string]*sql.Stmt{}
	for _, q := range keptQueries {
		st, err := d.DB.PrepareContext(ctx, q)
		if err != nil {
			return err
		}
		d.kept[q] = st
	}
	return nil
}

func (d *readDB) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	if st := d.kept[q]; st != nil {
		return st.QueryContext(ctx, args...)
	}
	return d.DB.QueryContext(ctx, q, args...)
}

// readTx is a transaction of a readDB's.
type readTx struct {
	*sql.Tx
	kept map[string]*sql.Stmt
}

func (t readTx) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	if st := t.kept[q]; st != nil {
		return t.Tx.StmtContext(ctx, st).QueryContext(ctx, args...)
	}
	return t.Tx.QueryContext(ctx, q, args...)
}

// Readers is how many reads the store serves at once.
func (s *Store) Readers() int { return readConns }

func (d *db) Close() error {
	d.stopBackground()
	if d.ver != nil {
		d.ver.Close()
	}
	for _, st := range d.rd.kept {
		st.Close()
	}
	err := d.rd.Close()
	if cerr := d.DB.Close(); err == nil {
		err = cerr
	}
	return err
}

// read runs f on where a read of hs's blob and recipe rows goes (all rows, if hs is nil): the
// batch's transaction, so it sees the batch's writes, if the batch has written one of them,
// else rd.
func (d *db) read(hs []reassemble.Hash, f func(querier) error) error {
	// An ended batch counts until its commit is done, which stmtMu waits for: a read of its
	// rows then finds them on rd.
	b := d.own
	if b == nil {
		b = d.ambient.Load()
	}
	// Nor does a read of rows it has not written wait for stmtMu: a begin waiting for its Lock
	// behind running reads would hold back every read after it.
	if b == nil || !b.wrote(hs) {
		return f(d.rd)
	}
	b.stmtMu.RLock()
	defer b.stmtMu.RUnlock()
	if tx := b.tx.Load(); tx != nil && b.wrote(hs) {
		return f(tx)
	}
	return f(d.rd)
}

// snapshot is read with all of f's queries at one snapshot of the store.
func (d *db) snapshot(hs []reassemble.Hash, f func(querier) error) error {
	return d.read(hs, func(on querier) error {
		if on != querier(d.rd) {
			return f(on) // a batch's transaction
		}
		return d.snapshotRead(f)
	})
}

// snapshotRead is snapshot of what is committed.
func (d *db) snapshotRead(f func(querier) error) error {
	tx, err := d.rd.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return f(readTx{tx, d.rd.kept})
}

// wrote reports whether the batch has written the rows of one of hs, or of any if hs is nil.
func (b *batch) wrote(hs []reassemble.Hash) bool {
	if hs == nil {
		return true
	}
	b.dirtyMu.Lock()
	defer b.dirtyMu.Unlock()
	for _, h := range hs {
		if b.dirty[h] {
			return true
		}
	}
	return false
}

// mark records that the batch wrote n rows of hs's. stmtMu is held.
func (b *batch) mark(hs []reassemble.Hash, n int64) {
	b.dirtyMu.Lock()
	defer b.dirtyMu.Unlock()
	b.changed += n
	if b.dirty == nil {
		b.dirty = map[reassemble.Hash]bool{}
	}
	for _, h := range hs {
		b.dirty[h] = true
	}
}

// clean forgets what the batch wrote, once committed or rolled back. stmtMu is held alone.
func (b *batch) clean() {
	b.dirtyMu.Lock()
	b.dirty, b.changed = nil, 0
	b.dirtyMu.Unlock()
}

// wroteAll are the objects whose rows b's transaction wrote, and how many rows.
func (b *batch) wroteAll() ([]reassemble.Hash, int64) {
	b.dirtyMu.Lock()
	defer b.dirtyMu.Unlock()
	return slices.Collect(maps.Keys(b.dirty)), b.changed
}

// rowOf is row for a read of only hs's blob and recipe rows.
func (d *db) rowOf(hs []reassemble.Hash, q string, args []any, dest ...any) error {
	return d.read(hs, func(on querier) error { return on.QueryRowContext(ctx, q, args...).Scan(dest...) })
}

// spilling runs fn in a transaction whose sorts go to disk past the page cache: an index of
// all a store has does not fit in memory.
func (d *db) spilling(ctx context.Context, fn func(*sql.Tx) error) error {
	c, err := d.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `PRAGMA temp_store=FILE`); err != nil {
		return err
	}
	defer c.ExecContext(context.Background(), `PRAGMA temp_store=MEMORY`) // dsnPragmas'
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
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
		if _, err := tx.Exec(sizesSchema + planGenSchema + recipeChangesSchema + newsSchema); err != nil {
			return err
		}
		if err := migrateMembers(tx); err != nil {
			return err
		}
		if err := migrateListings(tx); err != nil {
			return err
		}
		if err := migrateNames(tx); err != nil {
			return err
		}
		if err := migrateRefNames(tx); err != nil {
			return err
		}
		if err := migrateKeep(tx); err != nil {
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
	return d.spilling(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		if err := migrateTotals(tx); err != nil {
			return err
		}
		if _, err := tx.Exec(planGenSchema + recipeChangesSchema + newsSchema); err != nil {
			return err
		}
		if err := migrateMembers(tx); err != nil {
			return err
		}
		if err := migrateListings(tx); err != nil {
			return err
		}
		if err := migrateNames(tx); err != nil {
			return err
		}
		if err := migrateRefNames(tx); err != nil {
			return err
		}
		return migrateKeep(tx)
	})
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
	return d.writeAfter(of, nil, q, args...)
}

// writeAfter is write with prep, if any, run first under the write lock, in the transaction
// q runs in: b's, or if b is nil one that commits with q.
func (d *db) writeAfter(of []reassemble.Hash, prep func(b *batch) error, q string, args ...any) (sql.Result, error) {
	if d.ro {
		return nil, ErrReadOnly
	}
	for {
		b := d.cur()
		if b == nil {
			d.wlock.Lock()
			defer d.wlock.Unlock()
			res, err := d.execAlone(of, prep, q, args...)
			d.writes.Add(1)
			if len(of) > 0 {
				d.dataWrites.Add(1)
			}
			return res, err
		}
		if b.tx.Load() == nil {
			if err := d.begin(b); errors.Is(err, errEnded) {
				continue
			} else if err != nil {
				return nil, err
			}
		}
		b.stmtMu.RLock()
		tx := b.tx.Load()
		if tx == nil { // committed meanwhile
			b.stmtMu.RUnlock()
			continue
		}
		if prep != nil {
			if err := prep(b); err != nil {
				b.stmtMu.RUnlock()
				return nil, err
			}
		}
		res, err := tx.ExecContext(ctx, q, args...)
		if err == nil && len(of) > 0 {
			n, _ := res.RowsAffected()
			b.mark(of, n)
		}
		d.writes.Add(1)
		if len(of) > 0 {
			d.dataWrites.Add(1)
		}
		b.stmtMu.RUnlock()
		return res, err
	}
}

// execAlone runs prep and q in no batch. wlock is held.
func (d *db) execAlone(of []reassemble.Hash, prep func(*batch) error, q string, args ...any) (sql.Result, error) {
	if prep == nil && len(of) == 0 {
		return d.DB.ExecContext(ctx, q, args...)
	}
	tx, err := d.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if prep != nil {
		if err := prep(nil); err != nil {
			return nil, err
		}
	}
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var n int64
	if len(of) > 0 {
		n, _ = res.RowsAffected()
	}
	return res, d.commit(tx, of, n)
}

// errEnded is begin's answer for a batch that has ended: the write goes where one does with
// no batch.
var errEnded = errors.New("fsstore: batch ended")

// begin opens b's transaction, waiting for the write lock, first in this process and then,
// as long as the busy timeout allows, in others, without holding stmtMu: reads go on
// meanwhile.
func (d *db) begin(b *batch) error {
	b.beginMu.Lock()
	defer b.beginMu.Unlock()
	if b.done.Load() {
		return errEnded
	}
	if b.tx.Load() != nil {
		return nil
	}
	d.wlock.Lock()
	tx, err := d.DB.Begin()
	if err != nil {
		d.wlock.Unlock()
		return err
	}
	b.stmtMu.Lock()
	b.tx.Store(tx)
	b.stmtMu.Unlock()
	d.wlock.tellOn(b.wanted)
	return nil
}

// row scans the one row q selects into dest.
func (d *db) row(q string, args []any, dest ...any) error {
	return d.read(nil, func(on querier) error { return on.QueryRowContext(ctx, q, args...).Scan(dest...) })
}

// rowMain is row on a writer's connection: for pragmas rd's read-only connections refuse.
func (d *db) rowMain(q string, args []any, dest ...any) error {
	return d.DB.QueryRowContext(ctx, q, args...).Scan(dest...)
}

// rows calls fn with each row q selects, to scan.
func (d *db) rows(q string, args []any, fn func(*sql.Rows) error) error {
	return d.read(nil, func(on querier) error { return scanRows(on, q, args, fn) })
}

func scanRows(on querier, q string, args []any, fn func(*sql.Rows) error) error {
	return scanRowsCtx(ctx, on, q, args, fn)
}

func scanRowsCtx(ctx context.Context, on querier, q string, args []any, fn func(*sql.Rows) error) error {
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
// committed meanwhile. Writes through s from other goroutines while it runs join it; their
// reads see its writes. One Batch at a time; for work that must run beside others, each with
// a batch of its own, see BatchScope. The write lock is taken by its first write and held
// until a Checkpoint or its end, not for the whole batch.
func (s *Store) Batch(fn func() error) error {
	d := s.db
	d.batchMu.Lock()
	defer d.batchMu.Unlock()
	b := newBatch()
	d.ambient.Store(b)
	defer d.ambient.CompareAndSwap(b, nil)
	return s.finish(b, fn())
}

// BatchScope runs fn with a view of the store whose writes make a batch of their own: it
// commits or rolls back with fn's result alone, whatever else is writing to the store, in
// this process or another, and a Checkpoint of the view commits only its writes. Goroutines
// fn starts that write through the view join its batch. Batches open at once take SQLite's
// write lock in turn, first come first served, each holding it from its first write until its
// next commit, so a batch that commits at intervals lets the others in between. Writes
// through s itself, not the view, are not in any of them (but a Batch's, if one is open).
// Called on a view, fn joins the view's batch.
func (s *Store) BatchScope(fn func(reassemble.Store) error) error {
	if b := s.db.own; b != nil && !b.done.Load() {
		return fn(s)
	}
	root := s
	if s.parent != nil {
		root = s.parent
	}
	b := newBatch()
	v := &Store{core: s.core, db: &db{base: s.db.base, own: b}, parent: root}
	return s.finish(b, fn(v))
}

// finish ends b, committing it if err is nil, and moves the files it deleted to trash.
func (s *Store) finish(b *batch, err error) error {
	d := s.db
	// Held through the commit: a statement outside the batch would wait for the
	// connection, which the commit would wait for.
	b.beginMu.Lock()
	b.stmtMu.Lock()
	tx := b.tx.Load()
	hs, n := b.wroteAll()
	if err != nil && n > 0 {
		d.rollbacks.Add(1) // before Uncommitted says no: a plan made of them is not kept
	}
	toSync, files := b.end()
	if broken := b.broken.Load(); err == nil && broken != nil {
		err = *broken
	}
	if err == nil {
		err = syncPaths(toSync)
	}
	if tx != nil {
		if err != nil {
			tx.Rollback()
			d.rollbacks.Add(1)
		} else {
			err = d.commit(tx, hs, n)
		}
		b.tx.Store(nil)
		d.wlock.Unlock()
	}
	if err == nil {
		s.addPurged(b.purged)
	}
	b.clean()
	d.writes.Add(1)
	d.dataWrites.Add(1)
	// Reads wait on stmtMu until the commit is done, so the ambient batch goes only now.
	d.ambient.CompareAndSwap(b, nil)
	b.stmtMu.Unlock()
	b.beginMu.Unlock()
	if err != nil || !files {
		return err
	}
	return s.settleFiles()
}

// Checkpoint commits the open batch's writes so far and frees the write lock until the
// batch writes again, so a long batch stopped keeps its work and other writers get in
// between: a recipe is written after its inputs, so what one commits is whole, and what the
// batch then never names is garbage for GC. Outside a batch, or with nothing written since
// the last, it does nothing. Through a view, it is the view's batch.
func (s *Store) Checkpoint() error {
	d := s.db
	b := d.cur()
	if b == nil {
		return nil
	}
	b.beginMu.Lock()
	defer b.beginMu.Unlock()
	b.stmtMu.Lock()
	defer b.stmtMu.Unlock()
	tx := b.tx.Load()
	if tx == nil {
		return nil
	}
	if broken := b.broken.Load(); broken != nil {
		return *broken
	}
	// The files of rows deleted wait for the batch's end, or settleInBackground: moving them
	// waits on a WAL checkpoint, which a transaction of the batch's would hold up.
	b.pendingMu.Lock()
	toSync := b.toSync
	b.toSync = nil
	b.pendingMu.Unlock()
	if err := syncPaths(toSync); err != nil {
		b.pendingMu.Lock() // not committed: the batch's end still owes them
		b.toSync = append(toSync, b.toSync...)
		b.pendingMu.Unlock()
		return err
	}
	hs, n := b.wroteAll()
	err := d.commit(tx, hs, n)
	b.tx.Store(nil)
	d.wlock.Unlock()
	b.clean() // committed, or, failed, rolled back: either way rd's view is the store's
	return err
}

// Wanted is sent to while the open batch's transaction holds up another writer of this process.
func (s *Store) Wanted() <-chan struct{} {
	if b := s.db.cur(); b != nil {
		return b.wanted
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

func (s *Store) AddSignature(h reassemble.Hash, sig, anchors []byte, bands []uint64) error {
	if err := s.exec(`INSERT INTO signatures VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET sig = excluded.sig`, h[:], sig); err != nil {
		return err
	}
	q, args := `DELETE FROM sig_anchors WHERE id = ?`, []any{h[:]}
	if anchors != nil {
		q, args = `INSERT INTO sig_anchors VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET anchors = excluded.anchors`, append(args, anchors)
	}
	if err := s.exec(q, args...); err != nil {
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
	return s.blobColumn(`SELECT sig FROM signatures WHERE id = ?`, h)
}

func (s *Store) SignatureAnchors(h reassemble.Hash) ([]byte, error) {
	return s.blobColumn(`SELECT anchors FROM sig_anchors WHERE id = ?`, h)
}

func (s *Store) blobColumn(q string, h reassemble.Hash) ([]byte, error) {
	var b []byte
	err := s.db.row(q, []any{h[:]}, &b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return b, err
}

// Signed reads lengths, which SQLite has from a row's header: no value is loaded.
func (s *Store) Signed(fn func(h reassemble.Hash, size int, anchored bool) error) error {
	type row struct {
		h        reassemble.Hash
		size     int
		anchored bool
	}
	var rows []row // read first: fn may write
	err := s.db.rows(`SELECT s.id, length(s.sig), a.id IS NOT NULL FROM signatures s LEFT JOIN sig_anchors a ON a.id = s.id`, nil, func(r *sql.Rows) error {
		var b []byte
		var x row
		err := r.Scan(&b, &x.size, &x.anchored)
		if err == nil {
			x.h, err = hashOf(b)
		}
		rows = append(rows, x)
		return err
	})
	if err != nil {
		return err
	}
	for _, r := range rows {
		if err := fn(r.h, r.size, r.anchored); err != nil {
			return err
		}
	}
	return nil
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

func (s *Store) AddAnchors(h reassemble.Hash, keys []uint64, scale int) error {
	if err := s.exec(`DELETE FROM anchor_keys WHERE id = ?`, h[:]); err != nil || len(keys) == 0 {
		return err
	}
	ks := make([]int64, len(keys))
	for i, k := range keys {
		ks[i] = int64(k)
	}
	j, err := json.Marshal(ks)
	if err != nil {
		return err
	}
	// WHERE true: an upsert's SELECT would otherwise parse ON as a join's.
	return s.exec(`INSERT INTO anchor_keys SELECT value, ?, ? FROM json_each(?) WHERE true ON CONFLICT DO NOTHING`, h[:], scale, string(j))
}

// AnchorHolders takes the keys as one JSON array: a large object's run past SQLite's limit
// on parameters. A key's holders are counted only to common+1: zeros' are thousands.
func (s *Store) AnchorHolders(keys []uint64, scale, common, limit int) ([]reassemble.Hash, error) {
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
		k AS (SELECT key FROM q WHERE (SELECT count(*) FROM (SELECT 1 FROM anchor_keys a WHERE a.key = q.key LIMIT ?)) <= ?)
		SELECT a.id FROM anchor_keys a JOIN k ON a.key = k.key GROUP BY a.id ORDER BY SUM(max(a.scale, ?)) DESC, a.id LIMIT ?`,
		string(j), common+1, common, scale, limit)
}

func (s *Store) AddHead(head reassemble.Hash, size int64, h reassemble.Hash) error {
	return s.exec(`INSERT INTO heads VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, head[:], size, h[:])
}

func (s *Store) Heads(head reassemble.Hash, size int64) ([]reassemble.Hash, error) {
	return s.hashes(`SELECT id FROM heads WHERE head = ? AND size = ?`, head[:], size)
}

// tried is a newline-separated, sorted set: one row per opaque object, not per analyzer.
func (s *Store) Tried(h reassemble.Hash, kind string) ([]string, error) {
	tried, err := s.triedRow(h, kind)
	if err != nil || !tried.Valid {
		return nil, err
	}
	return strings.Split(tried.String, "\n"), nil
}

// triedRow is NULL if there is no row.
func (s *Store) triedRow(h reassemble.Hash, kind string) (tried sql.NullString, err error) {
	err = s.db.row(`SELECT tried FROM analyzed WHERE id = ? AND kind = ?`, []any{h[:], kind}, &tried)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return tried, err
}

// AllTried reads the rows in ranges of IDs, several at once: they are far apart on disk, and one
// read of an index not in memory waits for each page in turn. It estimates how many there are,
// counting them being as long a read, from the IDs of one first byte in 256, then from the ranges
// read.
func (s *Store) AllTried(ctx context.Context, total func(int64), fn func(h reassemble.Hash, kind string, tried []string) error) error {
	var sample int64
	if err := s.db.read(nil, func(on querier) error {
		return on.QueryRowContext(ctx, `SELECT count(*) FROM analyzed WHERE id < x'01'`).Scan(&sample)
	}); err != nil {
		return err
	}
	total(sample * 256)
	var mu sync.Mutex
	var ranges, inRanges int64 // read whole, and their rows
	return eachRange(ctx, func(ctx context.Context, lo, hi []byte) error {
		var n int64
		err := s.db.read(nil, func(on querier) error {
			return scanRowsCtx(ctx, on, `SELECT id, kind, tried FROM analyzed WHERE id >= ? AND id < ?`, []any{lo, hi}, func(rows *sql.Rows) error {
				var id []byte
				var kind, joined string
				if err := rows.Scan(&id, &kind, &joined); err != nil {
					return err
				}
				h, err := hashOf(id)
				if err != nil {
					return err
				}
				tried := strings.Split(joined, "\n")
				n++
				mu.Lock()
				defer mu.Unlock()
				return fn(h, kind, tried)
			})
		})
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		ranges, inRanges = ranges+1, inRanges+n
		total(inRanges * idRanges / ranges)
		return nil
	})
}

func (s *Store) AddTried(h reassemble.Hash, kind string, keys []string) error {
	var old sql.NullString // most often there is no row: read only once one is in the way
	for {
		tried := slices.Clone(keys)
		if old.Valid {
			tried = append(tried, strings.Split(old.String, "\n")...)
		}
		slices.Sort(tried)
		// Unless another writer changed it since the read: then again.
		n, err := s.execCount(`INSERT INTO analyzed VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET tried = excluded.tried WHERE tried = ?`,
			h[:], kind, strings.Join(slices.Compact(tried), "\n"), old)
		if err != nil || n > 0 {
			return err
		}
		if old, err = s.triedRow(h, kind); err != nil {
			return err
		}
	}
}

func (s *Store) RewriteTried(key func(kind, key string) string) (int64, error) {
	type row struct {
		id             []byte
		kind, old, new string
	}
	var rewritten int64
	for {
		var rows []row
		err := s.db.rows(`SELECT id, kind, tried FROM analyzed`, nil, func(rs *sql.Rows) error {
			var r row
			if err := rs.Scan(&r.id, &r.kind, &r.old); err != nil {
				return err
			}
			tried := strings.Split(r.old, "\n")
			for i, k := range tried {
				tried[i] = key(r.kind, k)
			}
			slices.Sort(tried)
			if r.new = strings.Join(slices.Compact(tried), "\n"); r.new != r.old {
				rows = append(rows, r)
			}
			return nil
		})
		if err != nil {
			return rewritten, err
		}
		missed := false // a row another writer changed since the read
		for _, r := range rows {
			n, err := s.execCount(`UPDATE analyzed SET tried = ? WHERE id = ? AND kind = ? AND tried = ?`, r.new, r.id, r.kind, r.old)
			if err != nil {
				return rewritten, err
			}
			rewritten += n
			missed = missed || n == 0
		}
		if !missed {
			return rewritten, nil
		}
	}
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

// HasNote is whether v is among Note(ns).
func (s *Store) HasNote(ns, v string) (has bool, err error) {
	err = s.db.row(`SELECT EXISTS (SELECT 1 FROM notes WHERE ns = ? AND val = ?)`, []any{ns, v}, &has)
	return has, err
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
	return s.exec(insertView, v.Of[:], v.ID[:], v.Name, v.By)
}

const (
	insertView = `INSERT INTO views VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`
	viewsOfObj = `SELECT of, id, name, by FROM views WHERE of = ?`
)

func (s *Store) ReplaceViews(of reassemble.Hash, analyzer string, vs []reassemble.View) error {
	// Most often there is nothing to change, which needs no write lock.
	old, err := s.Views(of)
	if err != nil {
		return err
	}
	stale := func(v reassemble.View) bool { return v.ByAny(analyzer) && !slices.Contains(vs, v) }
	if !slices.ContainsFunc(old, stale) && !slices.ContainsFunc(vs, func(v reassemble.View) bool { return !slices.Contains(old, v) }) {
		return nil
	}
	return s.db.writeAll(nil, func(on querier, _ *batch) (int64, error) {
		old, err := scanViews(func(fn func(*sql.Rows) error) error { return scanRows(on, viewsOfObj, []any{of[:]}, fn) })
		if err != nil {
			return 0, err
		}
		for _, v := range old {
			if !stale(v) {
				continue
			}
			if _, err := on.ExecContext(ctx, `DELETE FROM views WHERE of = ? AND id = ? AND name = ? AND by = ?`, v.Of[:], v.ID[:], v.Name, v.By); err != nil {
				return 0, err
			}
		}
		for _, v := range vs {
			if _, err := on.ExecContext(ctx, insertView, v.Of[:], v.ID[:], v.Name, v.By); err != nil {
				return 0, err
			}
		}
		return 0, nil
	})
}

func (s *Store) Views(h reassemble.Hash) ([]reassemble.View, error) {
	return s.views(viewsOfObj, h[:])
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
	return scanViews(func(fn func(*sql.Rows) error) error { return s.db.rows(q, args, fn) })
}

// scanViews are the views in the rows each calls its argument with.
func scanViews(each func(func(*sql.Rows) error) error) ([]reassemble.View, error) {
	var out []reassemble.View
	err := each(func(rows *sql.Rows) error {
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

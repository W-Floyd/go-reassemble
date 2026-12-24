package pagecache

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"unsafe"

	"modernc.org/libc"
	_ "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/W-Floyd/go-reassemble/internal/sqliteuri"
)

// inUse is SQLite's cache as it stood before any test started SQLite.
var inUse sqlite3.Tsqlite3_pcache_methods2

func TestMain(m *testing.M) {
	tls := libc.NewTLS()
	mem := libc.Xcalloc(tls, 1, 256)
	sqlite3.Xsqlite3_config(tls, sqlite3.SQLITE_CONFIG_GETPCACHE2, libc.VaList(mem+248, mem))
	inUse = *at[sqlite3.Tsqlite3_pcache_methods2](mem)
	os.Exit(m.Run())
}

// TestOwnGroup checks SQLite makes its caches with create, and that each has a group of its
// own, without a mutex, leaving the one all share as it was.
func TestOwnGroup(t *testing.T) {
	if inUse.FxCreate != funcPointer(create) || inUse.FxDestroy != funcPointer(destroy) {
		t.Error("SQLite does not make its caches here")
	}
	db, err := sql.Open("sqlite", ":memory:") // starts SQLite, whose shared group then has its mutex
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	tls := libc.NewTLS()
	defer tls.Close()
	mem := libc.Xcalloc(tls, 1, 256)
	defer libc.Xfree(tls, mem)
	if rc := sqlite3.Xsqlite3_config(tls, sqlite3.SQLITE_CONFIG_PCACHE2, libc.VaList(mem, mem)); rc != sqlite3.SQLITE_MISUSE {
		t.Fatalf("SQLite has not started: %d", rc)
	}
	if install() {
		t.Error("installed after SQLite started")
	}

	native := func(purgeable int32) uintptr { return callCreate(tls, 4096, 200, purgeable) }
	shared := at[sqlite3.TPCache1](native(1)).FpGroup
	for _, purgeable := range []int32{0, 1} {
		before := *at[sqlite3.TPGroup](shared)
		a, b := create(tls, 4096, 200, purgeable), create(tls, 4096, 200, purgeable)
		ga, gb := at[sqlite3.TPCache1](a).FpGroup, at[sqlite3.TPCache1](b).FpGroup
		if ga == shared || gb == shared || ga == gb {
			t.Errorf("purgeable %d: groups %x and %x, shared %x", purgeable, ga, gb, shared)
		}
		if g := at[sqlite3.TPGroup](ga); g.Fmutex != 0 || g.FnMinPage != uint32(10*purgeable) {
			t.Errorf("purgeable %d: mutex %x, at least %d pages", purgeable, g.Fmutex, g.FnMinPage)
		}
		// Counted elsewhere, its pages would never be seen to be too many.
		if c := at[sqlite3.TPCache1](a); purgeable != 0 && c.FpnPurgeable != ga+unsafe.Offsetof(sqlite3.TPGroup{}.FnPurgeable) {
			t.Errorf("pages are counted at %x, group %x", c.FpnPurgeable, ga)
		}
		destroy(tls, a)
		destroy(tls, b)
		if after := *at[sqlite3.TPGroup](shared); after != before {
			t.Errorf("purgeable %d: shared group %+v, was %+v", purgeable, after, before)
		}
	}
}

// TestDatabases runs what a cache is asked to do: spill, evict, shrink, truncate and close,
// with readers beside a writer.
func TestDatabases(t *testing.T) {
	const rows = 3000
	for _, c := range []struct{ name, dsn string }{
		{"wal", "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=cache_size(20)"},
		{"rollback", "?_pragma=busy_timeout(10000)&_pragma=cache_size(20)"},
		{"shared cache", "?cache=shared&_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=read_uncommitted(1)&_pragma=cache_size(20)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			db, err := sql.Open("sqlite", sqliteuri.File(filepath.Join(t.TempDir(), "t.db"))+c.dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			exec := func(q string) {
				t.Helper()
				if _, err := db.Exec(q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			exec(`CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB, n INTEGER)`)
			exec(fmt.Sprintf(`WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM i WHERE x < %d) INSERT INTO t SELECT x, zeroblob(900), 0 FROM i`, rows))
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					for range 10 {
						var n, size int
						if err := db.QueryRow(`SELECT count(*), sum(length(body)) FROM t`).Scan(&n, &size); err != nil || n != rows || size != rows*900 {
							t.Errorf("%d rows of %d bytes, %v", n, size, err)
							return
						}
					}
				})
			}
			for range 5 {
				exec(`UPDATE t SET n = n + 1`)
			}
			wg.Wait()
			exec(`DELETE FROM t WHERE id > 1000`)
			exec(`VACUUM`)
			exec(`PRAGMA shrink_memory`)
			exec(`PRAGMA cache_size = 500`)
			var ok string
			var n, sum int
			if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&ok); err != nil || ok != "ok" {
				t.Errorf("integrity %q, %v", ok, err)
			}
			if err := db.QueryRow(`SELECT count(*), sum(n) FROM t`).Scan(&n, &sum); err != nil || n != 1000 || sum != 5000 {
				t.Errorf("%d rows, sum %d, %v", n, sum, err)
			}
		})
	}
}

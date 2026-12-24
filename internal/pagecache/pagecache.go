// Package pagecache gives each SQLite connection a page cache with no lock. modernc builds
// SQLite with SQLITE_ENABLE_MEMORY_MANAGEMENT, which keeps every connection's pages in one
// group under one mutex, taken for every page read: readers beside each other then ran no
// faster than one. The cache is still SQLite's own, with a group for each, as a build without
// that option has.
//
// It applies to the process, from init. It does nothing if SQLite has already started, and a
// later sqlite.RegisterPageCache replaces it.
package pagecache

import (
	"unsafe"

	"modernc.org/libc"
	sqlite3 "modernc.org/sqlite/lib"
)

// builtin is SQLite's own cache.
var builtin sqlite3.Tsqlite3_pcache_methods2

func init() { install() }

// install reports whether SQLite took it.
func install() bool {
	tls := libc.NewTLS()
	defer tls.Close()
	// Off the Go heap: SQLite handles addresses as integers.
	size := unsafe.Sizeof(builtin)
	mem := libc.Xcalloc(tls, 1, libc.Tsize_t(size+8))
	if mem == 0 {
		return false
	}
	defer libc.Xfree(tls, mem)
	if sqlite3.Xsqlite3_config(tls, sqlite3.SQLITE_CONFIG_GETPCACHE2, libc.VaList(mem+size, mem)) != sqlite3.SQLITE_OK {
		return false
	}
	m := at[sqlite3.Tsqlite3_pcache_methods2](mem)
	builtin = *m
	m.FxCreate, m.FxDestroy = funcPointer(create), funcPointer(destroy)
	return sqlite3.Xsqlite3_config(tls, sqlite3.SQLITE_CONFIG_PCACHE2, libc.VaList(mem+size, mem)) == sqlite3.SQLITE_OK
}

// create moves the cache SQLite's own makes, still empty, out of the group all share into one
// of its own. That has no mutex: a connection, or a shared cache's own lock, already keeps its
// calls apart.
func create(tls *libc.TLS, szPage, szExtra, purgeable int32) uintptr {
	p := callCreate(tls, szPage, szExtra, purgeable)
	if p == 0 {
		return 0
	}
	group := sqlite3.Xsqlite3_malloc(tls, int32(unsafe.Sizeof(sqlite3.TPGroup{})))
	if group == 0 {
		return p
	}
	c, g := at[sqlite3.TPCache1](p), at[sqlite3.TPGroup](group)
	*g = sqlite3.TPGroup{}
	lru := group + unsafe.Offsetof(g.Flru)
	g.Flru.FisAnchor, g.Flru.FpLruNext, g.Flru.FpLruPrev = 1, lru, lru
	if purgeable != 0 {
		all := at[sqlite3.TPGroup](c.FpGroup)
		sqlite3.Xsqlite3_mutex_enter(tls, all.Fmutex)
		all.FnMinPage -= c.FnMin
		all.FmxPinned += c.FnMin
		sqlite3.Xsqlite3_mutex_leave(tls, all.Fmutex)
		g.FnMinPage = c.FnMin
		c.FpnPurgeable = group + unsafe.Offsetof(g.FnPurgeable)
	}
	c.FpGroup = group
	return p
}

func destroy(tls *libc.TLS, p uintptr) {
	group := at[sqlite3.TPCache1](p).FpGroup
	own := at[sqlite3.TPGroup](group).Fmutex == 0 // unless there was no memory for one
	(*(*func(*libc.TLS, uintptr))(unsafe.Pointer(&struct{ uintptr }{builtin.FxDestroy})))(tls, p)
	if own {
		sqlite3.Xsqlite3_free(tls, group)
	}
}

func callCreate(tls *libc.TLS, szPage, szExtra, purgeable int32) uintptr {
	return (*(*func(*libc.TLS, int32, int32, int32) uintptr)(unsafe.Pointer(&struct{ uintptr }{builtin.FxCreate})))(tls, szPage, szExtra, purgeable)
}

// at is C memory as a T.
func at[T any](p uintptr) *T { return *(**T)(unsafe.Pointer(&p)) }

// funcPointer is a declared function as SQLite's Go code calls one.
func funcPointer[T any](f T) uintptr { return *(*uintptr)(unsafe.Pointer(&struct{ f T }{f})) }

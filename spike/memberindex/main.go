// Spike: how big is a persisted search index of containers' members, and how fast does it
// answer? See README.md. Usage: memberindex STORE OUT.db [QUERY...]; STORE is opened
// read-only, OUT.db is created.
package main

import (
	"database/sql"
	"log"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

func main() {
	st, err := fsstore.OpenReadOnly(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	db, err := sql.Open("sqlite", os.Args[2]+"?_pragma=journal_mode(off)&_pragma=synchronous(off)")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	must := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			log.Fatalf("%s: %v", q, err)
		}
	}
	// One row a container's member: written once per container however many refs reach it.
	must(`CREATE TABLE members (rowid INTEGER PRIMARY KEY, container BLOB NOT NULL, path TEXT NOT NULL, member BLOB NOT NULL, UNIQUE (container, path, member))`)

	start := time.Now()
	tx, _ := db.Begin()
	ins, _ := tx.Prepare(`INSERT OR IGNORE INTO members (container, path, member) VALUES (?, ?, ?)`)
	var recipes, withEntries, entries int
	var pathBytes int64
	err = st.AllRecipes(func(r *reassemble.Recipe) error {
		recipes++
		if r.Meta == nil || len(r.Meta.Entries) == 0 {
			return nil
		}
		withEntries++
		for _, e := range r.Meta.Entries {
			in := r.Inputs[e.Input]
			if in.Ref == nil {
				continue
			}
			entries++
			pathBytes += int64(len(e.Path))
			if _, err := ins.Exec(r.Target.ID[:], e.Path, in.Ref.ID[:]); err != nil {
				return err
			}
		}
		if recipes%20000 == 0 {
			log.Printf("%d recipes, %d entries, %s", recipes, entries, time.Since(start).Round(time.Second))
		}
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		log.Fatal(err)
	}
	read := time.Since(start)
	size := func() int64 {
		var pages, ps int64
		db.QueryRow(`PRAGMA page_count`).Scan(&pages)
		db.QueryRow(`PRAGMA page_size`).Scan(&ps)
		return pages * ps
	}
	var rows int64
	db.QueryRow(`SELECT count(*) FROM members`).Scan(&rows)
	log.Printf("recipes %d (%d with entries), entries %d, rows %d, path bytes %.1f MB; table %.1f MB, %s", recipes, withEntries, entries, rows, float64(pathBytes)/1e6, float64(size())/1e6, read.Round(time.Second))

	t := time.Now()
	must(`CREATE INDEX members_member ON members (member)`)
	log.Printf("+ index on member: %.1f MB, %s", float64(size())/1e6, time.Since(t).Round(time.Second))
	t = time.Now()
	must(`CREATE VIRTUAL TABLE member_paths USING fts5(path, content='members', content_rowid='rowid', tokenize='trigram')`)
	must(`INSERT INTO member_paths (member_paths) VALUES ('rebuild')`)
	log.Printf("+ trigram index: %.1f MB, %s", float64(size())/1e6, time.Since(t).Round(time.Second))

	for _, q := range os.Args[3:] {
		t := time.Now()
		var n int
		// A substring of 3 or more characters is a trigram match; LIKE uses the index too.
		err := db.QueryRow(`SELECT count(*) FROM (SELECT rowid FROM member_paths WHERE path LIKE ? LIMIT 5000)`, "%"+q+"%").Scan(&n)
		took := time.Since(t)
		t = time.Now()
		var refs int
		var first string
		if n > 0 {
			refs, first = reaching(db, st, q)
		}
		log.Printf("query %q: %d hits (cap 5000) in %s, err %v; first hit reached by %d refs, e.g. %q, in %s", q, n, took.Round(time.Microsecond), err, refs, first, time.Since(t).Round(time.Microsecond))
	}
}

// reaching walks up from the first hit for q to the refs that reach it: containers by
// members_member, then refs by their index.
func reaching(db *sql.DB, st *fsstore.Store, q string) (int, string) {
	var member []byte
	db.QueryRow(`SELECT m.member FROM member_paths p JOIN members m ON m.rowid = p.rowid WHERE p.path LIKE ? LIMIT 1`, "%"+q+"%").Scan(&member)
	seen := map[string]bool{}
	frontier := [][]byte{member}
	var names []string
	for len(frontier) > 0 && len(names) < 1000 {
		var next [][]byte
		for _, id := range frontier {
			var h reassemble.Hash
			copy(h[:], id)
			if rs, err := st.RefsOf(h); err == nil {
				names = append(names, rs...)
			}
			rows, err := db.Query(`SELECT DISTINCT container FROM members WHERE member = ?`, id)
			if err != nil {
				continue
			}
			for rows.Next() {
				var c []byte
				rows.Scan(&c)
				if !seen[string(c)] {
					seen[string(c)] = true
					next = append(next, c)
				}
			}
			rows.Close()
		}
		frontier = next
	}
	first := ""
	if len(names) > 0 {
		first = names[0]
		if i := strings.LastIndex(first, "/"); i > 40 {
			first = "…" + first[i-40:]
		}
	}
	return len(names), first
}

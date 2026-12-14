// Command sqlreplay is a spike: it rebuilds a SQLite database from its rows with
// modernc.org/sqlite (create the schema, insert every row in rowid order in one transaction,
// optionally VACUUM INTO), copies the source's four write-dependent header fields, and
// reports how many bytes differ from the source and how long each step took.
//
//	sqlreplay -src SRC.db -out OUT.db [-vacuum] [-secure-delete=true]
//
// UFI map databases (single table, auto_vacuum=incremental, secure_delete) rebuild byte-exact
// this way: those written by one bulk insert without -vacuum, VACUUMed ones with it.
package main

import (
	"bytes"
	"database/sql"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

func main() {
	src := flag.String("src", "", "source database (read only)")
	out := flag.String("out", "", "rebuilt database")
	vacuum := flag.Bool("vacuum", false, "VACUUM INTO after the inserts, as a vacuumed source was")
	secure := flag.Bool("secure-delete", true, "PRAGMA secure_delete (zeroes the space cells leave)")
	flag.Parse()

	s, err := sql.Open("sqlite", "file:"+*src+"?mode=ro")
	check(err)
	var pageSize, autoVacuum int
	check(s.QueryRow("pragma page_size").Scan(&pageSize))
	check(s.QueryRow("pragma auto_vacuum").Scan(&autoVacuum))
	var table, schema string
	check(s.QueryRow("select name, sql from sqlite_master where type='table'").Scan(&table, &schema))
	var ncol int
	check(s.QueryRow("select count(*) from pragma_table_info(?)", table).Scan(&ncol))

	t0 := time.Now()
	stage := *out
	if *vacuum {
		stage = *out + ".stage"
	}
	os.Remove(stage)
	os.Remove(*out)
	d, err := sql.Open("sqlite", "file:"+stage)
	check(err)
	d.SetMaxOpenConns(1)
	for _, q := range []string{
		fmt.Sprintf("pragma page_size=%d", pageSize),
		fmt.Sprintf("pragma auto_vacuum=%d", autoVacuum),
		fmt.Sprintf("pragma secure_delete=%v", *secure),
		"pragma journal_mode=off", "pragma synchronous=off",
		schema,
	} {
		_, err := d.Exec(q)
		check(err)
	}
	rows, err := s.Query("select * from " + table + " order by rowid")
	check(err)
	tx, err := d.Begin()
	check(err)
	ins, err := tx.Prepare("insert into " + table + " values(" + strings.TrimSuffix(strings.Repeat("?,", ncol), ",") + ")")
	check(err)
	vals := make([]any, ncol)
	ptrs := make([]any, ncol)
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	n := 0
	for rows.Next() {
		check(rows.Scan(ptrs...))
		_, err := ins.Exec(vals...)
		check(err)
		n++
	}
	check(rows.Err())
	check(tx.Commit())
	tIns := time.Since(t0)
	if *vacuum {
		_, err := d.Exec("vacuum into ?", *out)
		check(err)
	}
	check(d.Close())
	os.Remove(*out + ".stage")
	tAll := time.Since(t0)

	a, err := os.ReadFile(*src)
	check(err)
	b, err := os.ReadFile(*out)
	check(err)
	// change counter, version-valid-for, SQLite version number: they record how and by which
	// library the file was written, not its content.
	for _, o := range []int{24, 92, 96} {
		copy(b[o:o+4], a[o:o+4])
	}
	diff := 0
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			diff++
		}
	}
	fmt.Printf("%s: %d rows, insert %.2fs, total %.2fs, size %d vs %d, %d bytes differ, identical=%v\n",
		*src, n, tIns.Seconds(), tAll.Seconds(), len(b), len(a), diff, bytes.Equal(a, b))
	check(os.WriteFile(*out, b, 0o644))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

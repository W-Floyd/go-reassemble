package builtin

import (
	"bytes"
	"compress/zlib"
	"crypto/md5"
	"database/sql"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"

	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/sqliteblob"
)

// The fixture database's pages: the format's smallest, with reserved bytes, so a page's
// usable size is not its size.
const (
	sqlPage     = 512
	sqlReserved = 8
	sqlUsable   = sqlPage - sqlReserved
)

// sqlRow is a row of the fixture table t(k INTEGER, note TEXT, sum BLOB, data BLOB): data
// is a uint32le size and plain compressed by zlib at level (made at 6, kept whole at
// another), sum md5 of data unless badSum.
type sqlRow struct {
	note   string
	plain  []byte // nil: data is NULL
	level  int
	badSum bool
}

func (r sqlRow) data() []byte {
	if r.plain == nil {
		return nil
	}
	s, err := izlib.Deflate(nil, r.plain, izlib.Params{Level: r.level, WindowBits: 15, MemLevel: 8})
	if err != nil {
		panic(err)
	}
	return append(binary.LittleEndian.AppendUint32(nil, uint32(len(r.plain))), s...)
}

func (r sqlRow) made() bool { return r.plain != nil && r.level == 6 && !r.badSum }

// sqlVarint is SQLite's varint, for values under 2^56.
func sqlVarint(v uint64) []byte {
	b := []byte{byte(v & 0x7f)}
	for v >>= 7; v > 0; v >>= 7 {
		b = append(b, byte(v&0x7f)|0x80)
	}
	slices.Reverse(b)
	return b
}

type sqlVal struct {
	typ uint64
	b   []byte
}

func sqlInt(v int8) sqlVal    { return sqlVal{1, []byte{byte(v)}} }
func sqlText(s string) sqlVal { return sqlVal{13 + 2*uint64(len(s)), []byte(s)} }
func sqlBlob(b []byte) sqlVal {
	if b == nil {
		return sqlVal{}
	}
	return sqlVal{12 + 2*uint64(len(b)), b}
}

// sqlRecord encodes a record, returning each value's offset in it.
func sqlRecord(vals ...sqlVal) ([]byte, []int) {
	var types []byte
	for _, v := range vals {
		types = append(types, sqlVarint(v.typ)...)
	}
	h := len(types) + 1
	if len(sqlVarint(uint64(h))) > 1 {
		h = len(types) + len(sqlVarint(uint64(len(types)+2)))
	}
	rec := append(sqlVarint(uint64(h)), types...)
	offs := make([]int, len(vals))
	for i, v := range vals {
		offs[i] = len(rec)
		rec = append(rec, v.b...)
	}
	return rec, offs
}

// sqlLocal is how much of a table leaf cell's payload stays in its page.
func sqlLocal(p int) int {
	x := sqlUsable - 35
	m := (sqlUsable-12)*32/255 - 23
	if p <= x {
		return p
	}
	if k := m + (p-m)%(sqlUsable-4); k <= x {
		return k
	}
	return m
}

// sqlDB is a database being laid out: its pages, and the runs of each the op makes.
type sqlDB struct {
	pages map[int][]byte
	cuts  map[int][][2]int // page: (offset, length), ascending
	stale uint64
}

func (d *sqlDB) page() []byte {
	d.stale++
	return rnd(70+d.stale, sqlPage) // stale bytes wherever nothing is written
}

// btreePage lays out cells from the end of the usable area in content order, a freeblock
// of fb bytes (if any) after the first, and their pointers in key order. h is where the
// b-tree header starts: 100 on page 1.
func btreePage(b []byte, h int, typ byte, right uint32, cells [][]byte, content []int, fb int) []int {
	pos := sqlUsable
	at := make([]int, len(cells))
	first := 0
	for k, i := range content {
		if k == 1 && fb > 0 {
			pos -= fb
			binary.BigEndian.PutUint16(b[pos:], 0)
			binary.BigEndian.PutUint16(b[pos+2:], uint16(fb))
			first = pos
		}
		pos -= len(cells[i])
		copy(b[pos:], cells[i])
		at[i] = pos
	}
	if len(cells) == 0 {
		pos = sqlUsable
	}
	hdr := 8
	b[h] = typ
	binary.BigEndian.PutUint16(b[h+1:], uint16(first))
	binary.BigEndian.PutUint16(b[h+3:], uint16(len(cells)))
	binary.BigEndian.PutUint16(b[h+5:], uint16(pos))
	b[h+7] = 0
	if typ == 0x05 {
		binary.BigEndian.PutUint32(b[h+8:], right)
		hdr = 12
	}
	for i, a := range at {
		binary.BigEndian.PutUint16(b[h+hdr+2*i:], uint16(a))
	}
	return at
}

// makeSQLite lays out a database as the file format describes, independently of
// ops/sqliteblob: page 1 the schema, page 2 table t's root over leaves, one a page from 3,
// then table plain's empty root, a freelist trunk, and the overflow pages, each chain's
// backwards. Unwritten bytes are stale. It returns the file, blobs and skeleton as
// sqliteblob@1 takes them, and the cells kept whole.
func makeSQLite(leaves [][]sqlRow) (file, blobs, skeleton []byte, raw [][2]uint32) {
	d := &sqlDB{pages: map[int][]byte{}, cuts: map[int][][2]int{}}
	nl := len(leaves)
	plainRoot, trunk := 3+nl, 4+nl
	next := trunk + 1 // overflow pages from here
	walked := []int{2}
	rowid := 0
	var maxKeys []int
	for li, rows := range leaves {
		pg := 3 + li
		b := d.page()
		var cells [][]byte
		type made struct {
			pay   []byte
			l     int
			ovfl  []int
			spans [][2]int // payload ranges made
		}
		ms := make([]made, len(rows))
		for i, r := range rows {
			rowid++
			data := r.data()
			sum := md5.Sum(data)
			if r.badSum {
				sum = md5.Sum([]byte("not the data"))
			}
			sumVal := sqlBlob(sum[:])
			if r.plain == nil {
				sumVal = sqlVal{}
			}
			pay, offs := sqlRecord(sqlInt(int8(rowid)), sqlText(r.note), sumVal, sqlBlob(data))
			l := sqlLocal(len(pay))
			m := made{pay: pay, l: l}
			if r.made() {
				m.spans = [][2]int{{offs[2], offs[2] + md5.Size}, {offs[3] + 4, offs[3] + len(data)}}
				raw = raw[:len(raw):len(raw)]
			} else if r.plain != nil {
				raw = append(raw, [2]uint32{uint32(pg), uint32(i)})
			}
			cell := append(sqlVarint(uint64(len(pay))), sqlVarint(uint64(rowid))...)
			cell = append(cell, pay[:l]...)
			if n := (len(pay) - l + sqlUsable - 5) / (sqlUsable - 4); n > 0 {
				for k := range n {
					m.ovfl = append(m.ovfl, next+n-1-k)
				}
				next += n
				cell = binary.BigEndian.AppendUint32(cell, uint32(m.ovfl[0]))
			}
			cells = append(cells, cell)
			ms[i] = m
		}
		maxKeys = append(maxKeys, rowid)
		content := make([]int, len(cells)) // a rotation of key order
		for i := range content {
			content[i] = (i + li) % len(cells)
		}
		fb := 0
		if li == 1 {
			fb = 12
		}
		at := btreePage(b, 0, 0x0d, 0, cells, content, fb)
		d.pages[pg] = b
		walked = append(walked, pg)
		for i, m := range ms {
			head := at[i] + len(cells[i]) - m.l
			if len(m.ovfl) > 0 {
				head -= 4
			}
			for _, s := range m.spans {
				if lo, hi := s[0], min(s[1], m.l); lo < hi {
					d.cuts[pg] = append(d.cuts[pg], [2]int{head + lo, hi - lo})
				}
			}
			for k, q := range m.ovfl {
				ob := d.page()
				s, e := m.l+k*(sqlUsable-4), min(len(m.pay), m.l+(k+1)*(sqlUsable-4))
				nxt := 0
				if k+1 < len(m.ovfl) {
					nxt = m.ovfl[k+1]
				}
				binary.BigEndian.PutUint32(ob, uint32(nxt))
				copy(ob[4:], m.pay[s:e])
				for _, sp := range m.spans {
					if lo, hi := max(sp[0], s), min(sp[1], e); lo < hi {
						d.cuts[q] = append(d.cuts[q], [2]int{4 + lo - s, hi - lo})
					}
				}
				d.pages[q] = ob
				if m.spans != nil {
					walked = append(walked, q)
				}
			}
			if m.spans != nil {
				blobs = append(blobs, rows[i].plain...)
			}
		}
		for pg := range d.cuts {
			slices.SortFunc(d.cuts[pg], func(a, b [2]int) int { return a[0] - b[0] })
		}
	}
	// t's root: each leaf but the last under its greatest key, the last on the right.
	root := d.page()
	var cells [][]byte
	var content []int
	for i := range nl - 1 {
		cells = append(cells, append(binary.BigEndian.AppendUint32(nil, uint32(3+i)), sqlVarint(uint64(maxKeys[i]))...))
		content = append(content, nl-2-i)
	}
	btreePage(root, 0, 0x05, uint32(3+nl-1), cells, content, 0)
	d.pages[2] = root
	pr := d.page()
	btreePage(pr, 0, 0x0d, 0, nil, nil, 0)
	d.pages[plainRoot] = pr
	tr := d.page()
	binary.BigEndian.PutUint64(tr, 0) // no next trunk, no leaves
	d.pages[trunk] = tr
	// Page 1: the header, then the schema's leaf.
	n := next - 1
	p1 := d.page()
	h := p1[:100]
	clear(h)
	copy(h, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(h[16:], sqlPage)
	h[18], h[19], h[20], h[21], h[22], h[23] = 1, 1, sqlReserved, 64, 32, 32
	for o, v := range map[int]uint32{24: 1, 28: uint32(n), 32: uint32(trunk), 36: 1, 40: 1, 44: 4, 56: 1, 92: 1, 96: 3045000} {
		binary.BigEndian.PutUint32(h[o:], v)
	}
	schema := func(name string, root int, ddl string) []byte {
		rec, _ := sqlRecord(sqlText("table"), sqlText(name), sqlText(name), sqlInt(int8(root)), sqlText(ddl))
		return append(append(sqlVarint(uint64(len(rec))), sqlVarint(uint64(root))...), rec...)
	}
	btreePage(p1, 100, 0x0d, 0, [][]byte{
		schema("t", 2, "CREATE TABLE t(k INTEGER, note TEXT, sum BLOB, data BLOB)"),
		schema("plain", plainRoot, "CREATE TABLE plain(x)"),
	}, []int{0, 1}, 0)
	d.pages[1] = p1
	isWalked := map[int]bool{}
	for _, pg := range walked {
		isWalked[pg] = true
		at := 0
		for _, c := range d.cuts[pg] {
			skeleton = append(skeleton, d.pages[pg][at:c[0]]...)
			at = c[0] + c[1]
		}
		skeleton = append(skeleton, d.pages[pg][at:]...)
	}
	for pg := 1; pg <= n; pg++ {
		file = append(file, d.pages[pg]...)
		if !isWalked[pg] {
			skeleton = append(skeleton, d.pages[pg]...)
		}
	}
	return file, blobs, skeleton, raw
}

// straddle is the row of note whose data, rnd(seed) of the least length from n, puts the
// first bytes of its size prefix at the end of the cell's local payload and the rest in
// its first overflow page.
func straddle(note string, seed uint64, n int) sqlRow {
	for ; ; n++ {
		r := sqlRow{note: note, plain: rnd(seed, n), level: 6}
		data := r.data()
		sum := md5.Sum(data)
		pay, offs := sqlRecord(sqlInt(1), sqlText(note), sqlBlob(sum[:]), sqlBlob(data))
		if l := sqlLocal(len(pay)); l > offs[3] && l < offs[3]+4 {
			return r
		}
	}
}

// sqliteFixture is the fixture database: three leaves; overflow chains that hold the md5
// and size prefix, that split the prefix, of four pages; cells kept whole, one of them
// overflowing; a NULL; a freeblock.
func sqliteFixture() (file, blobs, skeleton []byte, raw [][2]uint32) {
	return makeSQLite([][]sqlRow{
		{
			{note: "a", plain: text(60, 200), level: 6},
			{note: string(bytes.Repeat([]byte("long note "), 30)), plain: rnd(61, 1200), level: 6},
			{note: "level 1", plain: text(62, 300), level: 1},
		},
		{
			{note: "null"},
			straddle("split prefix", 63, 900),
			{note: "b", plain: text(64, 50), level: 6},
		},
		{
			{note: "bad sum", plain: rnd(65, 1000), level: 6, badSum: true},
			{note: "c", plain: rnd(66, 1700), level: 6},
			{note: "", plain: text(67, 5), level: 6},
		},
	})
}

var sqliteParams = sqliteblob.Params{Params: izlib.Default, PageSize: sqlPage, Reserved: sqlReserved, Tables: []sqliteblob.Table{{Root: 2, Blob: 3, MD5: 2}}}

// TestSQLiteFixture checks the fixture database is one SQLite reads: intact, with the rows
// it was given.
func TestSQLiteFixture(t *testing.T) {
	file, _, _, raw := sqliteFixture()
	if len(raw) != 2 {
		t.Errorf("%d cells kept whole, want 2", len(raw))
	}
	path := filepath.Join(t.TempDir(), "fixture.db")
	if err := os.WriteFile(path, file, 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var check string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity_check: %q, %v", check, err)
	}
	var rows, sized int
	if err := db.QueryRow("SELECT count(*), sum(length(data) > 4) FROM t").Scan(&rows, &sized); err != nil || rows != 9 || sized != 8 {
		t.Errorf("%d rows, %d with data, want 9 and 8: %v", rows, sized, err)
	}
	var data []byte
	if err := db.QueryRow("SELECT data FROM t WHERE k = 8").Scan(&data); err != nil || !bytes.Equal(data, sqlRow{plain: rnd(66, 1700), level: 6}.data()) {
		t.Errorf("row 8's data, over four overflow pages, reads otherwise: %v", err)
	}
}

// sqliteDB is a database SQLite wrote, of 1 KiB pages: rows of tiles whose data enc makes
// of plain text up to a few pages long, then some deleted and some rewritten in place,
// which leaves freeblocks, stale bytes and free pages.
func sqliteDB(t *testing.T, enc func([]byte) []byte) []byte {
	path := filepath.Join(t.TempDir(), "tiles.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("PRAGMA page_size = 1024")
	exec("CREATE TABLE tiles(x INT, y INT, sum BLOB, data BLOB, updated TEXT, PRIMARY KEY(x, y))")
	row := func(i, seed int) (any, any) {
		data := enc(text(uint64(seed), 10+seed*37%5000))
		sum := md5.Sum(data)
		return sum[:], data
	}
	for i := range 300 {
		sum, data := row(i, i)
		exec("INSERT INTO tiles VALUES (?, ?, ?, ?, '2512151')", i%17, i, sum, data)
	}
	for i := 0; i < 300; i += 7 {
		exec("DELETE FROM tiles WHERE y = ?", i)
	}
	for i := 1; i < 300; i += 5 {
		sum, data := row(i, i+1000)
		exec("UPDATE tiles SET sum = ?, data = ?, updated = '2605151' WHERE y = ?", sum, data, i)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sizedZlib is data as map databases store it: a uint32le size, then plain compressed by
// zlib at level 6 (internal/zlib) or by Go's compress/zlib, which zlib does not reproduce.
func sizedZlib(goZlib bool) func([]byte) []byte {
	return func(plain []byte) []byte {
		out := binary.LittleEndian.AppendUint32(nil, uint32(len(plain)))
		if goZlib {
			var b bytes.Buffer
			w := zlib.NewWriter(&b)
			w.Write(plain)
			w.Close()
			return append(out, b.Bytes()...)
		}
		s, err := izlib.Deflate(out, plain, izlib.Default)
		if err != nil {
			panic(err)
		}
		return s
	}
}

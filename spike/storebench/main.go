// Command storebench is a spike: it writes a store-shaped workload (blobs, recipes, MD5,
// SHA-1 and path index entries) into one of several layouts, and reports ingest time, disk
// use, lookup latency and the time to walk every recipe.
//
//	storebench -layout files-bbolt|sqlite-index|sqlite-small -n 1000000 -dir DIR
package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io/fs"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
	_ "modernc.org/sqlite"
)

var (
	layout    = flag.String("layout", "files-bbolt", "files-bbolt, sqlite-index, sqlite-small, or none (generate and hash only)")
	n         = flag.Int("n", 1_000_000, "objects")
	dir       = flag.String("dir", "", "where to write the store")
	threshold = flag.Int("small", 64<<10, "sqlite-small: blobs under this many bytes go in the database")
	batch     = flag.Int("batch", 1000, "objects per transaction (one ingest call)")
	driver    = flag.String("driver", "sqlite", "database/sql driver (modernc; mattn's cgo sqlite3 measured the same)")
	lookups   = flag.Int("lookups", 20_000, "random lookups to time")
	syncMode  = flag.String("sync", "FULL", "sqlite synchronous pragma")
	cacheMiB  = flag.Int("cache", 0, "sqlite page cache in MiB (0: default)")
	ckpt      = flag.Int("checkpoint", 1000, "sqlite wal_autocheckpoint in pages")

	tFiles, tInsert, tCommit time.Duration
)

// object i is deterministic: its size is log-normal (median 2 KB, sigma 1.5, capped at
// 16 MB) and its bytes are ChaCha8 from seed i, so every layout stores the same data.
type object struct {
	data   []byte
	sha256 [32]byte
	sha1   [20]byte
	md5    [16]byte
	path   string
	recipe []byte
}

func gen(i int, buf []byte) object {
	var seed [32]byte
	binary.LittleEndian.PutUint64(seed[:], uint64(i))
	r := rand.New(rand.NewChaCha8(seed))
	size := int(math.Min(16<<20, math.Exp(math.Log(2048)+1.5*r.NormFloat64())))
	data := buf[:size]
	rand.NewChaCha8(seed).Read(data)
	o := object{data: data, sha256: sha256.Sum256(data), sha1: sha1.Sum(data), md5: md5.Sum(data)}
	o.path = fmt.Sprintf("fw/%d/dir%d/file%d", i%50, i%5000, i)
	// A recipe as stored: about 400 bytes once compressed.
	o.recipe = fmt.Appendf(nil, `{"inputs":[{"sha256":"%x","size":%d}],"op":"splice@1","params":{"segments":[[0,0,%d]]},"target":{"sha256":"%x","size":%d}}`, o.sha256, size, size, o.sha256, size)
	for len(o.recipe) < 400 {
		o.recipe = append(o.recipe, ' ')
	}
	return o
}

type store interface {
	begin() error
	put(o *object) error
	commit() error
	// lookup finds the object with this MD5 and reads its blob and its recipes.
	lookup(md5 [16]byte) (int, error)
	walkRecipes() (int, int64, error)
	close() error
}

func main() {
	flag.Parse()
	if *dir == "" && *layout != "none" {
		fmt.Fprintln(os.Stderr, "-dir is required")
		os.Exit(2)
	}
	var s store
	var err error
	switch *layout {
	case "files-bbolt":
		s, err = openFilesBbolt(*dir)
	case "sqlite-index":
		s, err = openSQLite(*dir, -1)
	case "sqlite-small":
		s, err = openSQLite(*dir, *threshold)
	case "none":
		s = noneStore{}
	default:
		err = fmt.Errorf("unknown layout %q", *layout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	buf := make([]byte, 16<<20)
	md5s := make([][16]byte, *n)
	var logical int64
	start := time.Now()
	for i := 0; i < *n; i++ {
		if i%*batch == 0 {
			if i > 0 {
				must(s.commit())
			}
			must(s.begin())
		}
		o := gen(i, buf)
		logical += int64(len(o.data))
		md5s[i] = o.md5
		must(s.put(&o))
	}
	must(s.commit())
	ingest := time.Since(start)

	rng := rand.New(rand.NewPCG(1, 2))
	lat := make([]time.Duration, *lookups)
	for k := range lat {
		t := time.Now()
		_, err := s.lookup(md5s[rng.IntN(*n)])
		must(err)
		lat[k] = time.Since(t)
	}
	slices.Sort(lat)
	t := time.Now()
	count, rbytes, err := s.walkRecipes()
	must(err)
	walk := time.Since(t)
	must(s.close())

	files, disk := usage(*dir)
	fmt.Printf("%-13s n=%d logical=%.2fGB ingest=%s (%.0f obj/s) disk=%.2fGB (x%.2f) files=%d lookup p50=%s p99=%s walk=%d recipes %.0fMB in %s\n",
		label(), *n, float64(logical)/1e9, ingest.Round(time.Millisecond), float64(*n)/ingest.Seconds(),
		float64(disk)/1e9, float64(disk)/float64(logical), files,
		lat[len(lat)/2].Round(time.Microsecond), lat[len(lat)*99/100].Round(time.Microsecond),
		count, float64(rbytes)/1e6, walk.Round(time.Millisecond))
	fmt.Printf("  files=%s inserts=%s commits=%s\n", tFiles.Round(time.Millisecond), tInsert.Round(time.Millisecond), tCommit.Round(time.Millisecond))
}

func label() string {
	switch *layout {
	case "sqlite-small":
		return fmt.Sprintf("sqlite<%dK/%s/%s/cache%dM/ckpt%d/batch%d", *threshold>>10, *driver, *syncMode, *cacheMiB, *ckpt, *batch)
	case "sqlite-index":
		return "sqlite-index/" + *driver
	}
	return *layout
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// usage is the space the files under dir take on disk (blocks, not lengths) and their count.
func usage(dir string) (int, int64) {
	if dir == "" {
		return 0, 0
	}
	var files int
	var blocks int64
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files++
		fi, err := d.Info()
		if err == nil {
			blocks += diskBlocks(fi)
		}
		return nil
	})
	return files, blocks
}

type noneStore struct{}

func (noneStore) begin() error                     { return nil }
func (noneStore) put(*object) error                { return nil }
func (noneStore) commit() error                    { return nil }
func (noneStore) lookup([16]byte) (int, error)     { return 0, nil }
func (noneStore) walkRecipes() (int, int64, error) { return 0, 0, nil }
func (noneStore) close() error                     { return nil }

// filesBbolt is today's fsstore: a file per blob and per recipe, the index in bbolt.
type filesBbolt struct {
	dir string
	db  *bolt.DB
	tx  *bolt.Tx
	seq uint64
}

func shard(root string, h []byte) string {
	x := hex.EncodeToString(h)
	return filepath.Join(root, x[:2], x)
}

func openFilesBbolt(dir string) (*filesBbolt, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	db, err := bolt.Open(filepath.Join(dir, "index.db"), 0o644, nil)
	if err != nil {
		return nil, err
	}
	db.NoSync = true
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range []string{"md5", "sha1", "path"} {
			if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
				return err
			}
		}
		return nil
	})
	return &filesBbolt{dir: dir, db: db}, err
}

func (s *filesBbolt) begin() (err error) { s.tx, err = s.db.Begin(true); return }
func (s *filesBbolt) commit() error      { return s.tx.Commit() }

func writeFile(p string, b []byte) error {
	if err := os.WriteFile(p, b, 0o644); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}

func (s *filesBbolt) put(o *object) error {
	if err := writeFile(shard(filepath.Join(s.dir, "blobs"), o.sha256[:]), o.data); err != nil {
		return err
	}
	rdir := shard(filepath.Join(s.dir, "recipes"), o.sha256[:])
	id := sha256.Sum256(o.recipe)
	if err := writeFile(filepath.Join(rdir, hex.EncodeToString(id[:])+".json.zst"), o.recipe); err != nil {
		return err
	}
	s.seq++
	if err := s.tx.Bucket([]byte("md5")).Put(o.md5[:], o.sha256[:]); err != nil {
		return err
	}
	if err := s.tx.Bucket([]byte("sha1")).Put(o.sha1[:], o.sha256[:]); err != nil {
		return err
	}
	return s.tx.Bucket([]byte("path")).Put([]byte(o.path), o.sha256[:])
}

func (s *filesBbolt) lookup(md5 [16]byte) (int, error) {
	var h []byte
	s.db.View(func(tx *bolt.Tx) error {
		h = slices.Clone(tx.Bucket([]byte("md5")).Get(md5[:]))
		return nil
	})
	b, err := os.ReadFile(shard(filepath.Join(s.dir, "blobs"), h))
	if err != nil {
		return 0, err
	}
	ents, err := os.ReadDir(shard(filepath.Join(s.dir, "recipes"), h))
	for _, e := range ents {
		r, err := os.ReadFile(filepath.Join(shard(filepath.Join(s.dir, "recipes"), h), e.Name()))
		if err != nil {
			return 0, err
		}
		_ = r
	}
	return len(b), err
}

func (s *filesBbolt) walkRecipes() (int, int64, error) {
	var count int
	var total int64
	err := filepath.WalkDir(filepath.Join(s.dir, "recipes"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		count++
		total += int64(len(b))
		return err
	})
	return count, total, err
}

func (s *filesBbolt) close() error { s.db.Sync(); return s.db.Close() }

// sqliteStore keeps recipes and the index in SQLite, and blobs under small in it too
// (small < 0: no blobs in the database).
type sqliteStore struct {
	dir   string
	db    *sql.DB
	tx    *sql.Tx
	small int
	seq   int64
	stmts map[string]*sql.Stmt
}

func openSQLite(dir string, small int) (*sqliteStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open(*driver, filepath.Join(dir, "store.db"))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`PRAGMA journal_mode=WAL`,
		`PRAGMA synchronous=` + *syncMode,
		fmt.Sprintf(`PRAGMA cache_size=%d`, -max(*cacheMiB<<10, 2000)),
		fmt.Sprintf(`PRAGMA wal_autocheckpoint=%d`, *ckpt),
		`CREATE TABLE IF NOT EXISTS blobs (sha256 BLOB PRIMARY KEY, data BLOB NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS recipes (target BLOB NOT NULL, id BLOB NOT NULL, body BLOB NOT NULL, PRIMARY KEY (target, id)) WITHOUT ROWID`,
		`CREATE TABLE IF NOT EXISTS md5 (digest BLOB NOT NULL, sha256 BLOB NOT NULL, PRIMARY KEY (digest, sha256)) WITHOUT ROWID`,
		`CREATE TABLE IF NOT EXISTS sha1 (digest BLOB NOT NULL, sha256 BLOB NOT NULL, PRIMARY KEY (digest, sha256)) WITHOUT ROWID`,
		`CREATE TABLE IF NOT EXISTS paths (key TEXT NOT NULL, seq INTEGER NOT NULL, sha256 BLOB NOT NULL, PRIMARY KEY (key, seq)) WITHOUT ROWID`,
	} {
		if _, err := db.Exec(q); err != nil {
			return nil, fmt.Errorf("%s: %w", q, err)
		}
	}
	return &sqliteStore{dir: dir, db: db, small: small}, nil
}

func (s *sqliteStore) begin() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	s.tx = tx
	s.stmts = map[string]*sql.Stmt{}
	return nil
}

func (s *sqliteStore) exec(q string, args ...any) error {
	st, ok := s.stmts[q]
	if !ok {
		var err error
		if st, err = s.tx.Prepare(q); err != nil {
			return err
		}
		s.stmts[q] = st
	}
	_, err := st.Exec(args...)
	return err
}

func (s *sqliteStore) commit() error {
	for _, st := range s.stmts {
		st.Close()
	}
	t := time.Now()
	defer func() { tCommit += time.Since(t) }()
	return s.tx.Commit()
}

func (s *sqliteStore) put(o *object) error {
	t := time.Now()
	defer func() { tInsert += time.Since(t) }()
	if len(o.data) < s.small {
		if err := s.exec(`INSERT OR IGNORE INTO blobs VALUES (?, ?)`, o.sha256[:], o.data); err != nil {
			return err
		}
	} else {
		tf := time.Now()
		err := writeFile(shard(filepath.Join(s.dir, "blobs"), o.sha256[:]), o.data)
		tFiles += time.Since(tf)
		tInsert -= time.Since(tf)
		if err != nil {
			return err
		}
	}
	id := sha256.Sum256(o.recipe)
	s.seq++
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT OR IGNORE INTO recipes VALUES (?, ?, ?)`, []any{o.sha256[:], id[:], o.recipe}},
		{`INSERT OR IGNORE INTO md5 VALUES (?, ?)`, []any{o.md5[:], o.sha256[:]}},
		{`INSERT OR IGNORE INTO sha1 VALUES (?, ?)`, []any{o.sha1[:], o.sha256[:]}},
		{`INSERT INTO paths VALUES (?, ?, ?)`, []any{o.path, s.seq, o.sha256[:]}},
	} {
		if err := s.exec(q.sql, q.args...); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqliteStore) lookup(md5 [16]byte) (int, error) {
	var h []byte
	if err := s.db.QueryRow(`SELECT sha256 FROM md5 WHERE digest = ?`, md5[:]).Scan(&h); err != nil {
		return 0, err
	}
	var data []byte
	err := s.db.QueryRow(`SELECT data FROM blobs WHERE sha256 = ?`, h).Scan(&data)
	if err == sql.ErrNoRows {
		data, err = os.ReadFile(shard(filepath.Join(s.dir, "blobs"), h))
	}
	if err != nil {
		return 0, err
	}
	rows, err := s.db.Query(`SELECT body FROM recipes WHERE target = ?`, h)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var b []byte
		rows.Scan(&b)
	}
	rows.Close()
	return len(data), nil
}

func (s *sqliteStore) walkRecipes() (int, int64, error) {
	rows, err := s.db.Query(`SELECT body FROM recipes`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	var count int
	var total int64
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return 0, 0, err
		}
		count++
		total += int64(len(b))
	}
	return count, total, rows.Err()
}

func (s *sqliteStore) close() error {
	if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return err
	}
	return s.db.Close()
}

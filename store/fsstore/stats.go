package fsstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"os"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// synCTE is the synthetic objects, those noted (as hex) in ?1 and not in ?2, as a set probed
// in memory: a note lookup per object took 3 times as long.
const synCTE = `syn(id) AS MATERIALIZED (SELECT unhex(val) FROM notes WHERE ns = ?1 EXCEPT SELECT unhex(val) FROM notes WHERE ns = ?2)`

// storedCol is a blob row's bytes on disk, NULL for a file whose size is not recorded. Only
// a file's reads stored: past data in the row, it costs reading all of a small blob's.
const storedCol = `CASE WHEN data IS NOT NULL THEN length(data) ELSE stored END`

// sizesSchema holds blobs' sizes and which are files, apart from the rows: a scan of those
// reads through every small blob's data. Plain columns only: an expression in an index does
// not make it covering.
const sizesSchema = `
CREATE INDEX IF NOT EXISTS blobs_files ON blobs (id, zstd, stored) WHERE data IS NULL;
CREATE INDEX IF NOT EXISTS blobs_sizes ON blobs (id, size, zstd, stored);
`

// indexSizes gives a store from before sizesSchema its indexes. The rows are read first, so
// that the write lock is held only to index what the page cache then has.
func (s *Store) indexSizes() error {
	var n sql.NullInt64
	if err := s.db.row(`SELECT count(*) FROM sqlite_master WHERE name IN ('blobs_files', 'blobs_sizes')`, nil, &n); err != nil || n.Int64 == 2 || s.db.ro {
		return err
	}
	if err := s.db.row(`SELECT sum(stored) FROM blobs`, nil, &n); err != nil {
		return err
	}
	return s.db.exec(sizesSchema)
}

// sized reports whether blobs_sizes is there and has every blob's bytes on disk.
func (s *Store) sized(ctx context.Context) (ok bool, err error) {
	err = s.db.read(nil, func(on querier) error {
		return on.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'blobs_sizes') AND (SELECT unknown FROM totals) = 0`).Scan(&ok)
	})
	return ok, err
}

// sizesFrom are the bytes on disk to select of blobs, and blobs to select them from.
func (s *Store) sizesFrom(ctx context.Context) (stored, from string, err error) {
	if ok, err := s.sized(ctx); err != nil || !ok {
		return storedCol, `blobs`, err
	}
	return `stored`, `blobs INDEXED BY blobs_sizes`, nil
}

// idRanges is how many ranges of IDs eachRange makes.
const idRanges = 64

// statReaders is how many reads a count makes at once, leaving connections for other work.
var statReaders = max(1, readConns/2)

// eachRange calls fn, several at once, with ranges [lo, hi) that take in every ID between
// them: an index not in memory is read a page at a time, most of the time spent waiting.
func eachRange(ctx context.Context, fn func(ctx context.Context, lo, hi []byte) error) error {
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(statReaders)
	for i := range idRanges {
		const step = 256 / idRanges
		lo, hi := []byte{byte(i * step)}, []byte{byte((i + 1) * step)}
		if i == idRanges-1 {
			hi = bytes.Repeat([]byte{0xff}, len(reassemble.Hash{})+1)
		}
		g.Go(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return fn(ctx, lo, hi)
		})
	}
	return g.Wait()
}

// CountStats counts in passes of each table, not a query an object: on a store of millions
// of objects, the queries' round trips were most of Stats' time.
func (s *Store) CountStats(ctx context.Context, q reassemble.StatsQuery) (reassemble.StatsCounts, error) {
	var c reassemble.StatsCounts
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return s.countSizes(ctx, q, &c) })
	g.Go(func() error { return s.countObjects(ctx, q, &c) })
	g.Go(func() error { return s.countUnpacked(ctx, q, &c) })
	err := g.Wait()
	return c, err
}

// countSizes counts the blobs, their bytes, and those synthetic.
func (s *Store) countSizes(ctx context.Context, q reassemble.StatsQuery, c *reassemble.StatsCounts) error {
	stored, from, err := s.sizesFrom(ctx)
	if err != nil {
		return err
	}
	syn := []any{q.Synthetic, q.Real}
	if err := s.db.read(nil, func(on querier) error {
		return on.QueryRowContext(ctx, `
WITH `+synCTE+`, b AS (SELECT size, `+stored+` AS stored, id IN syn AS syn FROM `+from+`)
SELECT count(*), coalesce(sum(size), 0), coalesce(sum(stored), 0), coalesce(sum(syn), 0), coalesce(sum(CASE WHEN syn THEN stored END), 0) FROM b`, syn...).Scan(
			&c.Blobs, &c.BlobBytes, &c.Stored, &c.SyntheticBlobs, &c.SyntheticStored)
	}); err != nil {
		return err
	}
	if t, err := s.Totals(); err != nil || t.Unknown == 0 {
		return err
	}
	// A store from before stored sizes were kept: stat their files.
	return s.storedOf(ctx, `WITH `+synCTE+` SELECT id, zstd, NULL, id IN syn FROM blobs WHERE data IS NULL AND stored IS NULL`, syn, func(_ reassemble.Hash, n int64, isSyn bool) error {
		c.Stored += n
		if isSyn {
			c.SyntheticStored += n
		}
		return nil
	})
}

// countObjects counts the objects, those synthetic, and the rest with no alias.
func (s *Store) countObjects(ctx context.Context, q reassemble.StatsQuery, c *reassemble.StatsCounts) error {
	var mu sync.Mutex
	return eachRange(ctx, func(ctx context.Context, lo, hi []byte) error {
		var objects, synthetic, bare int
		if err := s.db.read(nil, func(on querier) error {
			return on.QueryRowContext(ctx, `
WITH syn(id) AS MATERIALIZED (SELECT unhex(val) FROM notes WHERE ns = ?1 AND val >= lower(hex(?3)) AND val < ?5 EXCEPT SELECT unhex(val) FROM notes WHERE ns = ?2 AND val >= lower(hex(?3)) AND val < ?5),
objs(id) AS (SELECT id FROM blobs WHERE id >= ?3 AND id < ?4 UNION SELECT target FROM recipes WHERE target >= ?3 AND target < ?4),
flagged AS (SELECT id, id IN syn AS syn FROM objs)
SELECT count(*), coalesce(sum(syn), 0), coalesce(sum(NOT syn AND NOT EXISTS (SELECT 1 FROM aliases a WHERE a.id = flagged.id)), 0) FROM flagged`,
				q.Synthetic, q.Real, lo, hi, hex.EncodeToString(hi)).Scan(&objects, &synthetic, &bare)
		}); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		c.Objects += objects
		c.Synthetic += synthetic
		c.NoAliases += bare
		return nil
	})
}

// countUnpacked counts the blobs at a path that packing has yet to try. Paths have no index by
// object, so they are read last, once, against the few blobs left.
func (s *Store) countUnpacked(ctx context.Context, q reassemble.StatsQuery, c *reassemble.StatsCounts) error {
	_, from, err := s.sizesFrom(ctx)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	untried := map[reassemble.Hash]bool{}
	if err := eachRange(ctx, func(ctx context.Context, lo, hi []byte) error {
		return s.db.read(nil, func(on querier) error {
			return scanRowsCtx(ctx, on, `
SELECT b.id FROM (SELECT id, size FROM `+from+` WHERE id >= ?1 AND id < ?2) b
WHERE b.size > 0 AND b.size >= ?3 AND b.size <= ?4
AND NOT EXISTS (SELECT 1 FROM recipes r WHERE r.target = b.id)
AND NOT EXISTS (SELECT 1 FROM analyzed t WHERE t.id = b.id AND t.kind = ?5)`,
				[]any{lo, hi, q.MinSize, q.MaxSize, q.TriedKind}, func(rows *sql.Rows) error {
					h, err := scanHash(rows)
					mu.Lock()
					defer mu.Unlock()
					untried[h] = true
					return err
				})
		})
	}); err != nil || len(untried) == 0 {
		return err
	}
	return s.db.read(nil, func(on querier) error {
		return scanRowsCtx(ctx, on, `SELECT id FROM paths`, nil, func(rows *sql.Rows) error {
			h, err := scanHash(rows)
			if untried[h] {
				delete(untried, h) // counted once, whatever its paths
				c.Unpacked++
			}
			return err
		})
	})
}

func scanHash(rows *sql.Rows) (reassemble.Hash, error) {
	var b []byte
	if err := rows.Scan(&b); err != nil {
		return reassemble.Hash{}, err
	}
	return hashOf(b)
}

// StoredSizesOf is StoredSizes for hs only, those that are blobs.
func (s *Store) StoredSizesOf(ctx context.Context, hs []reassemble.Hash, fn func(reassemble.Hash, int64) error) error {
	const chunk = 500
	stored, from, err := s.sizesFrom(ctx)
	if err != nil {
		return err
	}
	for len(hs) > 0 {
		n := min(chunk, len(hs))
		args := make([]any, n)
		for i, h := range hs[:n] {
			args[i] = h[:]
		}
		hs = hs[n:]
		q := `SELECT id, zstd, ` + stored + `, 0 FROM ` + from + ` WHERE id IN (` + strings.Repeat("?,", n-1) + `?)`
		if err := s.storedOf(ctx, q, args, func(h reassemble.Hash, n int64, _ bool) error { return fn(h, n) }); err != nil {
			return err
		}
	}
	return nil
}

// storedOf calls fn with the rows q selects: id, zstd, stored (NULL: stat its file) and a
// flag passed on.
func (s *Store) storedOf(ctx context.Context, q string, args []any, fn func(reassemble.Hash, int64, bool) error) error {
	type row struct {
		h    reassemble.Hash
		zstd bool
		st   sql.NullInt64
		flag bool
	}
	var all []row // read first: a stat per row would hold the read open
	err := s.db.read(nil, func(on querier) error {
		return scanRowsCtx(ctx, on, q, args, func(rows *sql.Rows) error {
			var b []byte
			var r row
			err := rows.Scan(&b, &r.zstd, &r.st, &r.flag)
			if err == nil {
				r.h, err = hashOf(b)
			}
			all = append(all, r)
			return err
		})
	})
	if err != nil {
		return err
	}
	for _, r := range all {
		n := r.st.Int64
		if !r.st.Valid {
			if err := ctx.Err(); err != nil {
				return err
			}
			p := s.blobPath(r.h)
			if r.zstd {
				p += zstSuffix
			}
			fi, err := os.Stat(p)
			if err != nil {
				return err
			}
			n = fi.Size()
		}
		if err := fn(r.h, n, r.flag); err != nil {
			return err
		}
	}
	return nil
}

// EachBlob is Blobs streamed.
func (s *Store) EachBlob(ctx context.Context, fn func(reassemble.Hash, int64) error) error {
	return s.db.read(nil, func(on querier) error {
		return scanRowsCtx(ctx, on, `SELECT id, size FROM blobs`, nil, func(rows *sql.Rows) error {
			var b []byte
			var size int64
			if err := rows.Scan(&b, &size); err != nil {
				return err
			}
			h, err := hashOf(b)
			if err != nil {
				return err
			}
			return fn(h, size)
		})
	})
}

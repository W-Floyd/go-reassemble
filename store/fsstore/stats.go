package fsstore

import (
	"context"
	"database/sql"
	"os"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// synCTE is the synthetic objects, those noted (as hex) in ?1 and not in ?2, as a set probed
// in memory: a note lookup per object took 3 times as long.
const synCTE = `syn(id) AS MATERIALIZED (SELECT unhex(val) FROM notes WHERE ns = ?1 EXCEPT SELECT unhex(val) FROM notes WHERE ns = ?2)`

// storedCol is a blob row's bytes on disk, NULL for a file whose size is not recorded. Only
// a file's reads stored: past data in the row, it costs reading all of a small blob's.
const storedCol = `CASE WHEN data IS NOT NULL THEN length(data) ELSE stored END`

// CountStats counts in one pass of each table, not a query an object: on a store of millions
// of objects, the queries' round trips were most of Stats' time.
func (s *Store) CountStats(ctx context.Context, q reassemble.StatsQuery) (reassemble.StatsCounts, error) {
	var c reassemble.StatsCounts
	syn := []any{q.Synthetic, q.Real}
	row := func(q string, args []any, dest ...any) error {
		return s.db.read(nil, func(on querier) error { return on.QueryRowContext(ctx, q, args...).Scan(dest...) })
	}
	err := row(`
WITH `+synCTE+`, objs(id) AS (SELECT id FROM blobs UNION SELECT target FROM recipes),
flagged AS (SELECT id, id IN syn AS syn FROM objs)
SELECT count(*), coalesce(sum(syn), 0), coalesce(sum(NOT syn AND NOT EXISTS (SELECT 1 FROM aliases a WHERE a.id = flagged.id)), 0) FROM flagged`, syn, &c.Objects, &c.Synthetic, &c.NoAliases)
	if err != nil {
		return c, err
	}
	var unknown int
	err = row(`SELECT count(*), coalesce(sum(size), 0), coalesce(sum(`+storedCol+`), 0), coalesce(sum(CASE WHEN data IS NULL THEN stored IS NULL END), 0) FROM blobs`, nil,
		&c.Blobs, &c.BlobBytes, &c.Stored, &unknown)
	if err != nil {
		return c, err
	}
	err = row(`WITH `+synCTE+` SELECT count(*), coalesce(sum(`+storedCol+`), 0) FROM blobs WHERE id IN syn`, syn, &c.SyntheticBlobs, &c.SyntheticStored)
	if err != nil {
		return c, err
	}
	if unknown > 0 { // a store from before stored sizes were kept: stat their files
		err := s.storedOf(ctx, `WITH `+synCTE+` SELECT id, zstd, NULL, id IN syn FROM blobs WHERE data IS NULL AND stored IS NULL`, syn, func(_ reassemble.Hash, n int64, isSyn bool) error {
			c.Stored += n
			if isSyn {
				c.SyntheticStored += n
			}
			return nil
		})
		if err != nil {
			return c, err
		}
	}
	err = row(`
SELECT count(*) FROM blobs b
WHERE b.size > 0 AND b.size >= ? AND b.size <= ? AND b.id IN (SELECT id FROM paths)
AND NOT EXISTS (SELECT 1 FROM recipes r WHERE r.target = b.id)
AND NOT EXISTS (SELECT 1 FROM analyzed t WHERE t.id = b.id AND t.kind = ?)`,
		[]any{q.MinSize, q.MaxSize, q.TriedKind}, &c.Unpacked)
	return c, err
}

// StoredSizesOf is StoredSizes for hs only, those that are blobs.
func (s *Store) StoredSizesOf(ctx context.Context, hs []reassemble.Hash, fn func(reassemble.Hash, int64) error) error {
	const chunk = 500
	for len(hs) > 0 {
		n := min(chunk, len(hs))
		args := make([]any, n)
		for i, h := range hs[:n] {
			args[i] = h[:]
		}
		hs = hs[n:]
		q := `SELECT id, zstd, ` + storedCol + `, 0 FROM blobs WHERE id IN (` + strings.Repeat("?,", n-1) + `?)`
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

func (s *Store) RecipeCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.read(nil, func(on querier) error { return on.QueryRowContext(ctx, `SELECT count(*) FROM recipes`).Scan(&n) })
	return n, err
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

// EachRecipe streams the recipes, decoding each as it comes: AllRecipes holds them all
// decoded at once, gigabytes on a store of millions.
func (s *Store) EachRecipe(ctx context.Context, fn func(*reassemble.Recipe) error) error {
	return s.db.read(nil, func(on querier) error {
		return scanRowsCtx(ctx, on, `SELECT target, id, body FROM recipes`, nil, func(rows *sql.Rows) error {
			var target, id, z []byte
			if err := rows.Scan(&target, &id, &z); err != nil {
				return err
			}
			r, err := decodeRecipe(target, id, z)
			if err != nil {
				return err
			}
			return fn(r)
		})
	})
}

package fsstore

import (
	"context"
	"database/sql"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// Lacking finds in one query what Aliases found by a lookup an object: on a store whose
// objects all have their kinds, the lookups were the whole pass.
func (s *Store) Lacking(ctx context.Context, q reassemble.LackingQuery, fn func(reassemble.Hash, int64) error) error {
	if len(q.Kinds) == 0 {
		return nil
	}
	args := []any{q.Synthetic, q.Real}
	for _, k := range q.Kinds {
		args = append(args, string(k))
	}
	args = append(args, len(q.Kinds))
	return s.db.read(nil, func(on querier) error {
		return scanRowsCtx(ctx, on, `
WITH `+synCTE+`, objs(id) AS (SELECT id FROM blobs UNION SELECT target FROM recipes)
SELECT o.id, b.size FROM objs o LEFT JOIN blobs b ON b.id = o.id
WHERE o.id NOT IN syn
AND (SELECT count(DISTINCT kind) FROM aliases a WHERE a.id = o.id AND a.kind IN (`+placeholders(len(q.Kinds))+`)) < ?`, args, func(rows *sql.Rows) error {
			var id []byte
			var size sql.NullInt64
			if err := rows.Scan(&id, &size); err != nil {
				return err
			}
			h, err := hashOf(id)
			if err != nil {
				return err
			}
			if !size.Valid {
				size.Int64 = -1
			}
			return fn(h, size.Int64)
		})
	})
}

// Complete calls fn for each of hs that has every one of kinds.
func (s *Store) Complete(ctx context.Context, hs []reassemble.Hash, kinds []reassemble.DigestKind, fn func(reassemble.Hash) error) error {
	if len(kinds) == 0 {
		for _, h := range hs {
			if err := fn(h); err != nil {
				return err
			}
		}
		return nil
	}
	const chunk = 500
	for len(hs) > 0 {
		n := min(chunk, len(hs))
		args := make([]any, 0, n+len(kinds)+1)
		for _, h := range hs[:n] {
			args = append(args, h[:])
		}
		hs = hs[n:]
		for _, k := range kinds {
			args = append(args, string(k))
		}
		args = append(args, len(kinds))
		q := `SELECT id FROM aliases WHERE id IN (` + placeholders(n) + `) AND kind IN (` + placeholders(len(kinds)) + `)
GROUP BY id HAVING count(DISTINCT kind) = ?`
		err := s.db.read(nil, func(on querier) error {
			return scanRowsCtx(ctx, on, q, args, func(rows *sql.Rows) error {
				var id []byte
				if err := rows.Scan(&id); err != nil {
					return err
				}
				h, err := hashOf(id)
				if err != nil {
					return err
				}
				return fn(h)
			})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func placeholders(n int) string { return strings.Repeat("?,", n-1) + "?" }

package fsstore

import (
	"context"
	"database/sql"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// ListedAs leaves out containers whose rows are not up to date: one from before kinds were
// kept has none in them.
func (s *Store) ListedAs(h reassemble.Hash) ([]reassemble.Listed, error) {
	var out []reassemble.Listed
	err := s.db.rows(`SELECT min(m.container), m.path, m.kind, coalesce(l.analyzer, '') FROM members m JOIN listings l ON l.target = m.container
WHERE m.member = ? AND l.stale = 0 GROUP BY m.kind, l.analyzer`, []any{h[:]}, func(rows *sql.Rows) error {
		var c []byte
		var l reassemble.Listed
		err := rows.Scan(&c, &l.Path, &l.Kind, &l.Analyzer)
		if err == nil {
			l.Container, err = hashOf(c)
		}
		out = append(out, l)
		return err
	})
	return out, err
}

func (s *Store) SyntheticFiles(ctx context.Context, q reassemble.SyntheticQuery, fn func(reassemble.Hash) error) error {
	var found map[reassemble.Hash]bool
	err := s.db.read(nil, func(on querier) (err error) {
		found, err = filesAmong(ctx, on, synCTE, q.Synthetic, q.Real)
		return err
	})
	if err != nil {
		return err
	}
	for h := range found {
		if err := fn(h); err != nil {
			return err
		}
	}
	return nil
}

// filesAmong is those of the objects of cte, which makes syn, that are files all the same:
// a ref names them, or a container lists them as one.
func filesAmong(ctx context.Context, on querier, cte string, args ...any) (map[reassemble.Hash]bool, error) {
	found := map[reassemble.Hash]bool{}
	return found, scanRowsCtx(ctx, on, `WITH `+cte+`
SELECT id, '' FROM syn WHERE EXISTS (SELECT 1 FROM refs r WHERE r.id = syn.id)
UNION ALL SELECT DISTINCT syn.id, coalesce(l.analyzer, '') FROM syn CROSS JOIN members m ON m.member = syn.id JOIN listings l ON l.target = m.container
WHERE m.kind = '' AND l.stale = 0`, args, func(rows *sql.Rows) error {
		var b []byte
		var l reassemble.Listed
		if err := rows.Scan(&b, &l.Analyzer); err != nil {
			return err
		}
		h, err := hashOf(b)
		if err == nil && l.File() {
			found[h] = true
		}
		return err
	})
}

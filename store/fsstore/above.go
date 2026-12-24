package fsstore

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

const (
	// + keeps the order out of the plan: it would walk every ref by name.
	refsIn      = `SELECT id, name FROM refs WHERE id IN ` + idsIn + ` ORDER BY +name`
	membersOfIn = `SELECT m.container, m.path, m.member, m.size, m.kind, m.flags FROM members m CROSS JOIN listings l ON l.target = m.container
WHERE m.member IN ` + idsIn + ` AND l.stale = 0 ORDER BY +m.container, +m.path, +m.seq`
	// staleHolders are targets whose members rows may lack one of the IDs, or have it wrongly.
	staleHolders = `SELECT DISTINCT i.target FROM recipe_inputs i CROSS JOIN listings l ON l.target = i.target WHERE i.input IN ` + idsIn + ` AND l.stale <> 0`
	// smallParents leaves out recipes of more objects than one that decodes has (3 at most):
	// a container's can be of 100,000, and slow to decode.
	smallParents = `SELECT r.target, r.id, r.body FROM recipe_inputs i CROSS JOIN recipes r ON r.target = i.target AND r.id = i.recipe
WHERE i.input IN ` + idsIn + ` AND (SELECT count(*) FROM (SELECT 1 FROM recipe_inputs n WHERE n.target = i.target AND n.recipe = i.recipe LIMIT 9)) < 9`
)

func (s *Store) RefsOfAll(ctx context.Context, hs []reassemble.Hash) (map[reassemble.Hash][]string, error) {
	out := map[reassemble.Hash][]string{}
	err := s.db.read(nil, func(on querier) error {
		return scanRowsCtx(ctx, on, refsIn, []any{idList(hs)}, func(rows *sql.Rows) error {
			var b sql.RawBytes
			var name string
			if err := rows.Scan(&b, &name); err != nil {
				return err
			}
			h, err := hashOf(b)
			out[h] = append(out[h], name)
			return err
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) MembershipsOfAll(ctx context.Context, hs []reassemble.Hash) (map[reassemble.Hash][]reassemble.HeldMember, error) {
	out, ids, rowIDs := map[reassemble.Hash][]reassemble.HeldMember{}, []any{idList(hs)}, []any{idList(hs)}
	empty := s.id.Sum(nil)
	if slices.Contains(hs, empty) {
		rowIDs[0] = strings.TrimSuffix(idList(hs), "]") + `,""]` // an empty file's row has no member
	}
	err := s.db.snapshot(nil, func(on querier) error {
		if err := scanRowsCtx(ctx, on, membersOfIn, rowIDs, func(rows *sql.Rows) error {
			var c, id sql.RawBytes
			var m reassemble.HeldMember
			var flags int
			err := rows.Scan(&c, &m.Name, &id, &m.Size, &m.Kind, &flags)
			if err != nil {
				return err
			}
			if m.Empty = flags&flagEmpty != 0; m.Empty {
				m.File = empty
			} else if len(id) == 0 {
				return nil // an older build's, kept in the recipe
			}
			if m.Container, err = hashOf(c); err != nil {
				return err
			}
			h := empty
			if len(id) > 0 {
				h, err = hashOf(id)
				m.Member = h
			}
			out[h] = append(out[h], m)
			return err
		}); err != nil {
			return err
		}
		var stale []reassemble.Hash
		if err := scanRowsCtx(ctx, on, staleHolders, ids, func(rows *sql.Rows) error {
			var b sql.RawBytes
			if err := rows.Scan(&b); err != nil {
				return err
			}
			h, err := hashOf(b)
			stale = append(stale, h)
			return err
		}); err != nil || len(stale) == 0 {
			return err
		}
		want, late := make(map[reassemble.Hash]bool, len(hs)), map[reassemble.Hash]bool{}
		for _, h := range hs {
			want[h] = h != reassemble.Hash{} // that of what no object holds
		}
		if err := recipesOf(ctx, on, idList(stale), func(c reassemble.Hash, rs []*reassemble.Recipe) {
			l := reassemble.ListMembers(rs).Identify(s.id)
			if l == nil {
				return
			}
			for _, m := range l.Members {
				if want[m.Member] {
					late[m.Member] = true
					out[m.Member] = append(out[m.Member], reassemble.HeldMember{Container: c, ListedMember: m})
				}
			}
		}); err != nil {
			return err
		}
		for h := range late {
			slices.SortStableFunc(out[h], func(a, b reassemble.HeldMember) int {
				return cmp.Or(bytes.Compare(a.Container[:], b.Container[:]), cmp.Compare(a.Name, b.Name))
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) EncodingsOf(ctx context.Context, hs []reassemble.Hash) (map[reassemble.Hash][]reassemble.EncodedAs, error) {
	out, want := map[reassemble.Hash][]reassemble.EncodedAs{}, make(map[reassemble.Hash]bool, len(hs))
	for _, h := range hs {
		want[h] = true
	}
	err := s.db.snapshot(nil, func(on querier) error {
		var targets []reassemble.Hash
		if err := scanRowsCtx(ctx, on, smallParents, []any{idList(hs)}, func(rows *sql.Rows) error {
			var target, id, z []byte // the cache keeps z
			if err := rows.Scan(&target, &id, &z); err != nil {
				return err
			}
			r, err := decodeRecipe(target, id, z)
			if err != nil {
				return err
			}
			reassemble.Decodes([]*reassemble.Recipe{r}, func(to reassemble.Hash, _ reassemble.Layer) {
				if want[to] {
					targets = append(targets, r.Target.ID)
				}
			})
			return nil
		}); err != nil || len(targets) == 0 {
			return err
		}
		// Which of its recipes a target is decoded by takes them all.
		return recipesOf(ctx, on, idList(targets), func(t reassemble.Hash, rs []*reassemble.Recipe) {
			reassemble.Decodes(rs, func(to reassemble.Hash, l reassemble.Layer) {
				if want[to] {
					out[to] = append(out[to], reassemble.EncodedAs{ID: t, Layer: l})
				}
			})
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

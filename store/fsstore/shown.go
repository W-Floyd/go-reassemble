package fsstore

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"maps"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// eachID selects the IDs idList packs in its parameter, any number in one query, by a JSON
// list of as many zeros. substr returns each in the connection's own memory; unhex, of a list
// in hex, took the allocator's lock for each, which every connection shares: 8 readers then
// did half as much, and 16 less than 8.
const (
	eachID = `SELECT substr(?1, 32*key+1, 32) FROM json_each('[' || substr(replace(hex(zeroblob(length(?1)/32)), '00', ',0'), 2) || ']')`
	idsIn  = `(` + eachID + `)`
)

const (
	recipesIn     = `SELECT target, id, body FROM recipes WHERE target IN ` + idsIn + ` ORDER BY target, id`
	blobsIn       = `SELECT id, size FROM blobs WHERE id IN ` + idsIn
	damagedIn     = `SELECT id, zstd, stored FROM blobs WHERE data IS NULL AND id IN ` + idsIn
	listingsIn    = `SELECT target, size, analyzer, stale FROM listings WHERE target IN ` + idsIn
	aliasSettings = `SELECT value FROM settings WHERE key IN ('aliases', 'aliases-optional')`
	// storedIn looks in recipes only for what is no blob.
	storedIn = `WITH q(id) AS MATERIALIZED ` + idsIn + ` SELECT id FROM q WHERE EXISTS (SELECT 1 FROM blobs WHERE id = q.id) OR EXISTS (SELECT 1 FROM recipes WHERE target = q.id)`
	// aliasesIn seeks each object once, not once a kind: + keeps kind out of the seek.
	aliasesIn = `SELECT id, kind, digest FROM aliases WHERE id IN ` + idsIn + ` AND +kind IN (SELECT value FROM json_each(?2))`
	// syntheticIn's IDs are hexList's, as notes has them.
	syntheticIn = `SELECT unhex(val) FROM notes WHERE ns = ?2 AND val IN (SELECT value FROM json_each(?1))
EXCEPT SELECT unhex(val) FROM notes WHERE ns = ?3 AND val IN (SELECT value FROM json_each(?1))`
)

func idList(hs []reassemble.Hash) []byte {
	b := make([]byte, 0, len(hs)*len(reassemble.Hash{}))
	for _, h := range hs {
		b = append(b, h[:]...)
	}
	return b
}

func hexList(hs []reassemble.Hash) string {
	b := make([]byte, 0, 2+len(hs)*(2*len(reassemble.Hash{})+3))
	b = append(b, '[')
	for i, h := range hs {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = hex.AppendEncode(b, h[:])
		b = append(b, '"')
	}
	return string(append(b, ']'))
}

// recipesOf calls fn with the recipes of each of the targets ids lists, by ID.
func recipesOf(ctx context.Context, on querier, ids []byte, fn func(reassemble.Hash, []*reassemble.Recipe)) error {
	var rs []*reassemble.Recipe
	err := scanRowsCtx(ctx, on, recipesIn, []any{ids}, func(rows *sql.Rows) error {
		var target, id, z []byte // the cache keeps z
		if err := rows.Scan(&target, &id, &z); err != nil {
			return err
		}
		r, err := decodeRecipe(target, id, z)
		if err != nil {
			return err
		}
		if len(rs) > 0 && rs[0].Target.ID != r.Target.ID {
			fn(rs[0].Target.ID, rs)
			rs = nil
		}
		rs = append(rs, r)
		return nil
	})
	if err == nil && len(rs) > 0 {
		fn(rs[0].Target.ID, rs)
	}
	return err
}

func (s *Store) ObjectInfos(ctx context.Context, hs []reassemble.Hash) (map[reassemble.Hash]reassemble.ObjectInfo, error) {
	out, ids := make(map[reassemble.Hash]reassemble.ObjectInfo, len(hs)), []any{idList(hs)}
	err := s.db.snapshot(nil, func(on querier) error {
		if err := scanRowsCtx(ctx, on, blobsIn, ids, func(rows *sql.Rows) error {
			var b sql.RawBytes
			var o reassemble.ObjectInfo
			if err := rows.Scan(&b, &o.Size); err != nil {
				return err
			}
			h, err := hashOf(b)
			out[h] = o
			return err
		}); err != nil {
			return err
		}
		var stale []reassemble.Hash
		if err := scanRowsCtx(ctx, on, listingsIn, ids, func(rows *sql.Rows) error {
			var b sql.RawBytes
			var size sql.NullInt64
			var analyzer sql.NullString
			var changes int64
			if err := rows.Scan(&b, &size, &analyzer, &changes); err != nil {
				return err
			}
			h, err := hashOf(b)
			if err != nil {
				return err
			}
			if changes != 0 {
				stale = append(stale, h)
				return nil
			}
			out[h] = reassemble.ObjectInfo{Size: size.Int64, Lists: analyzer.Valid, Analyzer: analyzer.String}
			return nil
		}); err != nil || len(stale) == 0 {
			return err
		}
		return recipesOf(ctx, on, idList(stale), func(h reassemble.Hash, rs []*reassemble.Recipe) {
			o := reassemble.ObjectInfo{Size: rs[0].Target.Size}
			if l := reassemble.ListMembers(rs); l != nil {
				o.Lists, o.Analyzer = true, l.Analyzer
			}
			out[h] = o
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) MemberFiles(ctx context.Context, ms []reassemble.ListedMember) (out []reassemble.MemberFile, err error) {
	err = s.db.snapshot(nil, func(on querier) error {
		out, err = reassemble.FilesOf(ms, func(hs []reassemble.Hash, fn func(reassemble.Hash, []*reassemble.Recipe)) error {
			return recipesOf(ctx, on, idList(hs), fn)
		})
		return err
	})
	return out, err
}

func (s *Store) AliasesOf(ctx context.Context, hs []reassemble.Hash, kinds ...reassemble.DigestKind) (map[reassemble.Hash]reassemble.KnownAliases, error) {
	out, ids := make(map[reassemble.Hash]reassemble.KnownAliases, len(hs)), idList(hs)
	err := s.db.snapshot(nil, func(on querier) error {
		var taken []reassemble.DigestKind
		if err := scanRowsCtx(ctx, on, aliasSettings, nil, func(rows *sql.Rows) error {
			var v string
			if err := rows.Scan(&v); err != nil {
				return err
			}
			ks, err := reassemble.ParseAliasKinds(v)
			taken = append(taken, ks...)
			return err
		}); err != nil {
			return err
		}
		if err := scanRowsCtx(ctx, on, storedIn, []any{ids}, func(rows *sql.Rows) error {
			var b sql.RawBytes
			if err := rows.Scan(&b); err != nil {
				return err
			}
			h, err := hashOf(b)
			out[h] = reassemble.KnownAliases{}
			return err
		}); err != nil || len(kinds) == 0 {
			return err
		}
		names, err := json.Marshal(kinds)
		if err != nil {
			return err
		}
		if err := scanRowsCtx(ctx, on, aliasesIn, []any{ids, string(names)}, func(rows *sql.Rows) error {
			var b sql.RawBytes
			var kind string
			var a reassemble.Alias
			if err := rows.Scan(&b, &kind, &a.Digest); err != nil {
				return err
			}
			h, err := hashOf(b)
			if k, ok := out[h]; ok {
				a.Kind = reassemble.DigestKind(kind)
				if k.Aliases == nil {
					k.Aliases = make([]reassemble.Alias, 0, len(kinds))
				}
				k.Aliases = append(k.Aliases, a)
				out[h] = k
			}
			return err
		}); err != nil {
			return err
		}
		lacks := map[reassemble.Hash][]reassemble.DigestKind{}
		for h, k := range out {
			if p := reassemble.PendingAliases(s.Identity(), taken, kinds, k.Aliases); p != nil {
				lacks[h] = p
			}
		}
		if len(lacks) == 0 {
			return nil
		}
		syn, err := syntheticAmong(ctx, on, lacks)
		if err != nil {
			return err
		}
		for h, p := range lacks {
			if !syn[h] {
				k := out[h]
				k.Pending = p
				out[h] = k
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// syntheticAmong is those of hs marked synthetic that are no file: an alias pass finds the
// rest real, and makes their aliases.
func syntheticAmong[V any](ctx context.Context, on querier, hs map[reassemble.Hash]V) (map[reassemble.Hash]bool, error) {
	list := make([]reassemble.Hash, 0, len(hs))
	for h := range hs {
		list = append(list, h)
	}
	syn := map[reassemble.Hash]bool{}
	if err := scanRowsCtx(ctx, on, syntheticIn, []any{hexList(list), reassemble.SyntheticNote, reassemble.RealNote}, func(rows *sql.Rows) error {
		var b sql.RawBytes
		if err := rows.Scan(&b); err != nil {
			return err
		}
		h, err := hashOf(b)
		syn[h] = true
		return err
	}); err != nil || len(syn) == 0 {
		return syn, err
	}
	list = list[:0]
	for h := range syn {
		list = append(list, h)
	}
	files, err := filesAmong(ctx, on, `syn(id) AS MATERIALIZED `+idsIn, idList(list))
	maps.DeleteFunc(syn, func(h reassemble.Hash, _ bool) bool { return files[h] })
	return syn, err
}

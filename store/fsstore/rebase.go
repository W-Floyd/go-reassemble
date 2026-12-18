package fsstore

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// RebaseReport counts what one Rebase rewrote and dropped.
type RebaseReport struct {
	Rebase                  reassemble.Rebase
	Recipes, Tried, Views   int // renamed
	DroppedTried, DroppedVs int // of other versions
}

// MarkRebased records rs as applied without applying them: for a store created by code
// that already has their To versions, whose records they would wrongly drop.
func (s *Store) MarkRebased(rs []reassemble.Rebase) error {
	for _, r := range rs {
		if err := s.exec(`INSERT OR REPLACE INTO settings VALUES (?, '1')`, r.Key()); err != nil {
			return err
		}
	}
	return nil
}

// Rebase applies each of rs the store has not had yet, all in one transaction.
func (s *Store) Rebase(rs []reassemble.Rebase) ([]RebaseReport, error) {
	var todo []reassemble.Rebase
	for _, r := range rs {
		var v string
		if err := s.db.row(`SELECT value FROM settings WHERE key = ?`, []any{r.Key()}, &v); errors.Is(err, sql.ErrNoRows) {
			todo = append(todo, r)
		} else if err != nil {
			return nil, err
		}
	}
	if len(todo) == 0 {
		return nil, nil
	}
	var reps []RebaseReport
	err := s.Batch(func() error {
		for _, r := range todo {
			rep, err := s.rebase(r)
			if err != nil {
				return fmt.Errorf("fsstore: rebase %s: %w", r, err)
			}
			reps = append(reps, rep)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return reps, nil
}

func (s *Store) rebase(r reassemble.Rebase) (RebaseReport, error) {
	rep := RebaseReport{Rebase: r}
	from := reassemble.OpID{Name: r.Name, Version: r.From}.String()
	to := reassemble.OpID{Name: r.Name, Version: r.To}.String()
	// version reports which version of r.Name id ("name@v", maybe with a suffix) is, if any.
	version := func(id string) (int, bool) {
		if i := strings.IndexAny(id, "# "); i >= 0 {
			id = id[:i]
		}
		o, err := reassemble.ParseOpID(id)
		return o.Version, err == nil && o.Name == r.Name
	}
	recipes, err := s.recipes(`SELECT target, id, body FROM recipes`)
	if err != nil {
		return rep, err
	}
	for _, rc := range recipes {
		switch r.Kind {
		case reassemble.RebaseAnalyzer:
			if rc.Meta == nil {
				continue
			}
			v, ok := version(rc.Meta.Analyzer)
			if !ok {
				continue
			}
			if v < r.From {
				return rep, fmt.Errorf("recipe for %s made by %s, older than %s: rescan first", rc.Target.ID, rc.Meta.Analyzer, from)
			}
			if v != r.From {
				return rep, fmt.Errorf("recipe for %s made by %s, newer than %s", rc.Target.ID, rc.Meta.Analyzer, from)
			}
			id, err := rc.ID()
			if err != nil {
				return rep, err
			}
			rc.Meta.Analyzer = to // not part of the ID: the row stays, its body changes
			b, err := rc.Encode()
			if err != nil {
				return rep, err
			}
			s.db.touch(rc.Target.ID)
			if err := s.exec(`UPDATE recipes SET body = ? WHERE target = ? AND id = ?`, zenc.EncodeAll(b, nil), rc.Target.ID[:], id[:]); err != nil {
				return rep, err
			}
			rep.Recipes++
		case reassemble.RebaseOp:
			v, ok := version(rc.Op)
			if !ok {
				continue
			}
			if v != r.From {
				return rep, fmt.Errorf("recipe for %s uses %s, not %s: nothing could build it after", rc.Target.ID, rc.Op, from)
			}
			old, err := rc.ID()
			if err != nil {
				return rep, err
			}
			rc.Op = to // part of the ID: a new row
			if err := s.DeleteRecipe(rc.Target.ID, old); err != nil {
				return rep, err
			}
			if _, err := s.PutRecipe(rc); err != nil {
				return rep, err
			}
			rep.Recipes++
		}
	}
	// Tried keys: an analyzer's under every kind but pack's, an op's (the differ's) under pack's.
	type row struct {
		id    []byte
		kind  string
		tried string
	}
	var rows []row
	if err := s.db.rows(`SELECT id, kind, tried FROM analyzed`, nil, func(rs *sql.Rows) error {
		var w row
		if err := rs.Scan(&w.id, &w.kind, &w.tried); err != nil {
			return err
		}
		rows = append(rows, w)
		return nil
	}); err != nil {
		return rep, err
	}
	for _, w := range rows {
		if (w.kind == triedDelta) != (r.Kind == reassemble.RebaseOp) {
			continue
		}
		keys := strings.Split(w.tried, "\n")
		var out []string
		changed := false
		for _, k := range keys {
			v, ok := version(k)
			switch {
			case !ok:
				out = append(out, k)
			case v == r.From:
				out = append(out, to+k[len(from):])
				rep.Tried++
				changed = true
			default:
				rep.DroppedTried++
				changed = true
			}
		}
		if !changed {
			continue
		}
		var err error
		if len(out) == 0 {
			err = s.exec(`DELETE FROM analyzed WHERE id = ? AND kind = ?`, w.id, w.kind)
		} else {
			err = s.exec(`UPDATE analyzed SET tried = ? WHERE id = ? AND kind = ?`, joinTried(out), w.id, w.kind)
		}
		if err != nil {
			return rep, err
		}
	}
	if r.Kind == reassemble.RebaseAnalyzer {
		n, err := s.execCount(`UPDATE OR REPLACE views SET by = ? WHERE by = ?`, to, from)
		if err != nil {
			return rep, err
		}
		rep.Views = int(n)
		if n, err = s.execCount(`DELETE FROM views WHERE by LIKE ? ESCAPE '\' AND by != ?`, likeEscape(r.Name)+"@%", to); err != nil {
			return rep, err
		}
		rep.DroppedVs = int(n)
	}
	return rep, s.exec(`INSERT OR REPLACE INTO settings VALUES (?, '1')`, r.Key())
}

// triedDelta is the kind pack records its searches under (reassemble's own triedDelta).
const triedDelta = "#delta"

// joinTried is how AddTried stores keys: sorted, once each.
func joinTried(keys []string) string {
	slices.Sort(keys)
	return strings.Join(slices.Compact(keys), "\n")
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

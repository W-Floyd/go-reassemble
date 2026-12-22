package fsstore

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// RecipeSummaries reads the rows on one goroutine and decodes them on one a CPU, each only
// as far as a summary: an input's inline data, a recipe's params are skipped.
func (s *Store) RecipeSummaries(total func(int64), fn func(*reassemble.RecipeSummary) error) error {
	var n int64
	if err := s.db.row(`SELECT count(*) FROM recipes`, nil, &n); err != nil {
		return err
	}
	total(n)
	type row struct{ target, id, z []byte }
	type chunk struct {
		rows []row
		out  []*reassemble.RecipeSummary
		err  error
		done chan struct{}
	}
	workers := runtime.GOMAXPROCS(0)
	work, order := make(chan *chunk, workers), make(chan *chunk, 2*workers)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for c := range work {
				for _, r := range c.rows {
					sm, err := decodeSummary(r.target, r.id, r.z)
					if err != nil {
						c.err = err
						break
					}
					c.out = append(c.out, sm)
				}
				close(c.done)
			}
		})
	}
	var scanErr error
	wg.Go(func() {
		defer close(order)
		defer close(work)
		var cur *chunk
		send := func() bool {
			select {
			case order <- cur:
			case <-stop:
				return false
			}
			work <- cur
			cur = nil
			return true
		}
		errStopped := errors.New("stopped")
		scanErr = s.db.rows(`SELECT target, id, body FROM recipes`, nil, func(rows *sql.Rows) error {
			var r row
			if err := rows.Scan(&r.target, &r.id, &r.z); err != nil {
				return err
			}
			if cur == nil {
				cur = &chunk{done: make(chan struct{})}
			}
			if cur.rows = append(cur.rows, r); len(cur.rows) == 256 && !send() {
				return errStopped
			}
			return nil
		})
		if scanErr == nil && cur != nil {
			send()
		}
		if errors.Is(scanErr, errStopped) {
			scanErr = nil
		}
	})
	var err error
	for c := range order {
		if err != nil {
			continue // draining
		}
		<-c.done
		if err = c.err; err != nil {
			close(stop)
			continue
		}
		for _, sm := range c.out {
			if err = fn(sm); err != nil {
				close(stop)
				break
			}
		}
	}
	wg.Wait()
	if err == nil {
		err = scanErr
	}
	return err
}

// summaryJSON is what a summary reads of a recipe's encoding.
type summaryJSON struct {
	Target reassemble.Target `json:"target"`
	Inputs []struct {
		ID   *reassemble.Hash `json:"id"`
		Size int64            `json:"size"`
	} `json:"inputs"`
	Meta *reassemble.Meta `json:"meta"`
}

func decodeSummary(target, id, z []byte) (*reassemble.RecipeSummary, error) {
	var key reassemble.Hash
	if len(id) == len(key) {
		copy(key[:], id)
		if r := decodedRecipes.get(key, z); r != nil {
			return r.Summary(), nil
		}
	}
	b, err := zdec.DecodeAll(z, nil)
	if err != nil {
		return nil, fmt.Errorf("fsstore: recipe %x: %w", id, err)
	}
	var j summaryJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("fsstore: recipe %x: %w", id, err)
	}
	if !bytes.Equal(j.Target.ID[:], target) {
		return nil, fmt.Errorf("fsstore: recipe %x builds %s, not %x", id, j.Target.ID, target)
	}
	sm := &reassemble.RecipeSummary{Target: j.Target, Meta: j.Meta, Refs: make([]*reassemble.Ref, len(j.Inputs))}
	for i, in := range j.Inputs {
		if in.ID != nil {
			sm.Refs[i] = &reassemble.Ref{ID: *in.ID, Size: in.Size}
		}
	}
	return sm, nil
}

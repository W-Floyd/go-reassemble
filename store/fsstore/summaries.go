package fsstore

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime"
	"sync"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// RecipeSummaries reads the rows on one goroutine and decodes them on one a CPU, each only
// as far as a summary: an input's inline data, a recipe's params are skipped.
func (s *Store) RecipeSummaries(ctx context.Context, total func(int64), fn func(*reassemble.RecipeSummary) error) error {
	var n int64
	if err := s.db.read(nil, func(on querier) error { return on.QueryRowContext(ctx, `SELECT count(*) FROM recipes`).Scan(&n) }); err != nil {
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
		scanErr = s.db.read(nil, func(on querier) error {
			return scanRowsCtx(ctx, on, `SELECT target, id, body FROM recipes`, nil, func(rows *sql.Rows) error {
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
		if err = cmp.Or(ctx.Err(), c.err); err != nil {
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
	if err == nil && scanErr != nil {
		err = cmp.Or(ctx.Err(), scanErr) // a read cut short may say otherwise
	}
	return err
}

func decodeSummary(target, id, z []byte) (*reassemble.RecipeSummary, error) {
	key, err := hashOf(id)
	if err != nil {
		return nil, err
	}
	if r := decodedRecipes.get(key, z); r != nil {
		return r.Summary(key), nil
	}
	b, err := zdec.DecodeAll(z, nil)
	if err != nil {
		return nil, fmt.Errorf("fsstore: recipe %x: %w", id, err)
	}
	sm, err := reassemble.DecodeStoredSummary(key, b)
	if err != nil {
		return nil, fmt.Errorf("fsstore: recipe %x: %w", id, err)
	}
	if !bytes.Equal(sm.Target.ID[:], target) {
		return nil, fmt.Errorf("fsstore: recipe %x builds %s, not %x", id, sm.Target.ID, target)
	}
	return sm, nil
}

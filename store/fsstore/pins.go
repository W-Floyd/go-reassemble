package fsstore

import (
	"database/sql"
	"maps"
	"sync"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// Pin and RenewPins do nothing on a read-only store (OpenReadOnly).
func (s *Store) Pin(owner string, hs []reassemble.Hash, until time.Time) error {
	if s.db.ro {
		return nil
	}
	for _, h := range hs {
		if err := s.exec(`INSERT INTO pins VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET until = excluded.until`, owner, h[:], until.UnixNano()); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) RenewPins(owner string, until time.Time) error {
	if s.db.ro {
		return nil
	}
	return s.exec(`UPDATE pins SET until = ? WHERE owner = ?`, until.UnixNano(), owner)
}

// Pinned counts PinSoon's pins, written or not, by what was last asked of each: a row still
// to be overwritten may be of a pin since let go.
func (s *Store) Pinned(now time.Time) ([]reassemble.Hash, error) {
	rows := map[pinKey]bool{}
	// The rows first: a pin taken meanwhile is then in memory.
	if err := s.db.rows(`SELECT owner, id FROM pins WHERE until > ?`, []any{now.UnixNano()}, func(r *sql.Rows) error {
		var owner string
		var b []byte
		if err := r.Scan(&owner, &b); err != nil {
			return err
		}
		h, err := hashOf(b)
		rows[pinKey{owner, h}] = true
		return err
	}); err != nil {
		return nil, err
	}
	s.db.soon.update(rows, now)
	seen := map[reassemble.Hash]bool{}
	var hs []reassemble.Hash
	for k := range rows {
		if !seen[k.h] {
			seen[k.h] = true
			hs = append(hs, k.h)
		}
	}
	return hs, nil
}

// dropPinsEvery is how often DropPins looks for expired rows: it reads them all, and a rescan
// holding a million pins calls it for each blob it frees.
const dropPinsEvery = time.Minute

// DropPins between looks only takes the write lock, as callers rely on: Pinned passes over
// expired rows.
func (s *Store) DropPins(now time.Time) error {
	n, last := now.UnixNano(), s.db.pinsDropped.Load()
	if last != 0 && n >= last && n-last < int64(dropPinsEvery) || !s.db.pinsDropped.CompareAndSwap(last, n) {
		return s.exec(`DELETE FROM pins WHERE 0`)
	}
	return s.exec(`DELETE FROM pins WHERE until <= ?`, n)
}

type pinKey struct {
	owner string
	h     reassemble.Hash
}

// soonPins are PinSoon's: kept in memory until they expire, for this process's Pinned,
// since the row written may sit in a batch not yet committed; and written by flushPins.
type soonPins struct {
	mu        sync.Mutex // never held across a store call
	held      map[pinKey]time.Time
	unwritten map[pinKey]time.Time // until its write is done, not begun
	kick      chan struct{}        // flushPins has work
}

// PinSoon is Pin without waiting for the write lock; it does nothing on a read-only store.
func (s *Store) PinSoon(owner string, hs []reassemble.Hash, until time.Time) {
	if s.db.ro || len(hs) == 0 {
		return
	}
	p := &s.db.soon
	p.mu.Lock()
	if p.held == nil {
		p.held = map[pinKey]time.Time{}
	}
	if p.unwritten == nil {
		p.unwritten = map[pinKey]time.Time{}
	}
	for _, h := range hs {
		k := pinKey{owner, h}
		p.held[k], p.unwritten[k] = until, until
	}
	p.mu.Unlock()
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// update makes rows, the store's pins beyond now, what they are once PinSoon's are written.
func (p *soonPins) update(rows map[pinKey]bool, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, until := range p.held {
		if until.After(now) {
			rows[k] = true
			continue
		}
		delete(rows, k)
		if _, ok := p.unwritten[k]; !ok {
			delete(p.held, k)
		}
	}
}

// flushPins writes PinSoon's pins as they come, and what is left when the store stops.
func (d *db) flushPins() {
	defer d.bg.Done()
	p := &d.soon
	for {
		stopping := false
		select {
		case <-d.stop:
			stopping = true
		case <-p.kick:
		}
		p.mu.Lock()
		todo := maps.Clone(p.unwritten)
		p.mu.Unlock()
		var failed bool
		for k, until := range todo {
			if err := d.exec(`INSERT INTO pins VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET until = excluded.until`, k.owner, k.h[:], until.UnixNano()); err != nil {
				failed = true
				continue
			}
			p.mu.Lock()
			if p.unwritten[k].Equal(until) { // not pinned anew since
				delete(p.unwritten, k)
			}
			p.mu.Unlock()
		}
		if stopping {
			return
		}
		if failed {
			select {
			case <-d.stop:
			case <-time.After(time.Second):
			}
			select {
			case p.kick <- struct{}{}:
			default:
			}
		}
	}
}

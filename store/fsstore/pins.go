package fsstore

import (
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

// Pinned counts PinSoon's pins, written or not.
func (s *Store) Pinned(now time.Time) ([]reassemble.Hash, error) {
	hs, err := s.hashes(`SELECT DISTINCT id FROM pins WHERE until > ?`, now.UnixNano())
	if err != nil {
		return nil, err
	}
	return append(hs, s.db.soon.pinned(now)...), nil
}

func (s *Store) DropPins(now time.Time) error {
	return s.exec(`DELETE FROM pins WHERE until <= ?`, now.UnixNano())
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
	unwritten map[pinKey]time.Time
	kick      chan struct{} // flushPins has work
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

func (p *soonPins) pinned(now time.Time) []reassemble.Hash {
	p.mu.Lock()
	defer p.mu.Unlock()
	var hs []reassemble.Hash
	for k, until := range p.held {
		if until.After(now) {
			hs = append(hs, k.h)
		} else if _, ok := p.unwritten[k]; !ok {
			delete(p.held, k)
		}
	}
	return hs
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
		todo := p.unwritten
		p.unwritten = nil
		p.mu.Unlock()
		var failed bool
		for k, until := range todo {
			if err := d.exec(`INSERT INTO pins VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET until = excluded.until`, k.owner, k.h[:], until.UnixNano()); err != nil {
				failed = true
				p.mu.Lock()
				if _, newer := p.unwritten[k]; !newer {
					if p.unwritten == nil {
						p.unwritten = map[pinKey]time.Time{}
					}
					p.unwritten[k] = until
				}
				p.mu.Unlock()
			}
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

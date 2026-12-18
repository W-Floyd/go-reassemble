package memstore

import (
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func (s *Store) Pin(owner string, hs []reassemble.Hash, until time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range hs {
		s.pins[pinKey{owner, h}] = until
	}
	return nil
}

func (s *Store) RenewPins(owner string, until time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.pins {
		if k.owner == owner {
			s.pins[k] = until
		}
	}
	return nil
}

func (s *Store) Pinned(now time.Time) ([]reassemble.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[reassemble.Hash]bool{}
	var out []reassemble.Hash
	for k, until := range s.pins {
		if until.After(now) && !seen[k.h] {
			seen[k.h] = true
			out = append(out, k.h)
		}
	}
	return out, nil
}

func (s *Store) DropPins(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, until := range s.pins {
		if !until.After(now) {
			delete(s.pins, k)
		}
	}
	return nil
}

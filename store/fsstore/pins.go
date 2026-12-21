package fsstore

import (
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

func (s *Store) Pinned(now time.Time) ([]reassemble.Hash, error) {
	return s.hashes(`SELECT DISTINCT id FROM pins WHERE until > ?`, now.UnixNano())
}

func (s *Store) DropPins(now time.Time) error {
	return s.exec(`DELETE FROM pins WHERE until <= ?`, now.UnixNano())
}

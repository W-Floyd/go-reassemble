package fsstore

import (
	"database/sql"
	"errors"
	"testing"
)

// TestSpilling has sorts go to disk in spilling alone, whether or not it fails.
func TestSpilling(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.db.DB.SetMaxOpenConns(1) // so that each look is at the connection it used
	failed := errors.New("failed")
	for _, want := range []error{nil, failed} {
		var in, after int
		if err := s.db.spilling(t.Context(), func(tx *sql.Tx) error {
			return errors.Join(tx.QueryRow(`PRAGMA temp_store`).Scan(&in), want)
		}); !errors.Is(err, want) {
			t.Fatal(err)
		}
		if err := s.db.QueryRow(`PRAGMA temp_store`).Scan(&after); err != nil || in != 1 || after != 2 {
			t.Errorf("temp_store %d in it and %d after, want 1 (file) and 2 (memory): %v", in, after, err)
		}
	}
}

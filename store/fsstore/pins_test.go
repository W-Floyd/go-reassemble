package fsstore

import (
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// DropPins takes the write lock each time, as a free relies on, but looks for expired rows, all
// of them read, once a minute; a pin expired is none meanwhile.
func TestDropPins(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t0 := time.Unix(1e9, 0)
	for _, tt := range []struct {
		name string
		at   time.Duration // DropPins, after t0; a pin expired a second before it
		rows int           // left, of those and one that lasts
	}{
		{"the first looks", 0, 1},
		{"again at once", 0, 2},
		{"within the minute", 59 * time.Second, 3},
		{"a minute on", time.Minute, 1},
		{"within the next", 90 * time.Second, 2},
		{"the clock set back", 10 * time.Second, 2}, // it looks: the row of 90 s has not expired
		{"long after", time.Hour, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := t0.Add(tt.at)
			if err := s.Pin("lasting", []reassemble.Hash{{1}}, t0.Add(24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := s.Pin(tt.name, []reassemble.Hash{{2}}, now.Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := s.Batch(func() error {
				if s.Uncommitted() {
					t.Error("the batch has the write lock before it writes")
				}
				err := s.DropPins(now)
				if !s.Uncommitted() {
					t.Error("DropPins did not take the write lock")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			var rows int
			if err := s.db.row(`SELECT count(*) FROM pins`, nil, &rows); err != nil {
				t.Fatal(err)
			}
			if rows != tt.rows {
				t.Errorf("%d rows left, want %d", rows, tt.rows)
			}
			hs, err := s.Pinned(t0.Add(2 * time.Hour))
			if err != nil || len(hs) != 1 || hs[0] != (reassemble.Hash{1}) {
				t.Errorf("Pinned = %v, %v", hs, err)
			}
		})
	}
}

package fsstore

import (
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// TestStoreTime moves the clock and reopens the store: a ref deleted 30 days ago by store
// time has expired, and by a clock set wrong has not.
func TestStoreTime(t *testing.T) {
	const day = 24 * time.Hour
	repeat := func(n int, d time.Duration) (out []time.Duration) {
		for range n {
			out = append(out, d)
		}
		return out
	}
	tests := []struct {
		name  string
		steps []time.Duration // of the clock, the store reopened after each
		kept  bool
	}{
		{"a day short", repeat(29, day), true},
		{"thirty days", repeat(30, day), false},
		{"years ahead", []time.Duration{3650 * day}, true},
		{"years ahead, and put right", []time.Duration{3650 * day, -3650 * day, day}, true},
		{"back, and on", append([]time.Duration{-3650 * day}, repeat(30, day)...), false},
		{"back does not count", append(repeat(29, day), -10*day), true},
		{"opened seldom", repeat(9, 30*day), true}, // 3 days each
		{"seldom, long enough", repeat(10, 30*day), false},
	}
	defer func() { wallNow = time.Now }()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			wallNow = func() time.Time { return now }
			dir := t.TempDir()
			s, err := Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetRef("r", reassemble.Hash{1}); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteRef("r"); err != nil {
				t.Fatal(err)
			}
			for _, d := range tt.steps {
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				now = now.Add(d)
				if s, err = Open(dir); err != nil {
					t.Fatal(err)
				}
			}
			defer s.Close()
			log, err := s.RefLog()
			if err != nil || len(log) != 1 || log[0].Kept != tt.kept || !log[0].At.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("log %+v, %v; want one, kept: %v", log, err, tt.kept)
			}
		})
	}
}

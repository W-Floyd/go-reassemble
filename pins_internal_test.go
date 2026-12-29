package reassemble

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// pinStore records the pins written to it, or fails with err.
type pinStore struct {
	Store
	err    error
	pinned []Hash
}

func (s *pinStore) Pin(_ string, hs []Hash, _ time.Time) error {
	if s.err == nil {
		s.pinned = append(s.pinned, hs...)
	}
	return s.err
}

// TestWorkPinsOnce has a work write each pin once, and one that was not written again.
func TestWorkPinsOnce(t *testing.T) {
	st := &pinStore{}
	a := &Archive{archive: &archive{now: time.Now}, store: st}
	w := &work{mine: map[Hash]bool{}}
	x, y, z := Hash{1}, Hash{2}, Hash{3}
	failed := errors.New("failed")
	for i, tt := range []struct {
		pin    []Hash
		read   bool // pinRead
		err    error
		fresh  []Hash
		pinned []Hash // in all
	}{
		{pin: []Hash{x, y, x}, err: failed},
		{pin: []Hash{x}, read: true, err: failed},
		{pin: []Hash{x, x}, fresh: []Hash{x}, pinned: []Hash{x}},
		{pin: []Hash{x}, pinned: []Hash{x}},
		{pin: []Hash{x, y}, fresh: []Hash{y}, pinned: []Hash{x, y}},
		{pin: []Hash{z}, read: true, pinned: []Hash{x, y, z}},
		{pin: []Hash{z, y}, pinned: []Hash{x, y, z}},
		{pin: []Hash{y}, read: true, pinned: []Hash{x, y, z}},
	} {
		st.err = tt.err
		var fresh []Hash
		var err error
		if tt.read {
			err = w.pinRead(a, tt.pin[0])
		} else {
			fresh, err = w.pin(a, tt.pin)
		}
		if !errors.Is(err, tt.err) || !slices.Equal(fresh, tt.fresh) || !slices.Equal(st.pinned, tt.pinned) {
			t.Errorf("%d: fresh %v, pinned %v, %v; want %v, %v, %v", i, fresh, st.pinned, err, tt.fresh, tt.pinned, tt.err)
		}
	}
}

package fsstore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// TestAllTried checks that the reads by range give every row once, as one read of them all
// does, and end with their number as the total.
func TestAllTried(t *testing.T) {
	id := func(first, rest byte) (h reassemble.Hash) {
		for i := range h {
			h[i] = rest
		}
		h[0] = first
		return h
	}
	var everywhere []reassemble.Hash
	for i := range 256 {
		everywhere = append(everywhere, id(byte(i), 0), id(byte(i), 0xff))
	}
	for _, tt := range []struct {
		name string
		ids  []reassemble.Hash
		rows int64
	}{
		{"none", nil, 0},
		{"the least and the greatest", []reassemble.Hash{id(0, 0), id(0xff, 0xff)}, 4},
		{"either side of a range's end", []reassemble.Hash{id(3, 0xff), id(4, 0), id(0xfb, 0xff), id(0xfc, 0)}, 8},
		{"in one range", []reassemble.Hash{id(1, 0), id(1, 1), id(1, 2)}, 6},
		{"at both ends of each first byte", everywhere, 1024},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var want []string
			if err := s.BatchScope(func(v reassemble.Store) error {
				for _, h := range tt.ids {
					for kind, tried := range map[string][]string{"": {"a@1", "b@2"}, "tar": {"c@1"}} {
						want = append(want, h.String()+" "+kind+" "+strings.Join(tried, ","))
						if err := v.AddTried(h, kind, tried); err != nil {
							return err
						}
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			read := func(on *Store, rows int64) {
				t.Helper()
				slices.Sort(want)
				var got []string
				var total int64
				if err := on.AllTried(context.Background(), func(n int64) { total = n }, func(h reassemble.Hash, kind string, tried []string) error {
					got = append(got, h.String()+" "+kind+" "+strings.Join(tried, ","))
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				slices.Sort(got)
				if !slices.Equal(got, want) || total != rows {
					t.Errorf("read %d rows, of a total of %d; want %d", len(got), total, rows)
				}
			}
			read(s, tt.rows)

			extra := id(0x80, 0x55)
			want = append(want, extra.String()+" new d@1")
			if err := s.BatchScope(func(v reassemble.Store) error { // its own writes too
				if err := v.AddTried(extra, "new", []string{"d@1"}); err != nil {
					return err
				}
				read(v.(*Store), tt.rows+1)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			stop := errors.New("stop")
			if err := s.AllTried(context.Background(), func(int64) {}, func(reassemble.Hash, string, []string) error { return stop }); !errors.Is(err, stop) {
				t.Errorf("fn's error: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := s.AllTried(ctx, func(int64) {}, func(reassemble.Hash, string, []string) error { return nil }); !errors.Is(err, context.Canceled) {
				t.Errorf("canceled: %v", err)
			}
		})
	}
}

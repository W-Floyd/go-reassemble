package reassemble_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestRefLog(t *testing.T) {
	x, y := reassemble.Hash{1}, reassemble.Hash{2}
	fs := func(t *testing.T) *fsstore.Store {
		st, err := fsstore.Init(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		return st
	}
	failed := errors.New("failed")
	tests := []struct {
		name string
		do   func(st reassemble.Store) error
		want []string
		ref  string // what "r" names
	}{
		{"set", func(st reassemble.Store) error { return st.SetRef("r", x) }, nil, "01"},
		{"set again", func(st reassemble.Store) error { return errors.Join(st.SetRef("r", x), st.SetRef("r", x)) }, nil, "01"},
		{"moved, and back", func(st reassemble.Store) error {
			return errors.Join(st.SetRef("r", x), st.SetRef("r", y), st.SetRef("r", x))
		}, []string{"r 01 02", "r 02 01"}, "01"},
		{"deleted, and set", func(st reassemble.Store) error {
			return errors.Join(st.SetRef("r", x), st.DeleteRef("r"), st.SetRef("r", y))
		}, []string{"r 01 -"}, "02"},
		{"none to delete", func(st reassemble.Store) error {
			if err := st.DeleteRef("r"); !errors.Is(err, reassemble.ErrNotFound) {
				return fmt.Errorf("deleted: %v", err)
			}
			return nil
		}, nil, ""},
		{"in a batch", func(st reassemble.Store) error {
			b, ok := st.(reassemble.Batcher)
			if !ok {
				return errors.Join(st.SetRef("r", x), st.SetRef("r", y), st.DeleteRef("r"))
			}
			return b.Batch(func() error {
				missing := st.DeleteRef("none") // which fails nothing else
				if !errors.Is(missing, reassemble.ErrNotFound) {
					return missing
				}
				return errors.Join(st.SetRef("r", x), st.SetRef("r", y), st.DeleteRef("r"))
			})
		}, []string{"r 01 02", "r 02 -"}, ""},
		{"rolled back", func(st reassemble.Store) error {
			err := st.SetRef("r", x)
			if b, ok := st.(reassemble.Batcher); ok {
				if err := b.Batch(func() error { return errors.Join(st.SetRef("r", y), st.DeleteRef("r"), failed) }); !errors.Is(err, failed) {
					return fmt.Errorf("the batch: %v", err)
				}
			}
			return err
		}, nil, "01"},
	}
	for _, tt := range tests {
		for name, st := range map[string]reassemble.Store{"mem": memstore.New(), "fs": fs(t)} {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				if err := tt.do(st); err != nil {
					t.Fatal(err)
				}
				log, err := st.RefLog()
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, c := range log {
					to := "-"
					if c.New != nil {
						to = c.New.String()[:2]
					}
					got = append(got, c.Name+" "+c.Old.String()[:2]+" "+to)
					if !c.Kept || c.At.IsZero() {
						t.Errorf("%+v is not kept, or has no time", c)
					}
				}
				if !slices.Equal(got, tt.want) {
					t.Errorf("logged %q, want %q", got, tt.want)
				}
				h, err := st.Ref("r")
				if ref := h.String()[:2]; tt.ref == "" && !errors.Is(err, reassemble.ErrNotFound) || tt.ref != "" && ref != tt.ref {
					t.Errorf("r names %s, %v; want %q", ref, err, tt.ref)
				}
			})
		}
	}
}

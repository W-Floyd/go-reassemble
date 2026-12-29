package reassemble_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// ran is the steps rep has a report of.
func ran(rep reassemble.CompactReport) []string {
	var s []string
	for _, x := range []struct {
		step string
		ran  bool
	}{{"rescan", rep.Rescan != nil}, {"prove", rep.Prove != nil}, {"pack", rep.Pack != nil}, {"gc", rep.GC != nil}} {
		if x.ran {
			s = append(s, x.step)
		}
	}
	return s
}

// TestCompact runs Compact after each change, on an archive and store opened anew, and checks
// which steps ran.
func TestCompact(t *testing.T) {
	errStop := errors.New("stop")
	eachReopening(t, func(t *testing.T, r *reopening) {
		gc := &reassemble.GCOptions{}
		whole := reassemble.WithEffort(reassemble.EffortStore)
		all, none := []string{"rescan", "prove", "pack"}, []string{"rescan"}
		withGC := []string{"rescan", "prove", "pack", "gc"}
		// during stores an object as step starts, by another archive.
		during := func(step, content string) func(*testing.T, string) error {
			return func(t *testing.T, at string) error {
				if at == step {
					ingestAs(t, r.also(t), step, content)
				}
				return nil
			}
		}
		stop := func(step string) func(*testing.T, string) error {
			return func(_ *testing.T, at string) error {
				if at == step {
					return errStop
				}
				return nil
			}
		}
		for _, s := range []struct {
			name    string
			change  func(t *testing.T)
			gc      *reassemble.GCOptions
			step    func(t *testing.T, step string) error
			cancel  bool // as an analyzer runs
			opts    []reassemble.Option
			want    []string
			err     error
			swept   int
			untried bool // after it
		}{
			{name: "an empty store", want: all},
			{name: "again", want: none},
			{name: "gc asked for", gc: gc, want: []string{"rescan", "gc"}},
			{name: "and again", gc: gc, want: none},
			{name: "a dry run of it", gc: &reassemble.GCOptions{DryRun: true}, want: []string{"rescan", "gc"}},
			{name: "a dry run is never done with", gc: &reassemble.GCOptions{DryRun: true}, want: []string{"rescan", "gc"}},
			{name: "cancelled in its rescan", change: func(t *testing.T) { ingestAs(t, r.also(t, whole), "a", "PKGaaaabbbb") }, cancel: true, want: none, err: context.Canceled, untried: true},
			{name: "stopped before packing", step: stop("pack"), want: []string{"rescan", "prove"}, err: errStop},
			{name: "what was not reached", want: []string{"rescan", "pack"}},
			{name: "then nothing", want: none},
			{name: "an ingest during the rescan", change: func(t *testing.T) {
				ingestAs(t, r.also(t, whole), "b", "PKGccccdddd")
				b := r.also(t, whole)
				r.during = func() { r.during = nil; ingestAs(t, b, "c", "PKGeeeeffff") }
			}, want: all, untried: true},
			{name: "that one", want: all},
			{name: "then nothing more", want: none},
			{name: "an ingest as it proves", change: func(t *testing.T) { putBlob(t, r.st, []byte("one")) }, step: during("prove", "two"), want: all, untried: true},
			{name: "proves that one, which pack had", want: []string{"rescan", "prove"}},
			{name: "an ingest as it packs", change: func(t *testing.T) { putBlob(t, r.st, []byte("three")) }, step: during("pack", "four"), want: all, untried: true},
			{name: "packs that one", want: all},
			{name: "settled", want: none},
			{name: "other settings of pack's", opts: []reassemble.Option{reassemble.WithDeltaMemory(1 << 20)}, want: []string{"rescan", "pack"}},
			{name: "a ref gone, no gc", change: func(t *testing.T) {
				if err := r.st.DeleteRef("c"); err != nil {
					t.Fatal(err)
				}
			}, want: all},
			// Blobs "one" and "three", and by then what only c reaches, kept for a while.
			{name: "gc of what no ref reaches", gc: gc, want: []string{"rescan", "gc"}, swept: 2},
			{name: "gc done with", gc: gc, want: none},
			{name: "what a ref left, its time up", change: func(t *testing.T) {
				if err := r.st.SetRetention(0); err != nil {
					t.Fatal(err)
				}
			}, gc: gc, want: []string{"rescan", "gc"}, swept: 2},
			{name: "a pin held", change: func(t *testing.T) {
				d := putBlob(t, r.st, []byte("five"))
				if err := r.st.Pin("x", []reassemble.Hash{d.ID}, time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}, gc: gc, want: withGC},
			{name: "a pin gone", change: func(t *testing.T) {
				if err := r.st.RenewPins("x", time.Now().Add(-time.Hour)); err != nil {
					t.Fatal(err)
				}
			}, gc: gc, want: []string{"rescan", "gc"}, swept: 1},
			{name: "nothing left", gc: gc, want: none},
		} {
			r.during = nil
			a := r.open(t, s.opts...)
			if s.change != nil {
				s.change(t)
			}
			ctx, cancel := context.WithCancel(context.Background())
			if s.cancel {
				r.during = func() {
					cancel()
					ops := slices.DeleteFunc(a.Ops(), func(op reassemble.OpStatus) bool { return op.Op != "compact" })
					if len(ops) != 1 || ops[0].Object != "rescan" || ops[0].Unit != "steps" || ops[0].Done != 0 || ops[0].Total != 3 || ops[0].ETA != 0 {
						t.Errorf("%s: shown as %+v", s.name, ops)
					}
				}
			}
			var began []string
			rep, err := a.Compact(ctx, reassemble.CompactOptions{GC: s.gc, Step: func(step string, done reassemble.CompactReport) error {
				var ops []string
				for _, op := range a.Ops() {
					if op.Op == "compact" {
						ops = append(ops, op.Object)
					}
				}
				if len(ops) > 0 {
					t.Errorf("%s: %s starting, yet %v under way", s.name, step, ops)
				}
				if s.step != nil {
					if err := s.step(t, step); err != nil {
						return err
					}
				}
				began = append(began, step)
				return nil
			}})
			cancel()
			if err := a.ReleasePins(); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(err, s.err) || (err != nil) != (s.err != nil) {
				t.Fatalf("%s: err %v, want %v", s.name, err, s.err)
			}
			if got := ran(rep); !slices.Equal(got, s.want) || !slices.Equal(began, s.want) {
				t.Errorf("%s: ran %v, began %v, want %v", s.name, got, began, s.want)
			}
			if rep.GC != nil && rep.GC.Swept != s.swept {
				t.Errorf("%s: swept %d, want %d", s.name, rep.GC.Swept, s.swept)
			}
			r.during = nil
			if got, err := r.also(t).Untried(); err != nil || got != s.untried {
				t.Errorf("%s: untried %v, want %v: %v", s.name, got, s.untried, err)
			}
		}
	})
}

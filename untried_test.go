package reassemble_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// hookAna is pkgAna, calling during, if set, as it analyzes.
type hookAna struct {
	pkgAna
	during *func()
}

func (h hookAna) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if *h.during != nil {
		(*h.during)()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return h.pkgAna.Analyze(ctx, obj, emit)
}

// reopening is a store closed and opened again between steps, if it is on disk, with an
// archive made anew each time.
type reopening struct {
	st     reassemble.Store
	dir    string // "" for memstore
	during func()
	ver    int // pkgAna's
}

func (r *reopening) open(t *testing.T, opts ...reassemble.Option) *reassemble.Archive {
	t.Helper()
	if r.dir != "" {
		if c, ok := r.st.(*fsstore.Store); ok {
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
		}
		st, err := fsstore.Open(r.dir)
		if err != nil {
			t.Fatal(err)
		}
		r.st = st
	}
	return r.also(t, opts...)
}

// also is another archive of the store as it is open.
func (r *reopening) also(t *testing.T, opts ...reassemble.Option) *reassemble.Archive {
	t.Helper()
	reg := reassemble.NewRegistry()
	if err := reg.RegisterOp(catOp{}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterAnalyzer(hookAna{pkgAna{version: r.ver, parts: r.ver}, &r.during}, 10); err != nil {
		t.Fatal(err)
	}
	a := reassemble.New(r.st, reg, opts...)
	t.Cleanup(func() { a.Close() })
	return a
}

func eachReopening(t *testing.T, fn func(t *testing.T, r *reopening)) {
	for _, kind := range []string{"memstore", "fsstore"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r := &reopening{st: memstore.New(), ver: 1}
			if kind == "fsstore" {
				r.dir = t.TempDir()
				st, err := fsstore.Init(r.dir)
				if err != nil {
					t.Fatal(err)
				}
				r.st = st
				t.Cleanup(func() { r.st.(*fsstore.Store).Close() })
			}
			fn(t, r)
		})
	}
}

func ingestAs(t *testing.T, a *reassemble.Archive, ref, content string) reassemble.Hash {
	t.Helper()
	ctx := context.Background()
	d, err := a.Ingest(ctx, bytes.NewReader([]byte(content)), reassemble.Hint{Path: ref + ".bin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Store().SetRef(ref, d.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.ReleasePins(); err != nil {
		t.Fatal(err)
	}
	return d.ID
}

// TestUntried checks Untried after each step, on an archive and store opened anew, and that
// whenever it says no, a rescan planned from nothing finds nothing.
func TestUntried(t *testing.T) {
	eachReopening(t, func(t *testing.T, r *reopening) {
		ctx := context.Background()
		whole := reassemble.WithEffort(reassemble.EffortStore)
		rescan := func(t *testing.T) {
			if _, err := r.also(t).Rescan(ctx); err != nil {
				t.Fatal(err)
			}
		}
		var obj reassemble.Hash
		for _, s := range []struct {
			name string
			do   func(t *testing.T)
			want bool
		}{
			{"never rescanned", func(*testing.T) {}, true},
			{"an empty store rescanned", rescan, false},
			{"ingested at less effort", func(t *testing.T) { ingestAs(t, r.also(t, whole), "a", "PKGaaaabbbb") }, true},
			{"a rescan cancelled", func(t *testing.T) {
				ctx, cancel := context.WithCancel(ctx)
				r.during = cancel
				if _, err := r.also(t).Rescan(ctx); !errors.Is(err, context.Canceled) {
					t.Fatalf("err %v, want canceled", err)
				}
			}, true},
			{"an ingest during the rescan", func(t *testing.T) {
				b := r.also(t, whole)
				r.during = func() { r.during = nil; ingestAs(t, b, "c", "PKGccccdddd") }
				rescan(t)
			}, true},
			{"rescanned", rescan, false},
			{"imported", func(t *testing.T) { putBlob(t, r.st, []byte("PKGeeeeffff")) }, true},
			{"rescanned after it", rescan, false},
			{"proven and packed", func(t *testing.T) {
				a := r.also(t)
				if _, err := a.Prove(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := a.Pack(ctx); err != nil {
					t.Fatal(err)
				}
			}, false},
			{"a ref moved", func(t *testing.T) {
				if err := r.st.SetRef("a", sha256of([]byte("PKGccccdddd"))); err != nil {
					t.Fatal(err)
				}
			}, true},
			{"rescanned after that", rescan, false},
			{"a path", func(t *testing.T) {
				if err := r.st.AddPath("n.bin", sha256of([]byte("PKGccccdddd"))); err != nil {
					t.Fatal(err)
				}
			}, true},
			{"and that", rescan, false},
			{"a newer analyzer, an object's input lost", func(t *testing.T) {
				obj = sha256of([]byte("PKGccccdddd"))
				if err := r.st.TrashBlob(sha256of([]byte("ccccdddd")), reassemble.ReasonPacked); err != nil {
					t.Fatal(err)
				}
				r.ver = 2
			}, true},
			{"rescanned but for that object", func(t *testing.T) {
				rep, err := r.also(t).Rescan(ctx)
				if err != nil || !slices.Equal(rep.Unbuildable, []reassemble.Hash{obj}) {
					t.Fatalf("unbuildable %v, want %v: %v", rep.Unbuildable, obj, err)
				}
			}, false},
			{"its input back", func(t *testing.T) { putBlob(t, r.st, []byte("ccccdddd")) }, true},
			{"rescanned whole", rescan, false},
		} {
			r.during = nil
			s.do(t)
			r.during = nil
			got, err := r.open(t).Untried()
			if err != nil || got != s.want {
				t.Errorf("%s: untried %v, want %v: %v", s.name, got, s.want, err)
			}
			if got {
				continue
			}
			rep, err := r.also(t).Rescan(ctx)
			if n := rep.Tried + rep.Revised + rep.Joined + rep.Relisted; err != nil || n > 0 && len(rep.Unbuildable) == 0 {
				t.Errorf("%s: said nothing to do, but a rescan did %+v: %v", s.name, rep, err)
			}
		}
	})
}

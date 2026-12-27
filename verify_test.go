package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestVerifyNamesBroken verifies an object built from an inner recipe of a stored leaf:
// whole, it passes; with the leaf's bytes changed, inner objects are built unhashed but the
// output's SHA-256 fails, and Verify names the inner object that first went wrong.
func TestVerifyNamesBroken(t *testing.T) {
	tests := []struct {
		name   string
		leaf   string // the leaf's stored bytes, under the hash of "hello world"
		wantIn string // in the error; "" for none
	}{
		{"intact", "hello world", ""},
		{"leaf changed", "HELLO world", "inner"},
		{"leaf a different size", "hello", "inner"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			leaf := st.PutBlob([]byte("hello world"))
			recipe := func(content string, inputs ...reassemble.InputSpec) *reassemble.Recipe {
				dg := reassemble.NewDigester(reassemble.DefaultHash)
				dg.Write([]byte(content))
				r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()),
					Op: catOp{}.ID().String(), Params: json.RawMessage("{}"), Inputs: inputs}
				if _, err := st.PutRecipe(r); err != nil {
					t.Fatal(err)
				}
				return r
			}
			inner := recipe("hello world!", reassemble.RefTo(leaf.ID, leaf.Size), reassemble.InputSpec{Data: []byte("!")})
			top := recipe("hello world!?", reassemble.RefTo(inner.Target.ID, inner.Target.Size), reassemble.InputSpec{Data: []byte("?")})
			if tt.leaf != "hello world" {
				if err := st.TrashBlob(leaf.ID, "test"); err != nil {
					t.Fatal(err)
				}
				tf, _ := st.CreateTemp()
				tf.Write([]byte(tt.leaf))
				if err := st.AdoptBlob(tf, leaf); err != nil {
					t.Skipf("store refuses the changed leaf: %v", err)
				}
			}
			a := newArchive(t, st, reg)
			for _, aliases := range []bool{false, true} {
				_, err := a.Verify(context.Background(), top.Target.ID, aliases)
				switch want := map[string]string{"inner": inner.Target.ID.String()}[tt.wantIn]; {
				case want == "" && err != nil:
					t.Errorf("aliases %v: %v", aliases, err)
				case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
					t.Errorf("aliases %v: error %v, want it to name %s", aliases, err, want)
				}
			}
			st.PutBlob([]byte("hello world")) // Verify took the changed one for lost
			if _, err := a.Verify(context.Background(), top.Target.ID, false); err != nil {
				t.Errorf("the leaf stored again: %v", err)
			}
		})
	}
}

// TestVerifyAllProgress holds a large object's build partway, the small ones verified: the
// pass counts what it has built, when asked and when it reports, and no more than all.
func TestVerifyAllProgress(t *testing.T) {
	const half, size = 600_000, 1_000_000
	large := bytes.Repeat([]byte("x"), size)
	for _, tt := range []struct {
		name  string
		min   int64 // WithProgressMin
		wrong bool  // the large one builds as other bytes
		rows  int   // "verify" tasks shown while it is held
	}{
		{"a row for the large one", size, false, 1},
		{"no rows", size + 1, false, 0},
		{"the large one fails", size, true, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			op := &heldOp{content: slices.Clone(large), at: half, gate: make(chan struct{})}
			if tt.wrong {
				op.content[size-1] = 'y'
			}
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(op); err != nil {
				t.Fatal(err)
			}
			target := reassemble.TargetOf(st.Identity().Digests(large))
			if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: target, Op: "held@1", Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{}}); err != nil {
				t.Fatal(err)
			}
			hs, total, small := []reassemble.Hash{target.ID}, int64(size), int64(0)
			for i := range 5 {
				d := st.PutBlob(bytes.Repeat([]byte{byte(i)}, 1000+i))
				hs, total, small = append(hs, d.ID), total+d.Size, small+d.Size
			}
			var mu sync.Mutex
			var reports []reassemble.Progress
			a := reassemble.New(st, reg, reassemble.WithProgressMin(tt.min), reassemble.WithProgressEvery(100*time.Millisecond), reassemble.WithObserver(func(e reassemble.Event) {
				if p, ok := e.(reassemble.Progress); ok && p.Op == "verifying" {
					mu.Lock()
					reports = append(reports, p)
					mu.Unlock()
				}
			}))
			t.Cleanup(func() { a.Close() })
			reported := func(done int64) (reassemble.Progress, bool) {
				mu.Lock()
				defer mu.Unlock()
				i := slices.IndexFunc(reports, func(p reassemble.Progress) bool { return p.Done == done })
				if i < 0 {
					return reassemble.Progress{}, false
				}
				return reports[i], true
			}
			failed := 0
			ended := make(chan error, 1)
			go func() {
				ended <- a.VerifyAll(context.Background(), hs, false, 2, func(_ reassemble.Hash, err error) {
					if err != nil {
						failed++
					}
				})
			}()
			want := small + half
			var last reassemble.TaskStatus
			deadline := time.Now().Add(10 * time.Second)
			for {
				rows := 0
				last = reassemble.TaskStatus{}
				for _, s := range a.Tasks() {
					switch {
					case s.Kind == "verifying":
						last = s
					case s.Kind == "verify" && s.Parent == 0:
						rows++
					}
				}
				ev, ok := reported(want)
				if last.Done == want && ok {
					if last.ETA <= 0 || ev.ETA <= 0 || rows != tt.rows {
						t.Errorf("held: %+v, reported %+v, %d rows, want %d", last, ev, rows, tt.rows)
					}
					break
				}
				if last.Done > want || time.Now().After(deadline) {
					t.Errorf("held: %+v, want %d done, and reported (%v)", last, want, ok)
					break
				}
				time.Sleep(time.Millisecond)
			}
			close(op.gate)
			if err := <-ended; err != nil || (failed == 1) != tt.wrong {
				t.Errorf("%v, %d failed", err, failed)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, p := range reports {
				if p.Done > total || p.Total != total {
					t.Errorf("reported %d of %d, total %d", p.Done, p.Total, total)
				}
			}
			if p := reports[len(reports)-1]; p.Done != total {
				t.Errorf("ended at %d of %d", p.Done, total)
			}
		})
	}
}

package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// negateOp gives its input with every bit turned over, noting the first byte of each it builds.
type negateOp struct {
	mu    sync.Mutex
	built []byte
	gate  chan struct{} // builds wait for it, if set
}

func (*negateOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "negate", Version: 1} }
func (*negateOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1 << 30} }
func (*negateOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (o *negateOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, _ int64, w io.Writer) error {
	r, err := in[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	b = flipped(b)
	o.mu.Lock()
	o.built = append(o.built, b[0])
	gate := o.gate
	o.mu.Unlock()
	if gate != nil {
		<-gate
	}
	_, err = w.Write(b)
	return err
}

func (o *negateOp) take() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	slices.Sort(o.built)
	s := string(o.built)
	o.built = nil
	return s
}

func flipped(b []byte) []byte {
	b = slices.Clone(b)
	for i := range b {
		b[i] = ^b[i]
	}
	return b
}

// TestVerifyIngested verifies containers of parts that share some: a part is named by its letter,
// upper case for one large enough to be remembered.
func TestVerifyIngested(t *testing.T) {
	content := func(part rune) []byte {
		n := 1000
		if part < 'a' {
			n = 2 << 20
		}
		return bytes.Repeat([]byte{byte(part)}, n)
	}
	type step struct {
		parts  string                                                                     // of the container verified
		change func(t *testing.T, st *memstore.Store, leaf func(rune) reassemble.Digests) // before it
		// built is the first byte of each part built, 0xff of one gone wrong: a failure is looked
		// into by building all again.
		built   string
		wantErr string
	}
	// wrong replaces a part's leaf with other bytes under its name.
	wrong := func(part rune) func(*testing.T, *memstore.Store, func(rune) reassemble.Digests) {
		return func(t *testing.T, st *memstore.Store, leaf func(rune) reassemble.Digests) {
			d := leaf(part)
			if err := st.TrashBlob(d.ID, "test"); err != nil {
				t.Fatal(err)
			}
			f, err := st.CreateTemp()
			if err != nil {
				t.Fatal(err)
			}
			f.Write(make([]byte, d.Size))
			if err := st.AdoptBlob(f, d); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tt := range []struct {
		name  string
		steps []step
	}{
		{"the same large parts", []step{{"aABC", nil, "ABCa", ""}, {"bABC", nil, "b", ""}, {"bCBA", nil, "b", ""}}},
		{"one new", []step{{"aABC", nil, "ABCa", ""}, {"aABCD", nil, "Da", ""}, {"ABCD", nil, "", ""}}},
		{"mostly new, so built whole", []step{{"aA", nil, "Aa", ""}, {"aABC", nil, "ABCa", ""}, {"ABC", nil, "", ""}}},
		{"a small part wrong", []step{{"aABC", nil, "ABCa", ""}, {"bABC", wrong('b'), "AABBCC\xff\xff\xff", "want"}}},
		{"a new part wrong", []step{{"aABC", nil, "ABCa", ""}, {"ABCD", wrong('D'), "AABBCC\xff\xff\xff", "want"}}},
		{"wrong the first time", []step{{"AB", wrong('A'), "BB\xff\xff", "want"}, {"AB", func(t *testing.T, st *memstore.Store, leaf func(rune) reassemble.Digests) {
			st.PutBlob(flipped(content('A'))) // repaired
		}, "AB", ""}}},
		{"stored otherwise since", []step{{"ABC", nil, "ABC", ""}, {"aABC", func(t *testing.T, st *memstore.Store, leaf func(rune) reassemble.Digests) {
			st.PutBlob(content('A')) // now read, not built
		}, "a", ""}}},
		{"lost since", []step{{"ABC", nil, "ABC", ""}, {"aABC", func(t *testing.T, st *memstore.Store, leaf func(rune) reassemble.Digests) {
			if err := st.TrashBlob(leaf('B').ID, "test"); err != nil {
				t.Fatal(err)
			}
		}, "", "cannot be built"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, op := memstore.New(), &negateOp{}
			a, container, leaf := containers(t, st, op, content)
			for i, s := range tt.steps {
				id := container(s.parts)
				if s.change != nil {
					s.change(t, st, leaf)
				}
				d, err := a.VerifyIngested(t.Context(), id)
				if s.wantErr == "" && (err != nil || d.ID != id) || s.wantErr != "" && (err == nil || !strings.Contains(err.Error(), s.wantErr)) {
					t.Errorf("step %d: %v, error %v, want %q", i, d.ID, err, s.wantErr)
				}
				if got := op.take(); got != s.built {
					t.Errorf("step %d built %q, want %q", i, got, s.built)
				}
			}
			if got := a.Tasks(); len(got) != 0 {
				t.Errorf("left: %+v", got)
			}
		})
	}
}

// containers gives an archive on st, and what stores a container of parts, each flipped from a leaf.
func containers(t *testing.T, st *memstore.Store, op *negateOp, content func(rune) []byte) (*reassemble.Archive, func(string) reassemble.Hash, func(rune) reassemble.Digests) {
	reg := reassemble.NewRegistry()
	for _, o := range []reassemble.Op{op, splice.Op{}} {
		if err := reg.RegisterOp(o); err != nil {
			t.Fatal(err)
		}
	}
	put := func(target reassemble.Digests, op string, params string, in []reassemble.InputSpec) {
		if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(target), Op: op, Params: json.RawMessage(params), Inputs: in}); err != nil {
			t.Fatal(err)
		}
	}
	leaf := func(part rune) reassemble.Digests { return st.Identity().Digests(flipped(content(part))) }
	a := reassemble.New(st, reg) // not newArchive: some leave what cannot be built
	t.Cleanup(func() { a.Close() })
	return a, func(parts string) reassemble.Hash {
		var all []byte
		var in []reassemble.InputSpec
		var segs []string
		for i, p := range parts {
			b := content(p)
			d := st.Identity().Digests(b)
			if rs, err := st.Recipes(d.ID); err != nil {
				t.Fatal(err)
			} else if len(rs) == 0 {
				l := st.PutBlob(flipped(b))
				put(d, "negate@1", "{}", []reassemble.InputSpec{reassemble.RefTo(l.ID, l.Size)})
			}
			all, in = append(all, b...), append(in, reassemble.RefTo(d.ID, d.Size))
			segs = append(segs, fmt.Sprintf("[%d,0,%d]", i, d.Size))
		}
		d := st.Identity().Digests(all)
		put(d, "splice@1", `{"segments":[`+strings.Join(segs, ",")+`]}`, in)
		return d.ID
	}, leaf
}

// TestVerifyIngestedAtOnce verifies two containers of the same parts at once: the second waits for
// those the first is building, and builds them itself if the first is stopped.
func TestVerifyIngestedAtOnce(t *testing.T) {
	for _, tt := range []struct {
		name string
		stop bool
		want string // built in all
	}{
		{"built once", false, "AB"},
		{"the first is stopped", true, "AABB"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, op := memstore.New(), &negateOp{gate: make(chan struct{})}
			a, container, _ := containers(t, st, op, func(p rune) []byte { return bytes.Repeat([]byte{byte(p)}, 2<<20) })
			x, y := container("AB"), container("BA")
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			first, second := make(chan error, 1), make(chan error, 1)
			go func() { _, err := a.VerifyIngested(ctx, x); first <- err }()
			until(t, func() bool { op.mu.Lock(); defer op.mu.Unlock(); return len(op.built) > 0 })
			go func() { _, err := a.VerifyIngested(t.Context(), y); second <- err }()
			until(t, func() bool {
				return slices.ContainsFunc(a.Tasks(), func(s reassemble.TaskStatus) bool { return s.Kind == "verify" && s.Name == y.String() })
			})
			select {
			case err := <-second:
				t.Fatalf("the second did not wait: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			if tt.stop {
				stop()
			} else {
				elsewhere := func(h reassemble.Hash) bool {
					return slices.ContainsFunc(a.Ops(), func(o reassemble.OpStatus) bool { return o.Object == h.String() && o.Elsewhere })
				}
				until(t, func() bool { return elsewhere(y) })
				if elsewhere(x) {
					t.Error("the first, which builds them, is said to wait for another")
				}
			}
			close(op.gate)
			if err := <-first; (err != nil) != tt.stop {
				t.Errorf("the first: %v", err)
			}
			if err := <-second; err != nil {
				t.Errorf("the second: %v", err)
			}
			if got := op.take(); got != tt.want && !(tt.stop && len(got) >= 3) { // the first may be stopped before its second part
				t.Errorf("built %q, want %q", got, tt.want)
			}
		})
	}
}

func until(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never happened")
		}
	}
}

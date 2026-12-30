//go:build linux || darwin

package mount

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// TestPacked asks of a pack held up at one file what became of another.
func TestPacked(t *testing.T) {
	st, err := fsstore.Open(newStore(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	noise := func(seed uint64, n int) []byte {
		b, rng := make([]byte, n), rand.New(rand.NewPCG(seed, 1))
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	old := noise(1, 1<<20)
	was, now, other := st.Identity().Sum(old), st.Identity().Sum(append(bytes.Clone(old), "more"...)), st.Identity().Sum(noise(2, 300<<10))
	held, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	a := reassemble.New(st, builtin.Registry(), reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
		if s, ok := e.(reassemble.TaskStarted); ok && s.Status.Kind == "pack" && s.Status.Name == other.String() {
			once.Do(func() { close(held) })
			<-release
		}
	}))
	defer a.Close()
	for _, f := range []struct {
		ref  string
		in   map[string][]byte
		self reassemble.Hash
	}{
		{"in/v1.tar", map[string][]byte{"lib/app": old}, was},
		{"in/v2.tar", map[string][]byte{"lib/app": append(bytes.Clone(old), "more"...)}, now},
		{"inside", map[string][]byte{"./other": noise(2, 300<<10)}, other},
	} {
		d, err := a.Ingest(t.Context(), bytes.NewReader(tarOf(t, f.in)), reassemble.Hint{Path: f.ref})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef(f.ref, d.ID); err != nil {
			t.Fatal(err)
		}
	}
	d, err := openDrops(st, a, Options{Prefix: "in", Settle: time.Hour, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer d.lock.Close()
	h := d.admin(t.Context(), "")
	ask := func(task uint64, at int64) (int, webPacked) {
		t.Helper()
		w, p := httptest.NewRecorder(), webPacked{}
		h.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/api/mount/packed?task=%d&at=%d", task, at), nil))
		if w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code, p
	}
	packed := make(chan error, 1)
	go func() {
		_, err := a.Pack(t.Context())
		packed <- err
	}()
	<-held
	var task uint64
	got := map[string]webPacked{}
	for end := time.Now().Add(30 * time.Second); got[was.String()].Outcome != "delta"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no delta: %+v", got)
		}
		for _, c := range a.Chunks(nil) {
			if c.Kind != "packing" {
				continue
			}
			task = c.ID
			for i := range c.Ends {
				code, p := ask(task, c.Ends[i]-1)
				if code != 200 {
					t.Fatalf("cell %d: %d", i, code)
				}
				got[p.ID] = p
			}
		}
	}
	kept := got[was.String()].Kept
	if kept <= 0 || kept > 10<<10 {
		t.Errorf("the delta is %d bytes", kept)
	}
	for _, want := range []webPacked{
		{webFound{ID: was.String(), Name: "lib/app", File: "v1.tar"}, 1 << 20, "delta", kept, &webFound{ID: now.String(), Name: "lib/app", File: "v2.tar"}},
		{webFound{ID: other.String(), Name: "./other", File: "inside"}, 300 << 10, "pending", 0, nil}, // not under the prefix
	} {
		if g := got[want.ID]; !reflect.DeepEqual(g, want) {
			t.Errorf("%+v, want %+v", g, want)
		}
	}
	s, err := d.status("")
	if err != nil || len(s.Tasks) != 1 || s.Tasks[0].Packed == nil || s.Tasks[0].Packed.Deltas != 1 || s.Tasks[0].Packed.Was != 1<<20 || s.Tasks[0].Packed.Now != kept {
		t.Errorf("the pack's line: %+v, %v", s.Tasks, err)
	}
	for _, at := range []int64{-1, 1 << 40} {
		if code, _ := ask(task, at); code != 404 {
			t.Errorf("at %d: %d, want 404", at, code)
		}
	}
	close(release)
	if err := <-packed; err != nil {
		t.Fatal(err)
	}
	if code, _ := ask(task, 0); code != 404 {
		t.Errorf("once ended: %d, want 404", code)
	}
}

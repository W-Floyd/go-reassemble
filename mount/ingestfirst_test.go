//go:build linux || darwin

package mount

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// TestIngestFirst stores two files, one at a time, the first held as it begins to be verified: the
// second is ingested meanwhile, unless too much is unchecked already.
func TestIngestFirst(t *testing.T) {
	for _, tt := range []struct {
		name         string
		maxUnchecked int64
		minFree      float64
		ingested     int // when the first is let go
	}{
		{"room", 1 << 30, 1, 2},
		{"room for one", 3000, 1, 2},
		{"too much unchecked", 2999, 1, 1},
		{"disk full", 1 << 30, 1e30, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, err := fsstore.Open(newStore(t))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			ingested, verifying, goOn := make(chan string, 2), make(chan string, 2), make(chan struct{})
			a := reassemble.New(st, builtin.Registry(), reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
				switch e := e.(type) {
				case reassemble.TaskEnded:
					if e.Status.Kind == "storing" {
						ingested <- e.Status.Name
					}
				case reassemble.TaskStarted:
					if e.Status.Kind == "verifying" {
						verifying <- e.Status.Name
						<-goOn
					}
				}
			}))
			defer a.Close()
			d, err := openDrops(st, a, Options{Ingests: 1, Logf: t.Logf, maxUnchecked: tt.maxUnchecked, minFree: tt.minFree})
			if err != nil {
				t.Fatal(err)
			}
			defer d.lock.Close()
			for i, n := range []string{"a", "b"} {
				if err := os.WriteFile(filepath.Join(d.spool, n), []byte(strings.Repeat(n, 3000)), 0o644); err != nil {
					t.Fatal(err)
				}
				d.waiting[n] = &drop{name: n, due: time.Now().Add(time.Duration(i-2) * time.Second)}
			}
			ctx, cancel := context.WithCancel(t.Context())
			worked := make(chan struct{})
			go func() { d.work(ctx); close(worked) }()
			defer func() { cancel(); <-worked }()
			recv := func(c chan string, want string) {
				t.Helper()
				select {
				case n := <-c:
					if n != want {
						t.Fatalf("%s, want %s", n, want)
					}
				case <-time.After(20 * time.Second):
					t.Fatalf("no %s", want)
				}
			}
			recv(ingested, "a")
			recv(verifying, "a")
			if tt.ingested == 2 {
				recv(ingested, "b")
			} else {
				time.Sleep(200 * time.Millisecond)
				if len(ingested) > 0 {
					t.Error("b was ingested before a was checked")
				}
			}
			d.mu.RLock()
			s := d.waiting["a"].state()
			d.mu.RUnlock()
			if s != "checking" {
				t.Errorf("a is %s, want checking", s)
			}
			if _, err := st.Ref("a"); err == nil {
				t.Error("a has its ref before it is checked")
			}
			close(goOn)
			for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				d.mu.RLock()
				n, checking, unchecked := len(d.waiting)+d.running, d.checking, d.unchecked
				d.mu.RUnlock()
				if n == 0 {
					if checking != 0 || unchecked != 0 {
						t.Errorf("all stored, but %d files, %d bytes unchecked", checking, unchecked)
					}
					break
				}
				if time.Now().After(end) {
					t.Fatal("not stored")
				}
			}
			for _, n := range []string{"a", "b"} {
				if h, err := st.Ref(n); err != nil || h != reassemble.DefaultHash.Sum([]byte(strings.Repeat(n, 3000))) {
					t.Errorf("%s: %s, %v", n, h, err)
				}
			}
		})
	}
}

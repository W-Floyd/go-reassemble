//go:build linux || darwin

package mount

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// TestFinishFirst stores two files, the first held as it begins to be verified: the second is begun
// meanwhile only if the first leaves cores idle, and there is room.
func TestFinishFirst(t *testing.T) {
	for _, tt := range []struct {
		name     string
		ingests  int
		spare    bool
		ingested int // when the first is let go
	}{
		{"cores idle", 2, true, 2},
		{"cores busy", 2, false, 1},
		{"no room", 1, true, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, err := fsstore.Open(newStore(t))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			ingested, verifying, goOn := make(chan string, 2), make(chan string, 2), make(chan struct{})
			var checking atomic.Bool
			a := reassemble.New(st, builtin.Registry(), reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
				switch e := e.(type) {
				case reassemble.TaskEnded:
					if e.Status.Kind == "storing" {
						ingested <- e.Status.Name
					}
				case reassemble.TaskStarted:
					if e.Status.Kind == "verifying" {
						checking.Store(true)
						verifying <- e.Status.Name
						<-goOn
					}
				}
			}))
			defer a.Close()
			d, err := openDrops(st, a, Options{Ingests: tt.ingests, Logf: t.Logf, spare: func() (bool, time.Duration) { return tt.spare && checking.Load(), time.Millisecond }})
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
			letGo := sync.OnceFunc(func() { close(goOn) })
			defer func() { letGo(); cancel(); <-worked }()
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
			s := d.state(d.waiting["a"])
			d.mu.RUnlock()
			if s != "checking" {
				t.Errorf("a is %s, want checking", s)
			}
			if _, err := st.Ref("a"); err == nil {
				t.Error("a has its ref before it is checked")
			}
			letGo()
			for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				d.mu.RLock()
				n := len(d.waiting) + d.running
				d.mu.RUnlock()
				if n == 0 {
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

// TestSpare: another file is begun once a quarter of the cores were idle for 10 s, none of it while
// something stored was checked.
func TestSpare(t *testing.T) {
	const s = time.Second
	start := time.Now()
	for _, tt := range []struct {
		name          string
		at, used      time.Duration
		checked       time.Duration // 0: never
		ok            bool
		wait          time.Duration
		since, before time.Duration // when it counts from next, and what was used by then
	}{
		{"too soon", 4 * s, 0, 0, false, 6 * s, 0, 0},
		{"idle", 10 * s, 59 * s, 0, true, 10 * s, 10 * s, 59 * s},
		{"busy", 10 * s, 60 * s, 0, false, 10 * s, 10 * s, 60 * s},
		{"idle, checked before", 10 * s, 1 * s, -s, true, 10 * s, 10 * s, 1 * s},
		{"idle, checking", 10 * s, 1 * s, 10 * s, false, 10 * s, 10 * s, 1 * s},
		{"idle, checked meanwhile", 10 * s, 1 * s, 2 * s, false, 10 * s, 10 * s, 1 * s},
	} {
		d := &drops{usedAt: start}
		var checked time.Time
		if tt.checked != 0 {
			checked = start.Add(tt.checked)
		}
		ok, wait := d.spareAt(start.Add(tt.at), tt.used, 8, checked)
		if ok != tt.ok || wait != tt.wait || d.usedAt.Sub(start) != tt.since || d.used != tt.before {
			t.Errorf("%s: %v, %v, from %v at %v; want %v, %v, %v, %v", tt.name, ok, wait, d.usedAt.Sub(start), d.used, tt.ok, tt.wait, tt.since, tt.before)
		}
	}
}

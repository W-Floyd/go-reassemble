//go:build unix

package builtin

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/killpoint"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

const (
	killedDir  = "REASSEMBLE_TEST_KILLED_DIR" // a child's store
	killedArgs = "REASSEMBLE_TEST_KILLED"     // its name, seed, operations, and the write it dies at
	killedSeed = "REASSEMBLE_TEST_SEED"       // of TestKilled, to run one again
)

// TestKilled does what a store's users do, in random order, in processes killed at a random
// write, one at a time or two at once. After each, whatever a ref names, or named within the
// retention, builds, and no ref set or deleted is lost. It covers the death of a process, and
// not of the machine, whose unsynced writes go too.
func TestKilled(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	if s := os.Getenv(killedSeed); s != "" {
		var err error
		if seed, err = strconv.ParseUint(s, 10, 64); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%s=%d runs these again, but for the timing of what runs at once", killedSeed, seed)
	stores, rounds := 4, 10
	if testing.Short() {
		stores, rounds = 1, 4
	}
	for i := range stores {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			rnd := rand.New(rand.NewPCG(seed, uint64(i)))
			dir := filepath.Join(t.TempDir(), "store")
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			refs := map[string]map[string]string{"a": {}, "b": {}} // by child, as it said
			killed := 0
			for round := range rounds {
				names := []string{"a", "b"}[:1+rnd.IntN(2)]
				type child struct {
					cmd *exec.Cmd
					out bytes.Buffer
				}
				var cs []*child
				for _, name := range names {
					at := int64(1) << rnd.IntN(10)
					at += rnd.Int64N(at)
					c := &child{cmd: exec.Command(os.Args[0], "-test.run=^TestKilledChild$", "-test.v")}
					c.cmd.Env = append(os.Environ(), killedDir+"="+dir, fmt.Sprintf("%s=%s %d %d %d", killedArgs, name, rnd.Uint64(), 3+rnd.IntN(10), at))
					c.cmd.Stdout, c.cmd.Stderr = &c.out, &c.out
					if err := c.cmd.Start(); err != nil {
						t.Fatal(err)
					}
					cs = append(cs, c)
				}
				pending := map[string][2]string{} // a ref's hash before and after what was not finished
				for i, c := range cs {
					err := c.cmd.Wait()
					if p := os.Getenv("KOUT"); p != "" {
						f, _ := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
						f.Write(c.out.Bytes())
						f.Close()
					}
					if p := os.Getenv("KOUT"); p != "" {
						f, _ := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
						f.Write(c.out.Bytes())
						f.Close()
					}
					var ee *exec.ExitError
					if errors.As(err, &ee) && ee.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL {
						killed++
					} else if err != nil {
						t.Fatalf("round %d: %v\n%s", round, err, c.out.String())
					}
					said := refs[names[i]]
					sc := bufio.NewScanner(&c.out)
					for sc.Scan() {
						f := strings.Fields(sc.Text())
						if len(f) != 4 || f[0] != "REF" {
							continue
						}
						if f[1] == "did" {
							delete(pending, f[2])
							said[f[2]] = f[3]
						} else {
							pending[f[2]] = [2]string{said[f[2]], f[3]}
						}
					}
				}
				want := map[string]string{}
				for _, said := range refs {
					maps.Copy(want, said)
				}
				checkSurvived(t, dir, want, pending)
				if t.Failed() {
					for _, c := range cs {
						t.Logf("round %d: %s", round, c.cmd.Env[len(c.cmd.Env)-1])
					}
					return
				}
				for name := range pending { // whichever it was
					refs[name[:1]][name] = want[name]
				}
			}
			t.Logf("%d of the processes were killed", killed)
		})
	}
}

// checkSurvived opens the store and checks its refs are want's, or for those in pending
// either of two, which it makes want's; and that all they name, or named, builds.
func checkSurvived(t *testing.T, dir string, want map[string]string, pending map[string][2]string) {
	t.Helper()
	ctx := context.Background()
	st, err := fsstore.Open(dir)
	if err != nil {
		t.Error(err)
		return
	}
	defer st.Close()
	a := reassemble.New(st, Registry(), reassemble.WithRangeCache(0), reassemble.WithBuildCache(0))
	defer a.Close()
	refs, err := st.Refs()
	if err != nil {
		t.Error(err)
		return
	}
	named := func(name string) string {
		if h, ok := refs[name]; ok {
			return h.String()
		}
		return "-"
	}
	for name, p := range pending {
		if got := named(name); got != p[1] && got != p[0] && !(p[0] == "" && got == "-") {
			t.Errorf("ref %s is %s, being changed from %s to %s", name, got, p[0], p[1])
		}
		want[name] = named(name)
	}
	for name, h := range want {
		if got := named(name); got != h {
			t.Errorf("ref %s is %s, was set to %s", name, got, h)
		}
	}
	hs := map[reassemble.Hash]string{}
	for name, h := range refs {
		hs[h] = name
	}
	log, err := st.RefLog()
	if err != nil {
		t.Error(err)
		return
	}
	for _, c := range log {
		if c.Kept {
			hs[c.Old] = c.Name + ", once"
		}
	}
	for h, name := range hs {
		if _, err := a.Verify(ctx, h, false); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestKilledChild is TestKilled's processes.
func TestKilledChild(t *testing.T) {
	dir := os.Getenv(killedDir)
	if dir == "" {
		t.Skip("run by TestKilled")
	}
	var name string
	var seed uint64
	var n int
	var dieAt, writes atomic.Int64
	var at int64
	if _, err := fmt.Sscan(os.Getenv(killedArgs), &name, &seed, &n, &at); err != nil {
		t.Fatal(err)
	}
	dieAt.Store(at)
	killpoint.Hook = func() {
		if writes.Add(1) == dieAt.Load() {
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
	rnd := rand.New(rand.NewPCG(seed, 0))
	st, err := fsstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	opts := []reassemble.Option{reassemble.WithDeltaMin(1 << 10), reassemble.WithConcurrency(2)}
	open := func(reg *reassemble.Registry) *reassemble.Archive { return reassemble.New(st, reg, opts...) }
	a := open(Registry())
	defer func() { a.Close() }()
	whole := open(noAnalyzers(t)) // stores what a rescan then decomposes
	defer whole.Close()
	check := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	// ref does set or delete r, saying so before and after.
	ref := func(r string, h *reassemble.Hash) {
		to := "-"
		if h != nil {
			to = h.String()
		}
		fmt.Printf("\nREF does %s %s\n", r, to)
		if h != nil {
			err = st.SetRef(r, *h)
		} else if err = st.DeleteRef(r); errors.Is(err, reassemble.ErrNotFound) {
			err = nil
		}
		check("ref", err)
		fmt.Printf("\nREF did %s %s\n", r, to)
	}
	ops := []struct {
		name   string
		weight int
		do     func()
	}{
		{"ingest", 6, func() {
			by := a
			if rnd.IntN(3) == 0 {
				by = whole
			}
			d, err := by.Ingest(ctx, bytes.NewReader(release(t, rnd)), reassemble.Hint{Path: "r.tar"})
			check("ingest", err)
			ref(fmt.Sprintf("%s%d", name, rnd.IntN(4)), &d.ID)
			check("unpin", errors.Join(a.ReleasePins(), whole.ReleasePins()))
		}},
		{"delete a ref", 2, func() { ref(fmt.Sprintf("%s%d", name, rnd.IntN(4)), nil) }},
		{"rescan", 1, func() { _, err := a.Rescan(ctx); check("rescan", err) }},
		{"prove", 1, func() { _, err := a.Prove(ctx); check("prove", err) }},
		{"pack", 2, func() { _, err := a.Pack(ctx); check("pack", err) }},
		{"gc", 3, func() {
			_, err := a.GC(ctx, reassemble.GCOptions{PruneRecipes: rnd.IntN(2) == 0, PruneSuperseded: rnd.IntN(2) == 0})
			check("gc", err)
		}},
		{"time", 3, func() {
			db, err := sql.Open("sqlite", filepath.Join(dir, "store.db")+"?_pragma=busy_timeout(60000)")
			check("time", err)
			defer db.Close()
			_, err = db.Exec(`UPDATE clock SET aged = aged + ?`, int64(reassemble.DefaultRetention)*int64(1+rnd.IntN(4))/3)
			check("time", err)
		}},
		{"purge", 4, func() {
			rep, err := a.Purge(ctx, reassemble.PurgeOptions{Rebuild: rnd.IntN(2) == 0})
			if err != nil {
				t.Fatalf("purge: %+v: %v", rep, err)
			}
			t.Logf("purged %+v", rep)
		}},
		{"sweep", 2, func() { _, err := a.Sweep(ctx, reassemble.SweepOptions{}); check("sweep", err) }},
		{"restore", 1, func() {
			var hs []reassemble.Hash
			check("trash", st.Trash(ctx, func(x reassemble.Trashed) error { hs = append(hs, x.Object); return nil }))
			if len(hs) > 0 {
				_, err := a.Restore(ctx, []reassemble.Hash{hs[rnd.IntN(len(hs))]})
				check("restore", err)
			}
		}},
		{"restore since", 1, func() {
			rep, err := a.RestoreSince(ctx, time.Now().Add(-time.Duration(rnd.IntN(5000))*time.Millisecond))
			check("restore since", err)
			if len(rep.Damaged) > 0 {
				t.Fatalf("damaged in trash: %+v", rep.Damaged)
			}
		}},
		{"restore missing", 1, func() {
			rep, err := a.RestoreMissing(ctx)
			check("restore missing", err)
			if len(rep.Damaged)+len(rep.Lost) > 0 {
				t.Fatalf("missing: %+v", rep)
			}
		}},
		{"reopen", 1, func() { check("close", a.Close()); a = open(Registry()) }},
	}
	total := 0
	for _, o := range ops {
		total += o.weight
	}
	for range n {
		k := rnd.IntN(total)
		i := slices.IndexFunc(ops, func(o struct {
			name   string
			weight int
			do     func()
		}) bool {
			k -= o.weight
			return k < 0
		})
		t.Log(ops[i].name)
		ops[i].do()
	}
}

// release is a tar of a few files, each one of a few versions, near alike, some of them
// compressed: releases share members, and their versions make deltas.
func release(t *testing.T, rnd *rand.Rand) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for f := range 5 {
		if rnd.IntN(4) == 0 {
			continue
		}
		data := make([]byte, 20000*(f+1))
		body := rand.New(rand.NewPCG(uint64(f), 7))
		for i := range data {
			if data[i] = byte(body.Uint32()); f%2 == 1 { // compressible
				data[i] &= 3
			}
		}
		copy(data[rnd.IntN(3)*5000:], "edited")
		name := fmt.Sprintf("f%d", f)
		if f == 1 {
			var z bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&z, 6)
			zw.Write(data)
			zw.Close()
			name, data = name+".gz", z.Bytes()
		}
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(w, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

//go:build unix

package builtin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/killpoint"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

const (
	joinDir = "REASSEMBLE_TEST_JOIN_DIR" // the child's store
	joinAt  = "REASSEMBLE_TEST_JOIN_AT"  // the write it dies at
	joinTmp = "REASSEMBLE_TEST_JOIN_TMP" // set, it dies once it has scratch files
	joinDel = "REASSEMBLE_TEST_JOIN_DEL" // set, it destroys the parts
)

func splitParts() ([][]byte, []byte) {
	inner := makeTar([]file{{"bin/tool", rnd(320, 300_000)}, {"notes", text(321, 900_000)}})
	return splitZip([]file{{"x.tar", inner}}, splitOpts{zip64: true}, every(50_000)), inner
}

func partHashes(parts [][]byte) (hs []reassemble.Hash) {
	for _, p := range parts {
		hs = append(hs, reassemble.DefaultHash.Sum(p))
	}
	return hs
}

// TestJoinKilled kills a Join at each write in turn: the store is then sound, and Join run
// again ends as if it had not been.
func TestJoinKilled(t *testing.T) {
	t.Run("trashing", func(t *testing.T) { t.Parallel(); joinKilled(t, "") })
	t.Run("destroying", func(t *testing.T) { t.Parallel(); joinKilled(t, "1") })
}

func joinKilled(t *testing.T, del string) {
	ctx := context.Background()
	parts, inner := splitParts()
	hs := partHashes(parts)
	whole := reassemble.DefaultHash.Sum(bytes.Join(parts, nil))
	from := filepath.Join(t.TempDir(), "s")
	st, err := fsstore.Init(from)
	if err != nil {
		t.Fatal(err)
	}
	a := newArchive(t, st, Registry())
	for i, p := range parts {
		d, err := a.Ingest(ctx, bytes.NewReader(p), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetRef(fmt.Sprintf("parts/%04d", i), d.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(a.ReleasePins(), a.Close(), st.Close()); err != nil {
		t.Fatal(err)
	}
	killed := 0
	for at := 1; ; at++ {
		if at > 12 { // most writes are of parts let go
			at += at / 6
		}
		dir := filepath.Join(t.TempDir(), "s")
		if err := os.CopyFS(dir, os.DirFS(from)); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestJoinKilledChild$", "-test.v")
		cmd.Env = append(os.Environ(), joinDir+"="+dir, joinAt+"="+strconv.Itoa(at), joinDel+"="+del)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		died := errors.As(err, &ee) && ee.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL
		if err != nil && !died {
			t.Fatalf("killed at %d: %v\n%s", at, err, out)
		}
		st, err := fsstore.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		a := newArchive(t, st, Registry())
		verify := func(hs ...reassemble.Hash) {
			t.Helper()
			for _, h := range hs {
				if _, err := a.Verify(ctx, h, false); err != nil {
					t.Errorf("killed at %d: %v", at, err)
				}
			}
		}
		verify(hs...)
		if _, err := a.GC(ctx, reassemble.GCOptions{}); err != nil {
			t.Fatal(err)
		}
		var opts reassemble.JoinOptions
		if del != "" {
			opts.Destroy = hs
		}
		j, err := a.Join(ctx, hs, reassemble.Hint{Path: "x.zip"}, opts)
		if err != nil || j.ID != whole {
			t.Fatalf("killed at %d: join again: %+v, %v", at, j, err)
		}
		if i := slices.IndexFunc(append(hs, whole), func(h reassemble.Hash) bool { _, err := st.BlobSize(h); return err == nil }); i >= 0 {
			t.Errorf("killed at %d: %d is still a blob", at, i)
		}
		verify(append(hs, whole, reassemble.DefaultHash.Sum(inner))...)
		if got := trashedBlobs(t, st); del == "" && len(got) != len(hs) || del != "" && len(got) != 0 {
			t.Errorf("killed at %d: %d of %d parts in trash", at, len(got), len(hs))
		}
		if err := errors.Join(a.Close(), st.Close()); err != nil {
			t.Fatal(err)
		}
		if got := onDisk(t, dir, hs); del != "" && len(got) != 0 {
			t.Errorf("killed at %d: files left of parts destroyed: %v", at, got)
		}
		if !died {
			break
		}
		killed++
	}
	if killed < 10 {
		t.Errorf("killed only %d times", killed)
	}
	t.Logf("killed %d times", killed)
}

// scratch is the files of LargeBlob bytes or more under dir.
func scratch(t *testing.T, dir string) (out []string) {
	if err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) { // gone since it was listed
			return nil
		} else if err != nil || e.IsDir() {
			return err
		}
		if fi, err := e.Info(); err == nil && fi.Size() >= fsstore.LargeBlob {
			out = append(out, p)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	return out
}

// TestJoinKilledScratch kills a Join that has scratch files: they are gone once the store is
// opened, at once, or before the next Join of one open all along, whose own stay.
func TestJoinKilledScratch(t *testing.T) {
	ctx := context.Background()
	parts, _ := splitParts()
	hs := partHashes(parts)
	for _, how := range []string{"opened again", "open already"} {
		t.Run(how, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "s")
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			a := newArchive(t, st, Registry())
			for i, p := range parts {
				d, err := a.Ingest(ctx, bytes.NewReader(p), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				if err := st.SetRef(fmt.Sprintf("parts/%04d", i), d.ID); err != nil {
					t.Fatal(err)
				}
			}
			mine := filepath.Join(st.TempDir(), "mine") // no lock on it
			if err := os.WriteFile(mine, make([]byte, fsstore.LargeBlob), 0o600); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(mine)
			cmd := exec.Command(os.Args[0], "-test.run=^TestJoinKilledChild$", "-test.v")
			cmd.Env = append(os.Environ(), joinDir+"="+dir, joinAt+"=0", joinTmp+"=1", joinDel+"=1")
			out, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("not killed: %v\n%s", err, out)
			}
			tmp := filepath.Join(dir, "tmp")
			if left := scratch(t, tmp); len(left) < 2 {
				t.Fatalf("scratch files once killed: %v", left)
			}
			if how == "opened again" {
				o, err := fsstore.Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer o.Close()
			} else if _, err := a.Join(ctx, hs[:1], reassemble.Hint{}, reassemble.JoinOptions{}); err == nil { // which writes none itself
				t.Fatal("one part joined")
			}
			if left := scratch(t, tmp); !slices.Equal(left, []string{mine}) {
				t.Errorf("left: %v, want %s alone", left, mine)
			}
			if j, err := a.Join(ctx, hs, reassemble.Hint{Path: "x.zip"}, reassemble.JoinOptions{Destroy: hs}); err != nil || j.Destroyed == 0 {
				t.Errorf("join again: %+v, %v", j, err)
			}
		})
	}
}

// dyingStore's process dies as a scratch file is about to go, if one of LargeBlob bytes is
// there: files go only under mu, so it still is once the process is dead.
type dyingStore struct {
	*fsstore.Store
	t  *testing.T
	mu *sync.Mutex
}

type dyingTemp struct {
	reassemble.TempFile
	s dyingStore
}

func (s dyingStore) BatchScope(fn func(reassemble.Store) error) error {
	return s.Store.BatchScope(func(v reassemble.Store) error { return fn(dyingStore{v.(*fsstore.Store), s.t, s.mu}) })
}

func (s dyingStore) CreateBlobTemp() (reassemble.TempFile, error) {
	f, err := s.Store.CreateBlobTemp()
	return dyingTemp{f, s}, err
}

func (s dyingStore) AdoptBlob(f reassemble.TempFile, d reassemble.Digests) error {
	t, ok := f.(dyingTemp)
	if !ok {
		return s.Store.AdoptBlob(f, d)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t.die()
	return s.Store.AdoptBlob(t.TempFile, d)
}

func (t dyingTemp) Discard() error {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	t.die()
	return t.TempFile.Discard()
}

func (t dyingTemp) die() {
	t.ReadAt(make([]byte, 1), 0) // writes out what it holds in memory
	if len(scratch(t.s.t, t.s.TempDir())) > 0 {
		syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	}
}

// TestJoinKilledChild is TestJoinKilled's process, and TestJoinKilledScratch's.
func TestJoinKilledChild(t *testing.T) {
	dir := os.Getenv(joinDir)
	if dir == "" {
		t.Skip("run by TestJoinKilled")
	}
	at, err := strconv.ParseInt(os.Getenv(joinAt), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	st, err := fsstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var rst reassemble.Store = st
	if os.Getenv(joinTmp) != "" {
		rst = dyingStore{st, t, new(sync.Mutex)}
	}
	a := newArchive(t, rst, Registry())
	parts, _ := splitParts()
	var writes atomic.Int64
	killpoint.Hook = func() {
		if writes.Add(1) == at {
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
	var opts reassemble.JoinOptions
	if os.Getenv(joinDel) != "" {
		opts.Destroy = partHashes(parts)
	}
	if _, err := a.Join(context.Background(), partHashes(parts), reassemble.Hint{Path: "x.zip"}, opts); err != nil {
		t.Fatal(err)
	}
}

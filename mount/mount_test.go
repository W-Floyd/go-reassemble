//go:build linux || darwin

package mount

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// storedIn is what is logged of a file stored.
var storedIn = regexp.MustCompile(` bytes\)? in `)

// mounted serves the store at store on dir until stop is called.
func mounted(t *testing.T, store, dir string, o Options) (st *fsstore.Store, stop func()) {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("no /dev/fuse")
	}
	st, err := fsstore.Open(store)
	if err != nil {
		t.Fatal(err)
	}
	a := reassemble.New(st, builtin.Registry())
	up := make(chan struct{})
	o.Ingests = max(o.Ingests, 2)
	said := o.Logf
	o.Logf = func(format string, args ...any) {
		if said != nil {
			said(format, args...)
		} else if s := fmt.Sprintf(format, args...); !strings.Contains(s, " mounted at ") && !storedIn.MatchString(s) && !strings.HasPrefix(s, "packed: ") {
			t.Error(s)
		}
	}
	logf := o.Logf
	o.Logf = func(format string, args ...any) {
		logf(format, args...)
		if strings.Contains(fmt.Sprintf(format, args...), " mounted at ") {
			close(up)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, st, a, dir, o) }()
	select {
	case <-up:
	case err := <-done:
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		a.Close()
		st.Close()
	}
	t.Cleanup(stop)
	return st, stop
}

func newStore(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	st, err := fsstore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	return dir
}

// settled waits until nothing is spooled.
func settled(t *testing.T, store string) {
	t.Helper()
	for end := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
		n := 0
		err := filepath.WalkDir(filepath.Join(store, "mount", "files"), func(_ string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				n++
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d files still spooled", n)
		}
	}
}

func tarOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for n, data := range files {
		if err := w.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	w.Close()
	return b.Bytes()
}

func TestDrop(t *testing.T) {
	store, dir := newStore(t), t.TempDir()
	st, stop := mounted(t, store, dir, Options{Prefix: "in"})
	rng := rand.New(rand.NewPCG(1, 2))
	member := make([]byte, 1<<20)
	for i := range member {
		member[i] = byte(rng.Uint32())
	}
	want := tarOf(t, map[string][]byte{"a": member})
	at := time.Unix(1_700_000_000, 123_456_789)
	p := filepath.Join(dir, "rel", "x.tar")
	if err := os.Mkdir(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
	settled(t, store)
	h, err := st.Ref("in/rel/x.tar")
	if err != nil {
		t.Fatal(err)
	}
	if rs, err := st.Recipes(h); err != nil || len(rs) == 0 {
		t.Errorf("not decomposed: %v", err)
	}
	if _, err := st.BlobSize(h); err == nil {
		t.Error("kept whole as well")
	}
	check := func() {
		t.Helper()
		if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, want) {
			t.Errorf("reads %d bytes, want %d: %v", len(got), len(want), err)
		}
		if fi, err := os.Stat(p); err != nil || !fi.ModTime().Equal(at) || fi.Mode().Perm() != 0o600 || fi.Size() != int64(len(want)) {
			t.Errorf("stat %v: %v", fi, err)
		}
	}
	check()
	if err := unix.Setxattr(p, "user.x", []byte("v"), 0); err != unix.ENOTSUP {
		t.Errorf("setxattr gives %v: as ENODATA, sed -i fails on it", err)
	}
	stop()
	_, _ = mounted(t, store, dir, Options{Prefix: "in"})
	check()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Errorf("deleted, stat gives %v", err)
	}
	if _, err := os.Stat(filepath.Dir(p)); err != nil {
		t.Errorf("its directory went too: %v", err)
	}
}

// TestWaiting stops a mount before it stores anything: the next one does.
func TestWaiting(t *testing.T) {
	store, dir := newStore(t), t.TempDir()
	_, stop := mounted(t, store, dir, Options{Settle: time.Hour})
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	stop()
	st, _ := mounted(t, store, dir, Options{})
	settled(t, store)
	if _, err := st.Ref("a"); err != nil {
		t.Error(err)
	}
}

// TestOpenAcross reads a file through a handle opened before it is stored, or deleted.
func TestOpenAcross(t *testing.T) {
	store, dir := newStore(t), t.TempDir()
	mounted(t, store, dir, Options{})
	p := filepath.Join(dir, "a")
	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	for _, stored := range []bool{false, true} {
		if err := os.WriteFile(p, want, 0o644); err != nil {
			t.Fatal(err)
		}
		if stored {
			settled(t, store)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		settled(t, store)
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if fi, err := f.Stat(); err != nil || fi.Size() != int64(len(want)) {
			t.Errorf("stored %v: stat %v: %v", stored, fi, err)
		}
		if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, want) {
			t.Errorf("stored %v: read %d bytes, want %d: %v", stored, len(got), len(want), err)
		}
		f.Close()
	}
}

// TestPack stops a mount before it packs: the next one does, and one with nothing new does not.
func TestPack(t *testing.T) {
	store, dir := newStore(t), t.TempDir()
	rng := rand.New(rand.NewPCG(3, 4))
	old := make([]byte, 1<<20)
	for i := range old {
		old[i] = byte(rng.Uint32())
	}
	files := map[string][]byte{"v1/app": old, "v2/app": append(bytes.Clone(old), "more"...)}
	_, stop := mounted(t, store, dir, Options{Pack: time.Hour})
	for _, n := range []string{"v1/app", "v2/app"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(n)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), files[n], 0o644); err != nil {
			t.Fatal(err)
		}
		settled(t, store)
	}
	stop()
	marker := filepath.Join(store, "mount", "unpacked")
	if _, err := os.Stat(marker); err != nil {
		t.Fatal(err)
	}
	st, _ := mounted(t, store, dir, Options{Pack: 20 * time.Millisecond})
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(marker); os.IsNotExist(err) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("not packed")
		}
	}
	tot, err := st.Totals()
	if err != nil {
		t.Fatal(err)
	}
	if tot.Bytes > int64(len(old))*5/4 {
		t.Errorf("two like files take %d bytes, packed", tot.Bytes)
	}
	for n, want := range files {
		if got, err := os.ReadFile(filepath.Join(dir, n)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: read %d bytes, want %d: %v", n, len(got), len(want), err)
		}
	}
}

// TestEmptyDirs makes directories no ref speaks for: they are kept, and go only when told to.
func TestEmptyDirs(t *testing.T) {
	store, dir := newStore(t), t.TempDir()
	_, stop := mounted(t, store, dir, Options{Prefix: "in"})
	at := func(n string) string { return filepath.Join(dir, n) }
	do := func(errs ...error) {
		t.Helper()
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
	}
	has := func(want ...string) {
		t.Helper()
		var got []string
		do(filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if rel, _ := filepath.Rel(dir, p); rel != "." {
				got = append(got, rel)
			}
			return err
		}))
		if !slices.Equal(got, want) {
			t.Errorf("has %q, want %q", got, want)
		}
	}
	do(os.Mkdir(at("a"), 0o755), os.MkdirAll(at("b/c"), 0o755))
	if err := os.Mkdir(at("a"), 0o755); !errors.Is(err, unix.EEXIST) {
		t.Errorf("made twice: %v", err)
	}
	has("a", "b", "b/c")
	do(unix.Rename(at("b"), at("d")), unix.Rename(at("a"), at("d/c")))
	has("d", "d/c")
	stop()
	_, _ = mounted(t, store, dir, Options{Prefix: "in"})
	has("d", "d/c")
	if err := os.Remove(at("d")); !errors.Is(err, unix.ENOTEMPTY) {
		t.Errorf("removed with a directory in it: %v", err)
	}
	do(os.WriteFile(at("d/c/f"), []byte("one"), 0o644))
	settled(t, store)
	if err := unix.Rmdir(at("d/c")); err != unix.ENOTEMPTY {
		t.Errorf("removed with a stored file in it: %v", err)
	}
	do(os.Remove(at("d/c/f")))
	has("d", "d/c")
	do(os.Remove(at("d/c")), os.Remove(at("d")))
	has()
}

// TestRenameMovesNoData renames what is stored, which must only move refs, and what is not yet,
// whose copy must be moved, not made again.
func TestRenameMovesNoData(t *testing.T) {
	one, two := bytes.Repeat([]byte("one"), 1<<16), bytes.Repeat([]byte("two"), 1<<16)
	for _, stored := range []bool{true, false} {
		for _, c := range []struct {
			what, from, to string
			want           map[string][]byte
		}{
			{"file", "x/a", "x/c", map[string][]byte{"x/c": one, "x/b": two}},
			{"to another directory", "x/a", "y/a", map[string][]byte{"y/a": one, "x/b": two}},
			{"over a file", "x/a", "x/b", map[string][]byte{"x/b": one}},
			{"directory", "x", "z", map[string][]byte{"z/a": one, "z/b": two}},
			{"directory into another", "x", "y/x", map[string][]byte{"y/x/a": one, "y/x/b": two}},
			{"directory over an empty one", "x", "y", map[string][]byte{"y/a": one, "y/b": two}},
		} {
			t.Run(fmt.Sprintf("%s, stored %v", c.what, stored), func(t *testing.T) {
				store, dir := newStore(t), t.TempDir()
				var stores atomic.Int32
				o := Options{Logf: func(format string, args ...any) {
					if storedIn.MatchString(fmt.Sprintf(format, args...)) {
						stores.Add(1)
					}
				}}
				if !stored {
					o.Settle = time.Hour
				}
				st, _ := mounted(t, store, dir, o)
				spooled := func(n string) string { return filepath.Join(store, "mount", "files", n) }
				if err := errors.Join(os.Mkdir(filepath.Join(dir, "x"), 0o755), os.Mkdir(filepath.Join(dir, "y"), 0o755),
					os.WriteFile(filepath.Join(dir, "x/a"), one, 0o644), os.WriteFile(filepath.Join(dir, "x/b"), two, 0o644)); err != nil {
					t.Fatal(err)
				}
				was := map[string]fs.FileInfo{}
				if stored {
					settled(t, store)
				} else {
					for n, b := range map[string][]byte{"x/a": one, "x/b": two} {
						fi, err := os.Stat(spooled(n))
						if err != nil {
							t.Fatal(err)
						}
						was[string(b)] = fi
					}
				}
				before := stores.Load()
				if want := int32(2); stored && before != want {
					t.Fatalf("counted %d files stored, want %d", before, want)
				}
				if err := unix.Rename(filepath.Join(dir, c.from), filepath.Join(dir, c.to)); err != nil {
					t.Fatal(err)
				}
				for n, want := range c.want {
					fi, err := os.Stat(spooled(n))
					if stored && !os.IsNotExist(err) {
						t.Errorf("%s was copied out of the store: %v", n, err)
					} else if !stored && (err != nil || !os.SameFile(fi, was[string(want)])) {
						t.Errorf("%s is not the copy there was: %v", n, err)
					}
					if stored {
						if h, err := st.Ref(n); err != nil || h != reassemble.DefaultHash.Sum(want) {
							t.Errorf("%s names %v: %v", n, h, err)
						}
					}
					if got, err := os.ReadFile(filepath.Join(dir, n)); err != nil || !bytes.Equal(got, want) {
						t.Errorf("%s: read %d bytes, want %d: %v", n, len(got), len(want), err)
					}
				}
				if _, err := os.Stat(filepath.Join(dir, c.from)); !os.IsNotExist(err) {
					t.Errorf("the old name gives %v", err)
				}
				if n := stores.Load() - before; n != 0 {
					t.Errorf("%d files stored again", n)
				}
			})
		}
	}
}

// TestLikeADirectory does the same random things to the mount and to a plain directory while
// files are stored under them, mounting anew now and then: they must stay the same.
func TestLikeADirectory(t *testing.T) {
	for seed := range uint64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { likeADirectory(t, seed) })
	}
}

// unix.Rename, as os.Rename itself refuses to replace a directory.
func likeADirectory(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 7))
	store, dir, plain := newStore(t), t.TempDir(), t.TempDir()
	o := Options{Settle: time.Duration(seed%3) * 5 * time.Millisecond, SkipVerify: seed%2 != 0, Ingests: 3}
	if seed%3 != 1 {
		o.Pack = 5 * time.Millisecond
	}
	_, stop := mounted(t, store, dir, o)
	name := func() string {
		s := []string{"a", "b", "c", "d"}[rng.IntN(4)]
		for rng.IntN(2) == 0 {
			s = filepath.Join([]string{"d", "e"}[rng.IntN(2)], s)
		}
		return s
	}
	data := func() []byte {
		b := make([]byte, rng.IntN(200_000))
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		if rng.IntN(2) == 0 {
			b = tarOf(t, map[string][]byte{"m": b})
		}
		return b
	}
	openWith := func(p string, flag int, b []byte, off int64) error {
		f, err := os.OpenFile(p, flag, 0o644)
		if err != nil {
			return err
		}
		if flag&os.O_APPEND != 0 {
			_, err = f.Write(b)
		} else {
			_, err = f.WriteAt(b, off)
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	}
	var did []string
	defer func() {
		if t.Failed() {
			t.Log("did: " + strings.Join(did[max(0, len(did)-25):], "; "))
		}
	}()
	for i := range 400 {
		x, y, b, n := name(), name(), data(), rng.Int64N(100_000)
		at := time.Unix(rng.Int64N(1<<30), rng.Int64N(1e9))
		ops := []struct {
			what string
			do   func(root string) error
		}{
			{"write", func(r string) error { return os.WriteFile(filepath.Join(r, x), b, 0o644) }},
			{"write", func(r string) error { return os.WriteFile(filepath.Join(r, x), b, 0o644) }},
			{"patch", func(r string) error { return openWith(filepath.Join(r, x), os.O_RDWR, b, n) }},
			{"append", func(r string) error { return openWith(filepath.Join(r, x), os.O_WRONLY|os.O_APPEND, b, 0) }},
			{"truncate", func(r string) error { return os.Truncate(filepath.Join(r, x), n) }},
			{"mkdir", func(r string) error { return os.MkdirAll(filepath.Join(r, filepath.Dir(x), "e"), 0o755) }},
			{"mkdir", func(r string) error { return os.MkdirAll(filepath.Join(r, filepath.Dir(x), "d"), 0o755) }},
			{"remove", func(r string) error { return os.Remove(filepath.Join(r, x)) }},
			{"rename", func(r string) error { return unix.Rename(filepath.Join(r, x), filepath.Join(r, y)) }},
			{"rename", func(r string) error { return unix.Rename(filepath.Join(r, x), filepath.Join(r, y)) }},
			{"rename dir", func(r string) error {
				return unix.Rename(filepath.Join(r, filepath.Dir(x)), filepath.Join(r, filepath.Dir(y)))
			}},
			{"chmod", func(r string) error { return os.Chmod(filepath.Join(r, x), fs.FileMode(0o600|n%8)) }},
			{"chtimes", func(r string) error { return os.Chtimes(filepath.Join(r, x), at, at) }},
		}
		op := ops[rng.IntN(len(ops))]
		if op.what == "rename dir" && (filepath.Dir(x) == "." || filepath.Dir(y) == ".") {
			continue
		}
		want, got := op.do(plain), op.do(dir)
		did = append(did, fmt.Sprintf("%d %s %s %s (%v)", i, op.what, x, y, want == nil))
		if (want == nil) != (got == nil) {
			t.Fatalf("%d: %s %s %s: %v, on a plain directory %v", i, op.what, x, y, got, want)
		}
		time.Sleep(time.Duration(rng.IntN(8)) * time.Millisecond)
		if rng.IntN(20) == 0 {
			same(t, fmt.Sprintf("%d: after %s %s %s", i, op.what, x, y), plain, dir)
		}
		if rng.IntN(100) == 0 {
			stop()
			_, stop = mounted(t, store, dir, o)
		}
	}
	settled(t, store)
	same(t, "at the end", plain, dir)
}

func same(t *testing.T, when, plain, dir string) {
	t.Helper()
	list := func(root string) (out []string) {
		err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			if e.IsDir() {
				out = append(out, rel+"/")
				return nil
			}
			fi, err := os.Stat(p)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			out = append(out, fmt.Sprintf("%s %o %d %.8s", rel, fi.Mode().Perm(), fi.Size(), reassemble.DefaultHash.Sum(b)))
			return err
		})
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		return out
	}
	w, g := list(plain), list(dir)
	if slices.Equal(w, g) {
		return
	}
	for _, l := range g {
		if !slices.Contains(w, l) {
			t.Errorf("%s: has %s", when, l)
		}
	}
	for _, l := range w {
		if !slices.Contains(g, l) {
			t.Errorf("%s: lacks %s", when, l)
		}
	}
	t.FailNow()
}

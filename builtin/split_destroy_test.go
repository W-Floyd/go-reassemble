package builtin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// trashedBlobs is each object with a blob in trash, once for each.
func trashedBlobs(t *testing.T, st reassemble.Store) (hs []reassemble.Hash) {
	t.Helper()
	if err := st.Trash(context.Background(), func(x reassemble.Trashed) error {
		if x.Kind == reassemble.TrashedBlob {
			hs = append(hs, x.Object)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return hs
}

// onDisk is the files of hs under dir, in blobs or trash, once a store there has settled them.
func onDisk(t *testing.T, dir string, hs []reassemble.Hash) (out []string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; {
		st, err := fsstore.Open(dir) // which settles files
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		out = nil
		if err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() && slices.ContainsFunc(hs, func(h reassemble.Hash) bool { return strings.HasPrefix(e.Name(), h.String()) }) {
				out = append(out, p)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(out) == 0 || time.Now().After(end) {
			return out
		}
	}
}

// shiftedSplice builds the range of one input at at a byte off.
type shiftedSplice struct {
	splice.Op
	at int64
}

func (o shiftedSplice) shift(params json.RawMessage) json.RawMessage {
	var p splice.Params
	if json.Unmarshal(params, &p) != nil || len(p.Segments) != 1 || p.Segments[0][1] != o.at {
		return params
	}
	p.Segments[0][1]--
	b, _ := json.Marshal(p)
	return b
}

func (o shiftedSplice) Layout(params json.RawMessage, in []reassemble.Input, size int64) ([]reassemble.Segment, error) {
	return o.Op.Layout(o.shift(params), in, size)
}

func (o shiftedSplice) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	return o.Op.Build(ctx, env, o.shift(params), in, size, w)
}

func (o shiftedSplice) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, in []reassemble.Input, size, off, n int64, w io.Writer) error {
	return o.Op.BuildRange(ctx, env, o.shift(params), in, size, off, n, w)
}

// cannotDestroy is a store of the interface's methods alone.
type cannotDestroy struct{ reassemble.Store }

// TestJoinDestroys: Join destroys the blobs of the parts it is told to, once they are proven, and
// trashes every other. Whatever it does, every part still builds.
func TestJoinDestroys(t *testing.T) {
	const size = 60_000
	member := rnd(330, 400_000)
	stored := splitZip([]file{{"a", member}, {"b", text(331, 100_000)}}, splitOpts{stored: true}, every(size))
	deflated := splitZip([]file{{"x.tar", makeTar([]file{{"a", member}, {"b", text(332, 900_000)}})}}, splitOpts{}, every(size))
	type world struct {
		t     *testing.T
		dir   string
		st    *fsstore.Store
		parts [][]byte
		hs    []reassemble.Hash
		whole []byte
		opts  reassemble.JoinOptions
		// join's
		ctx context.Context
		on  reassemble.Store
		reg *reassemble.Registry
		as  []reassemble.Option
		// after it
		then func()
	}
	check := func(w *world, err error) {
		w.t.Helper()
		if err != nil {
			w.t.Fatal(err)
		}
	}
	joinedKept := func(w *world) { // as one killed before it let go of any
		_, err := newArchive(w.t, w.st, Registry(), reassemble.WithKeepBlobs(true)).Join(w.ctx, w.hs, reassemble.Hint{Path: "x.zip"}, w.opts)
		check(w, err)
	}
	broken := func(w *world) {
		w.reg = reassemble.NewRegistry()
		for _, o := range Registry().Ops() {
			if o.ID() == splice.ID {
				o = shiftedSplice{at: 3 * size}
			}
			check(w, w.reg.RegisterOp(o))
		}
	}
	memberFile := func(w *world) string {
		return filepath.Join(w.dir, "blobs", reassemble.DefaultHash.Sum(member).String()[:2], reassemble.DefaultHash.Sum(member).String())
	}
	flip := func(p string, b []byte) error {
		b = bytes.Clone(b)
		b[200_000] ^= 1
		return errors.Join(os.Chmod(p, 0o644), os.WriteFile(p, b, 0o444))
	}
	// onProven does fn to member's file after the first proof; it counts them.
	onProven := func(w *world, fn func(p string) error) *int {
		var proofs int
		w.as = append(w.as, reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
			if e, ok := e.(reassemble.TaskEnded); ok && e.Status.Name == "proving" {
				if proofs++; proofs == 1 {
					if err := fn(memberFile(w)); err != nil {
						w.t.Error(err)
					}
				}
			}
		}))
		return &proofs
	}
	const all = -1
	for _, tt := range []struct {
		name      string
		parts     [][]byte
		do        func(w *world)
		no        string // in the error
		destroyed int    // parts, the last ones
		trashed   int    // the first ones
		whole     bool   // the joined file is in trash
	}{
		{"stored", stored, nil, "", all, 0, false},
		{"deflated", deflated, nil, "", all, 0, false},
		{"one was in the store before", stored, func(w *world) { w.opts.Destroy = w.hs[1:] }, "", all, 1, false},
		{"none named", stored, func(w *world) { w.opts.Destroy = nil }, "", 0, all, false},
		{"one named twice", stored, func(w *world) { w.opts.Destroy = append(w.hs[1:], w.hs[1]) }, "", all, 1, false},
		{"one named is no part", stored, func(w *world) { w.opts.Destroy = append(w.hs[:len(w.hs):len(w.hs)], reassemble.Hash{1}) }, "is not a part", 0, 0, false},
		{"the joined file was too", deflated, func(w *world) {
			_, err := newArchive(w.t, w.st, Registry(), reassemble.WithKeepBlobs(true)).Ingest(w.ctx, bytes.NewReader(w.whole), reassemble.Hint{Path: "x.zip"})
			check(w, err)
		}, "", all, 0, true},
		{"keeping blobs", stored, func(w *world) { w.as = append(w.as, reassemble.WithKeepBlobs(true)) }, "", 0, 0, false},
		{"joined before, and kept", stored, joinedKept, "", all, 0, false},
		{"joined before, and trashed", stored, func(w *world) {
			_, err := newArchive(w.t, w.st, Registry()).Join(w.ctx, w.hs, reassemble.Hint{Path: "x.zip"}, reassemble.JoinOptions{})
			check(w, err)
		}, "", 0, all, false},
		{"a store that cannot destroy", stored, func(w *world) { w.on = cannotDestroy{w.st} }, "", 0, all, false},
		{"a part being read", stored, func(w *world) {
			b, err := w.st.OpenBlob(w.hs[3])
			check(w, err)
			r, err := newArchive(w.t, w.st, Registry()).OpenRange(w.ctx, w.hs[4], 0, size)
			check(w, err)
			w.then = func() {
				defer b.Close()
				defer r.Close()
				got := make([]byte, size)
				if _, err := b.ReadAt(got, 0); err != nil && err != io.EOF || !bytes.Equal(got, w.parts[3]) {
					w.t.Errorf("a blob open across the join: %v", err)
				}
				if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, w.parts[4]) {
					w.t.Errorf("a part being read across the join: %v", err)
				}
			}
		}, "", all, 0, false},
		{"parts of no one file", append(slices.Clone(stored[:2]), stored[3:]...), nil, "not joined: ", 0, 0, false},
		{"an op builds one part wrong", stored, func(w *world) { joinedKept(w); broken(w) }, "does not build without its blob", 0, 0, false},
		{"an op builds one part wrong, one in the store before", stored, func(w *world) { joinedKept(w); broken(w); w.opts.Destroy = w.hs[1:] }, "does not build without its blob", 0, 0, false},
		{"what a part is built from is damaged", stored, func(w *world) {
			joinedKept(w)
			check(w, flip(memberFile(w), member))
		}, "does not build without its blob", 0, 0, false},
		{"what a part is built from is replaced once they are proven", stored, func(w *world) {
			proofs := onProven(w, func(p string) error { return os.Chtimes(p, time.Time{}, time.Unix(1, 0)) })
			w.then = func() {
				if *proofs != 2 {
					w.t.Errorf("proven %d times, want 2", *proofs)
				}
			}
		}, "", all, 0, false},
		{"what a part is built from is damaged once they are proven", stored, func(w *world) {
			onProven(w, func(p string) error { return flip(p, member) })
		}, "does not build without its blob", 0, 0, false},
		{"cancelled as they are proven", stored, func(w *world) {
			ctx, cancel := context.WithCancel(w.ctx)
			w.ctx = ctx
			w.as = append(w.as, reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
				if e, ok := e.(reassemble.TaskStarted); ok && e.Status.Name == "proving" {
					cancel()
				}
			}))
		}, "context canceled", 0, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := &world{t: t, dir: filepath.Join(t.TempDir(), "s"), parts: tt.parts, whole: bytes.Join(tt.parts, nil), ctx: context.Background(), reg: Registry()}
			st, err := fsstore.Init(w.dir)
			check(w, err)
			w.st, w.on = st, st
			a := newArchive(t, st, Registry())
			for _, p := range w.parts {
				d, err := a.Ingest(w.ctx, bytes.NewReader(p), reassemble.Hint{})
				check(w, err)
				check(w, st.SetRef("parts/"+d.ID.String(), d.ID))
				w.hs = append(w.hs, d.ID)
			}
			w.opts.Destroy = slices.Clone(w.hs)
			if tt.do != nil {
				tt.do(w)
			}
			had := trashedBlobs(t, st)
			j, err := newArchive(t, w.on, w.reg, w.as...).Join(w.ctx, w.hs, reassemble.Hint{Path: "x.zip"}, w.opts)
			if tt.no == "" && (err != nil || j.ID != reassemble.DefaultHash.Sum(w.whole)) || tt.no != "" && (err == nil || !strings.Contains(err.Error(), tt.no)) {
				t.Fatalf("join: %+v, %v; want %q", j, err, tt.no)
			}
			if w.then != nil {
				w.then()
			}
			trashed, destroyed := tt.trashed, tt.destroyed
			if trashed == all {
				trashed = len(w.hs)
			}
			if destroyed == all {
				destroyed = len(w.hs) - trashed
			}
			bytesOf := func(ps [][]byte) int64 { return int64(len(bytes.Join(ps, nil))) }
			wantTrashed := bytesOf(w.parts[:trashed])
			if len(had) > 0 {
				wantTrashed = 0 // by the call before
			}
			if want := bytesOf(w.parts[len(w.parts)-destroyed:]); j.Trashed != wantTrashed || j.Destroyed != want {
				t.Errorf("%d bytes trashed, %d destroyed; want %d, %d", j.Trashed, j.Destroyed, wantTrashed, want)
			}
			want := slices.Clone(w.hs[:trashed])
			if tt.whole {
				want = append(want, reassemble.DefaultHash.Sum(w.whole))
			}
			got := trashedBlobs(t, st)
			byHash := func(x, y reassemble.Hash) int { return bytes.Compare(x[:], y[:]) }
			slices.SortFunc(got, byHash)
			slices.SortFunc(want, byHash)
			if !slices.Equal(got, want) {
				t.Errorf("blobs in trash: %v, want %v", got, want)
			}
			for i, h := range w.hs {
				if _, err := st.BlobSize(h); errors.Is(err, reassemble.ErrNotFound) != (i < trashed || i >= len(w.hs)-destroyed) {
					t.Errorf("part %d a blob: %v", i+1, err)
				}
			}
			check(w, errors.Join(a.Close(), st.Close()))

			if left := onDisk(t, w.dir, w.hs[len(w.hs)-destroyed:]); len(left) > 0 && destroyed > 0 {
				t.Errorf("files left of parts destroyed: %v", left)
			}
			st, err = fsstore.Open(w.dir)
			check(w, err)
			defer st.Close()
			a = newArchive(t, st, Registry())
			for i, h := range w.hs {
				var got bytes.Buffer
				if err := a.Build(context.Background(), h, &got); err != nil || !bytes.Equal(got.Bytes(), w.parts[i]) {
					t.Errorf("part %d does not build: %v", i+1, err)
				}
			}
		})
	}
}

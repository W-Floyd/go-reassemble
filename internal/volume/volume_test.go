package volume_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	. "github.com/W-Floyd/go-reassemble/internal/fattest"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

// TestVolumes ingests volumes of both formats, by fat@1 and exfat@1.
func TestVolumes(t *testing.T) {
	a, b, c := noise(1, 5000), noise(2, 501), noise(3, 4096)
	three := []File{{Name: "a", Data: a}, {Name: "b", Data: b}, {Name: "c", Data: c}}
	abc := map[string]string{"a": string(a), "b": string(b), "c": string(c)}
	var many []File
	manyWant := map[string]string{}
	for i := range 100 {
		f := File{Name: fmt.Sprintf("dir %d/file number %d", i%3, i), Data: noise(byte(i), 700)}
		many = append(many, f)
		manyWant[f.Name] = string(f.Data)
	}
	stale := File{Name: "a", Data: slices.Concat(a[:600], bytes.Repeat([]byte{Junk}, 1000)), Unwritten: 1000}
	add := func(p ...byte) func([]byte) []byte { return func(b []byte) []byte { return append(b, p...) } }
	const both, fat, exfat = "fat exfat", "fat", "exfat"
	for _, tt := range []struct {
		name, on string
		m        Image
		edit     func([]byte) []byte
		want     map[string]string
		runs     bool   // in an input
		meta     int64  // the metadata's most bytes, if not 0
		err      string // logged, if it is refused
	}{
		{name: "files", on: both, m: Image{Files: three}, want: abc, meta: 12 << 10},
		{name: "larger clusters", on: both, m: Image{Files: three, Cluster: 8}, want: abc},
		// The free clusters between a file's own.
		{name: "scattered", on: both, m: Image{Files: three, Scatter: true}, want: abc},
		{name: "junk after files' ends", on: both, m: Image{Files: three, Slack: true, Cluster: 8}, want: abc},
		{name: "all of it", on: both, m: Image{Files: many, Slack: true, Scatter: true, Cluster: 2}, want: manyWant, runs: true},
		{name: "a tree", on: both, m: Image{Files: []File{{Name: "d/e/f/b", Data: b}, {Name: "d/none"}, {Name: "Ünï 日本", Data: c}}, Dirs: []string{"void", "d/e/void"}},
			want: map[string]string{"d/e/f/b": string(b), "d/none": "", "Ünï 日本": string(c)}},
		{name: "empty files only", on: both, m: Image{Files: []File{{Name: "a"}}}, want: map[string]string{"a": ""}},
		{name: "files of one content", on: both, m: Image{Files: []File{{Name: "a", Data: a}, {Name: "a2", Data: a}}}, want: map[string]string{"a": string(a), "a2": string(a)}},
		// The file is as the image has it, not as a filesystem reads it.
		{name: "an end never written", on: exfat, m: Image{Files: []File{stale}}, want: map[string]string{"a": string(stale.Data)}},
		{name: "sectors after it", on: both, m: Image{Files: three}, edit: add(noise(4, 1024)...), want: abc},
		{name: "zeros after it, not a sector", on: both, m: Image{Files: three}, edit: add(make([]byte, 100)...), want: abc},
		{name: "cut short of free clusters", on: both, m: Image{Files: three}, edit: func(b []byte) []byte { return b[:len(b)-10*512] }, want: abc},

		{name: "no files", on: both, m: Image{Dirs: []string{"d"}}, err: "no regular files"},
		{name: "bytes after it, not a sector", on: both, m: Image{Files: three}, edit: add(1), err: "part of a block that is not zeros"},
		{name: "cut short of a file", on: both, m: Image{Files: three}, edit: func(b []byte) []byte { return b[:bytes.Index(b, c)] }, err: "past the image"},
		{name: "a chain that loops", on: fat, m: Image{Files: three}, edit: func(b []byte) []byte {
			binary.LittleEndian.PutUint32(b[32*512+4*3:], 2) // a's second cluster to its first
			return b
		}, err: "claimed twice"},
		{name: "a name's checksum wrong", on: exfat, m: Image{Files: three}, edit: func(b []byte) []byte {
			b[bytes.Index(b, []byte("\xc1\x00a\x00"))+2] = 'x'
			return b
		}, err: "checksum"},
	} {
		for _, by := range strings.Fields(tt.on) {
			t.Run(by+"/"+tt.name, func(t *testing.T) {
				tt.m.ExFAT = by == exfat
				img := tt.m.Bytes()
				if tt.edit != nil {
					img = tt.edit(img)
				}
				var mu sync.Mutex
				var logged []string
				st := memstore.New()
				ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(func(f string, args ...any) {
					mu.Lock()
					defer mu.Unlock()
					logged = append(logged, fmt.Sprintf(f, args...))
				}))
				defer ar.Close()
				ctx := context.Background()
				d, err := ar.Ingest(ctx, bytes.NewReader(img), reassemble.Hint{Path: "x.img"})
				if err != nil {
					t.Fatal(err)
				}
				build := func(h reassemble.Hash) []byte {
					var got bytes.Buffer
					if err := ar.Build(ctx, h, &got); err != nil {
						t.Error(err)
					}
					return got.Bytes()
				}
				if !bytes.Equal(build(d.ID), img) {
					t.Error("rebuilt otherwise")
				}
				rs, err := st.Recipes(d.ID)
				if err != nil {
					t.Fatal(err)
				}
				if tt.want == nil {
					if slices.ContainsFunc(rs, func(r *reassemble.Recipe) bool { return r.Meta.Analyzer == by+"@1" }) {
						t.Error("it is decomposed")
					}
					if !slices.ContainsFunc(logged, func(s string) bool { return strings.Contains(s, by+"@1") && strings.Contains(s, tt.err) }) {
						t.Errorf("logged %.600q, want %q", logged, tt.err)
					}
					return
				}
				if len(rs) != 1 || rs[0].Op != "blockmap@1" || rs[0].Meta.Analyzer != by+"@1" {
					t.Fatalf("recipes %+v, logged %q", rs, logged)
				}
				r := rs[0]
				optest.RandomRanges(t, ar, d.ID, img, 1, 32)
				if got := bytes.Contains(r.Params, []byte("runs_input")); got != tt.runs {
					t.Errorf("runs in an input: %v, want %v", got, tt.runs)
				}
				got, metadata := map[string]string{}, 0
				for _, e := range r.Meta.Entries {
					in := r.Inputs[e.Input]
					if e.Kind == "" {
						got[e.Path] = string(build(in.Ref.ID))
						continue
					}
					if metadata++; e.Path != "x.img#"+by+"-metadata" || e.Kind != by+"-metadata" {
						t.Errorf("lists %+v", e)
					}
					if tt.meta != 0 && in.Ref.Size > tt.meta {
						t.Errorf("metadata of %d bytes, want at most %d", in.Ref.Size, tt.meta)
					}
					if rs, err := st.Recipes(in.Ref.ID); err != nil || slices.ContainsFunc(rs, func(r *reassemble.Recipe) bool { return r.Op == "blockmap@1" }) {
						t.Errorf("the metadata is taken for a volume: %+v, %v", rs, err)
					}
				}
				for _, e := range r.Meta.Empty {
					got[e.Path] = ""
				}
				if !maps.Equal(got, tt.want) || metadata != 1 || len(r.Meta.Entries)+len(r.Meta.Empty) != len(tt.want)+1 {
					t.Errorf("files %q, want %q, or not as they hold", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(tt.want)))
				}
			})
		}
	}
}

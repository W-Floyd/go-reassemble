package builtin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/efd"
	"github.com/W-Floyd/go-reassemble/ops/lzma"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// Ranges of containers in containers, each planned from nothing, are what a full build gives.
func TestNestedRanges(t *testing.T) {
	defer func(f func(lzma.Props) int64) { efd.IndexSpacing = f }(efd.IndexSpacing)
	efd.IndexSpacing = func(lzma.Props) int64 { return 200 << 10 }
	var fs []file
	for i := range 60 {
		fs = append(fs, file{string(rune('a'+i%26)) + string(rune('a'+i/26)), text(uint64(i+1), 20<<10)})
	}
	for _, tt := range []struct {
		name    string
		recipes int // at least
		data    func(t *testing.T) []byte
	}{
		{"a tar in a gzip", 3, func(t *testing.T) []byte { return zlibGzipped(t, makeTar(fs)) }},
		{"an ext4 image in a zip", 3, func(t *testing.T) []byte {
			if mke2fs() == "" {
				t.Skip("no mke2fs")
			}
			return infoZip(t, []file{{"fs.img", makeExt4(t, fs, "8M", "-t", "ext4")}, {"b", text(99, 1000)}}, "", false, false)
		}},
		{"a tar in an EFD image, indexed", 3, func(*testing.T) []byte {
			return makeEFD(lzma.Settings{Finder: "bt4", Nice: 64}, makeTar(fs))
		}},
		{"a tar in a tar", 1, func(*testing.T) []byte { return makeTar([]file{{"in.tar", makeTar(fs)}, {"b", text(99, 1000)}}) }},
		{"a zipvfs database, slots out of order", 1, func(*testing.T) []byte { // ranges of over a batch of pages
			const n = 5000
			pages, order := make([][]byte, n), make([]int64, n)
			for i := range pages {
				pages[i], order[i] = text(uint64(i+1), zvPage), int64(i*7%n+1)
			}
			b, _, _ := makeZipvfs(zvDefault, pages, order, nil)
			return b
		}},
		{"a zipvfs database of ndsc pages, slots out of order", 1, func(*testing.T) []byte {
			const n = 40
			pages, order := make([][]byte, n), make([]int64, n)
			for i := range pages {
				pages[i], order[i] = text(uint64(i+1), 64<<10)[:64<<10], int64(i*7%n+1)
			}
			b, _, _ := makeZipvfs(zvNDSC, pages, order, nil)
			return b
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := tt.data(t)
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() }) // after the archives
			d, err := newArchive(t, st, Registry()).Ingest(context.Background(), bytes.NewReader(data), reassemble.Hint{Path: "x"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.BlobSize(d.ID); err == nil {
				t.Fatal("stored whole")
			}
			var members []reassemble.Hash
			if err := st.AllRecipes(func(r *reassemble.Recipe) error {
				members = append(members, r.Target.ID)
				if r.Op == "lzma@1" && len(r.Inputs) != 2 {
					t.Errorf("an lzma@1 of %d inputs: no index", len(r.Inputs))
				}
				return nil
			}); err != nil || len(members) < tt.recipes {
				t.Fatalf("%d recipes, %v", len(members), err)
			}
			a := newArchive(t, st, Registry())
			for _, h := range members {
				var whole bytes.Buffer
				if err := a.Build(context.Background(), h, &whole); err != nil {
					t.Fatal(err)
				}
				optest.RandomRanges(t, newArchive(t, st, Registry()), h, whole.Bytes(), 1, 6)
			}
		})
	}
}

// bytesOp builds b, counting how.
type bytesOp struct {
	b             []byte
	whole, ranges atomic.Int64
}

func (*bytesOp) ID() reassemble.OpID                         { return ID("bytes", 1) }
func (*bytesOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1 << 30} }
func (*bytesOp) Check(json.RawMessage, []int64, int64) error { return nil }

func (o *bytesOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _ int64, w io.Writer) error {
	o.whole.Add(1)
	_, err := w.Write(o.b)
	return err
}

func (o *bytesOp) BuildRange(_ context.Context, _ reassemble.Env, _ json.RawMessage, _ []reassemble.Input, _, off, n int64, w io.Writer) error {
	o.ranges.Add(1)
	_, err := w.Write(o.b[off : off+n])
	return err
}

// A whole build under rankflate@1, which reads its plain text by OpenRange, builds that whole
// too, on every core its op uses; a range of it, by range.
func TestRankflateBuildsPlainWhole(t *testing.T) {
	defer deflate.SetRankflateFrom(deflate.SetRankflateFrom(1))
	ctx := context.Background()
	for _, tt := range []struct {
		name  string
		part  bool
		whole bool
	}{
		{"whole", false, true},
		{"part", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			op := &bytesOp{b: text(1, 6<<20)}
			gz := zlibGzipped(t, op.b)
			st := memstore.New()
			first := reassemble.New(st, Registry()) // not newArchive: the plain text is deleted under it
			t.Cleanup(func() { first.Close() })
			d, err := first.Ingest(ctx, bytes.NewReader(gz), reassemble.Hint{Path: "x.gz"})
			if err != nil {
				t.Fatal(err)
			}
			var r *reassemble.Recipe
			st.AllRecipes(func(x *reassemble.Recipe) error {
				if x.Op == "rankflate@1" {
					r = x
				}
				return nil
			})
			if r == nil {
				t.Fatal("no rankflate@1 recipe")
			}
			plain := r.Inputs[0].Ref
			made := recipe(op.ID(), struct{}{})
			made.Target = reassemble.Target{ID: plain.ID, Size: int64(len(op.b))}
			if _, err := st.PutRecipe(made); err != nil {
				t.Fatal(err)
			}
			if err := st.TrashBlob(plain.ID, "test"); err != nil {
				t.Fatal(err)
			}
			reg := Registry()
			reg.RegisterOp(op)
			a := newArchive(t, st, reg)
			if tt.part {
				rc, err := a.OpenRange(ctx, d.ID, 100, 1000)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(rc)
				rc.Close()
				if err != nil || !bytes.Equal(got, gz[100:1100]) {
					t.Fatalf("wrong bytes, %v", err)
				}
			} else if _, err := a.Verify(ctx, d.ID, true); err != nil {
				t.Fatal(err)
			}
			if whole, ranges := op.whole.Load(), op.ranges.Load(); (whole > 0) != tt.whole || (ranges > 0) == tt.whole {
				t.Errorf("plain text built %d times whole, %d by range", whole, ranges)
			}
		})
	}
}

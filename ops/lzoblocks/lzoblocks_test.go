package lzoblocks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"testing"

	"github.com/W-Floyd/go-lzo/lzo1x"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/lzoblocks"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestRuns(t *testing.T) {
	plain := bytes.Repeat([]byte("what a block holds, "), 60_000)
	big := lzo1x.Compress(nil, plain[:lzoblocks.MaxBlock], 8)
	one, two := lzo1x.Compress(nil, plain[:4096], 8), lzo1x.Compress(nil, plain[4096:4196], 8)
	n1, n2, nb := uint32(len(one)), uint32(len(two)), uint32(len(big))
	type runs = []lzoblocks.Run
	size := int64(len(plain))
	for _, tt := range []struct {
		name    string
		level   int
		residue string
		runs    runs
		want    []byte // nil if it fails
	}{
		{"no runs", 8, "only this", nil, []byte("only this")},
		{"between residue", 8, "abc", runs{{1, 0, 2, 4096, n1}, {2 + int64(n1), 4096, 2, 100, n2}}, slices.Concat([]byte("a"), one, []byte("b"), two, []byte("c"))},
		{"no residue", 8, "", runs{{0, 4096, 2, 100, n2}, {int64(n2), 0, 2, 4096, n1}}, slices.Concat(two, one)},
		{"copied, and used twice", 8, "ab", runs{{1, 7, 2, uint32(size - 7), 0}, {1 + size - 7, 0, 2, 9, 0}}, slices.Concat([]byte("a"), plain[7:], plain[:9], []byte("b"))},
		{"the largest block", 8, "", runs{{0, 0, 2, lzoblocks.MaxBlock, nb}}, big},
		{"larger", 8, "", runs{{0, 0, 2, lzoblocks.MaxBlock + 1, nb}}, nil},
		{"another length", 8, "", runs{{0, 0, 2, 4096, n1 + 1}}, nil},
		{"level 0", 0, "", runs{{0, 0, 2, 4096, n1}}, nil},
		{"level 10", 10, "", runs{{0, 0, 2, 4096, n1}}, nil},
		{"overlapping", 8, "", runs{{0, 0, 2, 100, 0}, {50, 0, 2, 100, 0}}, nil},
		{"out of order", 8, "", runs{{100, 0, 2, 100, 0}, {0, 0, 2, 100, 0}}, nil},
		{"negative", 8, "", runs{{-5, 0, 2, 100, 0}}, nil},
		{"past its input", 8, "", runs{{0, size - 99, 2, 100, 0}}, nil},
		{"before its input", 8, "", runs{{0, -1, 2, 100, 0}}, nil},
		{"far past its input", 8, "", runs{{0, 1<<63 - 1, 2, 100, 0}}, nil},
		{"empty", 8, "a", runs{{0, 0, 2, 0, 0}}, nil},
		{"of the residue", 8, "a", runs{{1, 0, 0, 1, 0}}, nil},
		{"of no input", 8, "a", runs{{1, 0, 3, 1, 0}}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(lzoblocks.Op{}); err != nil {
				t.Fatal(err)
			}
			ar := reassemble.New(st, reg)
			defer ar.Close()
			r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Op: lzoblocks.ID.String()}
			r.Params, _ = json.Marshal(lzoblocks.Params{Level: tt.level})
			for _, b := range [][]byte{[]byte(tt.residue), lzoblocks.EncodeRuns(tt.runs), plain} {
				r.Inputs = append(r.Inputs, reassemble.RefTo(st.PutBlob(b).ID, int64(len(b))))
			}
			r.Target.Size = int64(len(tt.want))
			if tt.want == nil { // as long as the runs say
				r.Target.Size = int64(len(tt.residue))
				for _, run := range tt.runs {
					if r.Target.Size += int64(run.Packed); run.Packed == 0 {
						r.Target.Size += int64(run.Len)
					}
				}
			}
			var got bytes.Buffer
			d, err := ar.BuildRecipe(ctx, r, &got)
			if tt.want == nil {
				if err == nil {
					t.Error("built")
				}
				return
			}
			if err != nil || !bytes.Equal(got.Bytes(), tt.want) {
				t.Fatalf("built %d bytes, want %d as they are (%v)", got.Len(), len(tt.want), err)
			}
			r.Target = reassemble.TargetOf(d)
			if _, err := st.PutRecipe(r); err != nil {
				t.Fatal(err)
			}
			size := int64(len(tt.want))
			for off := int64(0); off < size; off += 1 + size/13 {
				for _, n := range []int64{0, 1, 5000, size} {
					n = min(n, size-off)
					rc, err := ar.OpenRange(ctx, d.ID, off, n)
					if err != nil {
						t.Fatal(err)
					}
					b, err := io.ReadAll(rc)
					rc.Close()
					if err != nil || !bytes.Equal(b, tt.want[off:off+n]) {
						t.Fatalf("[%d, +%d) reads otherwise: %d bytes, %v", off, n, len(b), err)
					}
				}
			}
		})
	}
}

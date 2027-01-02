package lzoblocks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/W-Floyd/go-lzo"
	"github.com/W-Floyd/go-lzo/lzo1x"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/lzoblocks"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestRuns(t *testing.T) {
	plain := bytes.Repeat([]byte("what a block holds, "), 60_000)
	must := func(b []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ctx := t.Context()
	big := must(lzo1x.Compress(ctx, nil, plain[:lzoblocks.MaxBlock], 8))
	one, two := must(lzo1x.Compress(ctx, nil, plain[:4096], 8)), must(lzo1x.Compress(ctx, nil, plain[4096:4196], 8))
	n1, n2, nb := uint32(len(one)), uint32(len(two)), uint32(len(big))
	kernel, older := must(lzo1x.CompressLinux(ctx, nil, plain[:4096])), must(lzo1x.CompressLinuxOld(ctx, nil, plain[:4096]))
	nk, no := uint32(len(kernel)), uint32(len(older))
	encs := []lzoblocks.Encoder{{Level: 8}, {Variant: lzo.Variant1v15}, {Variant: lzo.Variant1, Build: lzo.BuildOld}}
	type runs = []lzoblocks.Run
	size := int64(len(plain))
	for _, tt := range []struct {
		name    string
		level   int
		by      []lzoblocks.Encoder // @2's, nil for @1
		residue string
		runs    runs
		want    []byte // nil if it fails
	}{
		{"no runs", 8, nil, "only this", nil, []byte("only this")},
		{"between residue", 8, nil, "abc", runs{{1, 0, 2, 4096, n1, 0}, {2 + int64(n1), 4096, 2, 100, n2, 0}}, slices.Concat([]byte("a"), one, []byte("b"), two, []byte("c"))},
		{"no residue", 8, nil, "", runs{{0, 4096, 2, 100, n2, 0}, {int64(n2), 0, 2, 4096, n1, 0}}, slices.Concat(two, one)},
		{"copied, and used twice", 8, nil, "ab", runs{{1, 7, 2, uint32(size - 7), 0, 0}, {1 + size - 7, 0, 2, 9, 0, 0}}, slices.Concat([]byte("a"), plain[7:], plain[:9], []byte("b"))},
		{"the largest block", 8, nil, "", runs{{0, 0, 2, lzoblocks.MaxBlock, nb, 0}}, big},
		{"larger", 8, nil, "", runs{{0, 0, 2, lzoblocks.MaxBlock + 1, nb, 0}}, nil},
		{"another length", 8, nil, "", runs{{0, 0, 2, 4096, n1 + 1, 0}}, nil},
		{"level 0", 0, nil, "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
		{"level 10", 10, nil, "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
		{"overlapping", 8, nil, "", runs{{0, 0, 2, 100, 0, 0}, {50, 0, 2, 100, 0, 0}}, nil},
		{"out of order", 8, nil, "", runs{{100, 0, 2, 100, 0, 0}, {0, 0, 2, 100, 0, 0}}, nil},
		{"negative", 8, nil, "", runs{{-5, 0, 2, 100, 0, 0}}, nil},
		{"past its input", 8, nil, "", runs{{0, size - 99, 2, 100, 0, 0}}, nil},
		{"before its input", 8, nil, "", runs{{0, -1, 2, 100, 0, 0}}, nil},
		{"far past its input", 8, nil, "", runs{{0, 1<<63 - 1, 2, 100, 0, 0}}, nil},
		{"empty", 8, nil, "a", runs{{0, 0, 2, 0, 0, 0}}, nil},
		{"of the residue", 8, nil, "a", runs{{1, 0, 0, 1, 0, 0}}, nil},
		{"of no input", 8, nil, "a", runs{{1, 0, 3, 1, 0, 0}}, nil},

		{"@2: compressors apart", 0, encs, "ab", runs{{1, 0, 2, 4096, n1, 0}, {1 + int64(n1), 0, 2, 4096, nk, 1}, {2 + int64(n1+nk), 0, 2, 4096, no, 2}},
			slices.Concat([]byte("a"), one, kernel, []byte("b"), older)},
		{"@2: copied", 0, []lzoblocks.Encoder{}, "a", runs{{1, 7, 2, 90, 0, 0}}, slices.Concat([]byte("a"), plain[7:97])},
		{"@2: copied, by a compressor", 0, encs, "a", runs{{1, 7, 2, 90, 0, 1}}, nil},
		{"@2: no such compressor", 0, encs, "", runs{{0, 0, 2, 4096, n1, 3}}, nil},
		{"@2: none", 0, []lzoblocks.Encoder{}, "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
		{"@2: another compressor's length", 0, encs, "", runs{{0, 0, 2, 4096, n1, 1}}, nil},
		{"@2: level 0", 0, []lzoblocks.Encoder{{}}, "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
		{"@2: level 10", 0, []lzoblocks.Encoder{{Level: 10}}, "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
		{"@2: no such format", 0, []lzoblocks.Encoder{{Format: 4, Level: 8}}, "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
		{"@2: no such build", 0, []lzoblocks.Encoder{{Variant: 1, Build: 99}}, "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
		{"@2: one that is not, unused", 0, append(encs[:3:3], lzoblocks.Encoder{Variant: 9}), "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
		{"@2: too many", 0, slices.Repeat(encs[:1], 257), "", runs{{0, 0, 2, 4096, n1, 0}}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := errors.Join(reg.RegisterOp(lzoblocks.Op{}), reg.RegisterOp(lzoblocks.Op2{})); err != nil {
				t.Fatal(err)
			}
			ar := reassemble.New(st, reg)
			defer ar.Close()
			r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Op: lzoblocks.ID.String()}
			r.Params, _ = json.Marshal(lzoblocks.Params{Level: tt.level})
			encoded := lzoblocks.EncodeRuns(tt.runs)
			if tt.by != nil {
				r.Op, encoded = "lzoblocks@2", lzoblocks.EncodeRuns2(tt.runs)
				r.Params, _ = json.Marshal(lzoblocks.Params2{Encoders: tt.by})
			}
			for _, b := range [][]byte{[]byte(tt.residue), encoded, plain} {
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

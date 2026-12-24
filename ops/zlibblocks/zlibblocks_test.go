package zlibblocks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/zlibblocks"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestRuns(t *testing.T) {
	nine := zlib.Params{Level: 9, WindowBits: 15, MemLevel: 8}
	plain, other := bytes.Repeat([]byte("what a block holds, "), 60_000), bytes.Repeat([]byte("ends "), 100)
	pack := func(parts ...[]byte) []byte {
		b, err := zlib.Deflate(nil, slices.Concat(parts...), nine)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	one, ends, big := pack(plain[:4096]), pack(plain[5:105], other[:7], plain[:9]), pack(plain[:zlibblocks.MaxBlock])
	n1, ne, nb := uint32(len(one)), uint32(len(ends)), uint32(len(big))
	type runs = []zlibblocks.Run
	type from = []zlibblocks.Source
	ofEnds := from{{5, 2, 100}, {0, 3, 7}, {0, 2, 9}}
	size := int64(len(plain))
	for _, tt := range []struct {
		name    string
		p       zlib.Params
		residue string
		runs    runs
		cut     int    // of the encoded runs' end
		want    []byte // nil if it fails
	}{
		{"no runs", nine, "only this", nil, 0, []byte("only this")},
		{"between residue", nine, "abc", runs{{1, n1, from{{0, 2, 4096}}}, {2 + int64(n1), ne, ofEnds}}, 0, slices.Concat([]byte("a"), one, []byte("b"), ends, []byte("c"))},
		{"no residue", nine, "", runs{{0, ne, ofEnds}, {int64(ne), n1, from{{0, 2, 4096}}}}, 0, slices.Concat(ends, one)},
		{"copied, of several", nine, "ab", runs{{1, 0, from{{7, 2, uint32(size - 7)}, {1, 3, 9}, {0, 2, 9}}}}, 0, slices.Concat([]byte("a"), plain[7:], other[1:10], plain[:9], []byte("b"))},
		{"the largest block", nine, "", runs{{0, nb, from{{0, 2, zlibblocks.MaxBlock}}}}, 0, big},
		{"larger, of two", nine, "", runs{{0, nb, from{{0, 2, zlibblocks.MaxBlock}, {0, 2, 1}}}}, 0, nil},
		{"another length", nine, "", runs{{0, n1 + 1, from{{0, 2, 4096}}}}, 0, nil},
		{"level 10", zlib.Params{Level: 10, WindowBits: 15, MemLevel: 8}, "", runs{{0, n1, from{{0, 2, 4096}}}}, 0, nil},
		{"raw", zlib.Params{Level: 9, WindowBits: -15, MemLevel: 8}, "", runs{{0, n1 - 6, from{{0, 2, 4096}}}}, 0, nil},
		{"gzip", zlib.Params{Level: 9, WindowBits: 31, MemLevel: 8}, "", runs{{0, n1 + 12, from{{0, 2, 4096}}}}, 0, nil},
		{"memLevel 0", zlib.Params{Level: 9, WindowBits: 15}, "", runs{{0, n1, from{{0, 2, 4096}}}}, 0, nil},
		{"strategy 5", zlib.Params{Level: 9, WindowBits: 15, MemLevel: 8, Strategy: 5}, "", runs{{0, n1, from{{0, 2, 4096}}}}, 0, nil},
		{"overlapping", nine, "", runs{{0, 0, from{{0, 2, 100}}}, {50, 0, from{{0, 2, 100}}}}, 0, nil},
		{"out of order", nine, "", runs{{100, 0, from{{0, 2, 100}}}, {0, 0, from{{0, 2, 100}}}}, 0, nil},
		{"negative", nine, "", runs{{-5, 0, from{{0, 2, 100}}}}, 0, nil},
		{"past its input", nine, "", runs{{0, 0, from{{0, 2, 5}, {size - 99, 2, 100}}}}, 0, nil},
		{"before its input", nine, "", runs{{0, 0, from{{-1, 2, 100}}}}, 0, nil},
		{"far past its input", nine, "", runs{{0, 0, from{{1<<63 - 1, 2, 100}}}}, 0, nil},
		{"of nothing", nine, "a", runs{{0, 0, nil}}, 0, nil},
		{"with an empty source", nine, "", runs{{0, 0, from{{0, 2, 5}, {0, 2, 0}}}}, 0, nil},
		{"of the residue", nine, "a", runs{{1, 0, from{{0, 0, 1}}}}, 0, nil},
		{"of the runs", nine, "a", runs{{1, 0, from{{0, 1, 1}}}}, 0, nil},
		{"of no input", nine, "a", runs{{1, 0, from{{0, 4, 1}}}}, 0, nil},
		{"a source cut short", nine, "", runs{{0, 0, from{{0, 2, 5}, {0, 2, 5}}}}, 1, nil},
		{"a run cut short", nine, "", runs{{0, 0, from{{0, 2, 5}}}}, 20, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(zlibblocks.Op{}); err != nil {
				t.Fatal(err)
			}
			ar := reassemble.New(st, reg)
			defer ar.Close()
			r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Op: zlibblocks.ID.String()}
			r.Params, _ = json.Marshal(tt.p)
			rb := zlibblocks.EncodeRuns(tt.runs)
			for _, b := range [][]byte{[]byte(tt.residue), rb[:len(rb)-tt.cut], plain, other} {
				r.Inputs = append(r.Inputs, reassemble.RefTo(st.PutBlob(b).ID, int64(len(b))))
			}
			r.Target.Size = int64(len(tt.want))
			if tt.want == nil { // as long as the runs say
				r.Target.Size = int64(len(tt.residue))
				for _, run := range tt.runs {
					if r.Target.Size += int64(run.Packed); run.Packed == 0 {
						for _, s := range run.From {
							r.Target.Size += int64(s.Len)
						}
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
			optest.RandomRanges(t, ar, d.ID, tt.want, 1, 40)
		})
	}
}

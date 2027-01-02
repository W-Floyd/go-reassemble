package lz4blocks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"

	golz4 "github.com/W-Floyd/go-lz4/lz4"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/lz4"
	"github.com/W-Floyd/go-reassemble/ops/lz4blocks"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestRuns(t *testing.T) {
	var plain []byte
	for i := range 60_000 {
		plain = append(plain, "what a block holds, "[i*i%19], byte(i/300))
	}
	other := bytes.Repeat([]byte("ends "), 100)
	hc, fast := lz4.Library{Release: 10904, Level: 9}, lz4.Library{Release: 10904}
	pack := func(plain []byte, size int) ([]byte, int64) {
		b, n, _ := golz4.Version{Release: golz4.V1_9_4}.CompressHCDestSize(t.Context(), nil, plain, size, 9)
		return b, int64(n)
	}
	one, n1 := pack(plain, 4096)
	two, n2 := pack(plain[n1:], 4096)
	big, nb := pack(plain, 65536)
	fst, nf, _ := golz4.Version{Release: golz4.V1_9_4}.CompressDestSize(t.Context(), nil, plain, 4096)
	p1, p2 := int64(len(one)), int64(len(two))
	size := int64(len(plain))
	if n1+n2+100 > size || nb <= 4096 {
		t.Fatalf("blocks of %d, %d and %d", n1, n2, nb)
	}
	type runs = []lz4blocks.Run
	for _, tt := range []struct {
		name    string
		lib     lz4.Library
		residue string
		runs    runs
		cut     int    // of the encoded runs' end
		want    []byte // nil if it fails
	}{
		{"no runs", hc, "only this", nil, 0, []byte("only this")},
		{"between residue", hc, "abc", runs{{1, 2, 0, n1, size - n1, 4096, int(p1)}, {2 + p1, 2, n1, n2, 99, 4096, int(p2)}}, 0, slices.Concat([]byte("a"), one, []byte("b"), two, []byte("c"))},
		{"no residue, out of order", hc, "", runs{{0, 2, n1, n2, 99, 4096, int(p2)}, {p2, 2, 0, n1, n2, 4096, int(p1)}}, 0, slices.Concat(two, one)},
		{"larger", hc, "", runs{{0, 2, 0, nb, size - nb, 65536, len(big)}}, 0, big},
		{"the fast compressor", fast, "", runs{{0, 2, 0, int64(nf), size - int64(nf), 4096, len(fst)}}, 0, fst},
		{"copied, of several", hc, "ab", runs{{1, 2, 7, size - 7, 0, 0, 0}, {size - 6, 3, 1, 9, 0, 0, 0}, {size + 3, 2, 0, 9, 0, 0, 0}}, 0, slices.Concat([]byte("a"), plain[7:], other[1:10], plain[:9], []byte("b"))},
		{"another length", hc, "", runs{{0, 2, 0, n1, 99, 4096, int(p1) - 1}}, 0, nil},
		{"of more than its size", hc, "", runs{{0, 2, 0, n1, 0, 4096, 5000}}, 0, nil},
		{"filling too much", hc, "", runs{{0, 2, 0, size, 0, lz4blocks.MaxSize + 1, len(big)}}, 0, nil},
		{"level 18", lz4.Library{Release: 10904, Level: 18}, "", runs{{0, 2, 0, n1, 99, 4096, int(p1)}}, 0, nil},
		{"a level below 0", lz4.Library{Release: 10904, Level: -1}, "", runs{{0, 2, 0, n1, 99, 4096, int(p1)}}, 0, nil},
		{"a release that cannot", lz4.Library{Release: 10703, Level: 9}, "", runs{{0, 2, 0, n1, 99, 4096, int(p1)}}, 0, nil},
		{"no such machine", lz4.Library{Release: 10904, Level: 9, Machine: "pdp11"}, "", runs{{0, 2, 0, n1, 99, 4096, int(p1)}}, 0, nil},
		{"overlapping", hc, "", runs{{0, 2, 0, 100, 0, 0, 0}, {50, 2, 0, 100, 0, 0, 0}}, 0, nil},
		{"negative", hc, "", runs{{-5, 2, 0, 100, 0, 0, 0}}, 0, nil},
		{"past its input", hc, "", runs{{0, 2, size - 99, 100, 0, 0, 0}}, 0, nil},
		{"looking past its input", hc, "", runs{{0, 2, 0, n1, size - n1 + 1, 4096, int(p1)}}, 0, nil},
		{"looking far past its input", hc, "", runs{{0, 2, 0, n1, 1<<62 - 1, 4096, int(p1)}}, 0, nil},
		{"before its input", hc, "", runs{{0, 2, -1, 100, 0, 0, 0}}, 0, nil},
		{"far past its input", hc, "", runs{{0, 2, 1<<62 - 1, 100, 0, 0, 0}}, 0, nil},
		{"of nothing", hc, "a", runs{{0, 2, 0, 0, 0, 0, 0}}, 0, nil},
		{"of the residue", hc, "a", runs{{1, 0, 0, 1, 0, 0, 0}}, 0, nil},
		{"of the runs", hc, "a", runs{{1, 1, 0, 1, 0, 0, 0}}, 0, nil},
		{"of no input", hc, "a", runs{{1, 4, 0, 1, 0, 0, 0}}, 0, nil},
		{"cut short", hc, "", runs{{0, 2, 0, n1, 99, 4096, int(p1)}}, 1, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(lz4blocks.Op{}); err != nil {
				t.Fatal(err)
			}
			ar := reassemble.New(st, reg)
			defer ar.Close()
			r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Op: lz4blocks.ID.String()}
			r.Params, _ = json.Marshal(tt.lib)
			rb := lz4blocks.EncodeRuns(tt.runs)
			for _, b := range [][]byte{[]byte(tt.residue), rb[:len(rb)-tt.cut], plain, other} {
				r.Inputs = append(r.Inputs, reassemble.RefTo(st.PutBlob(b).ID, int64(len(b))))
			}
			r.Target.Size = int64(len(tt.want))
			if tt.want == nil { // as long as the runs say
				r.Target.Size = int64(len(tt.residue))
				for _, run := range tt.runs {
					if r.Target.Size += int64(run.Packed); run.Size == 0 {
						r.Target.Size += run.Len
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

func FuzzDecodeRuns(f *testing.F) {
	f.Add(lz4blocks.EncodeRuns([]lz4blocks.Run{{1, 2, 0, 9000, 64, 4096, 4090}, {4096, 3, 5, 10, 0, 0, 0}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		var runs []lz4blocks.Run
		end := int64(0)
		if lz4blocks.DecodeRuns(b, func(r lz4blocks.Run) error {
			if r.Off < end || r.From < 0 || r.Len < 0 || r.Ahead < 0 || r.Packed < 0 || r.Packed > r.Size || r.Size > lz4blocks.MaxSize {
				t.Fatalf("decoded %+v after %d", r, end)
			}
			end = r.Off
			runs = append(runs, r)
			return nil
		}) != nil {
			return
		}
		i := 0
		if err := lz4blocks.DecodeRuns(lz4blocks.EncodeRuns(runs), func(r lz4blocks.Run) error {
			if r != runs[i] {
				t.Fatalf("%+v is %+v again", runs[i], r)
			}
			i++
			return nil
		}); err != nil || i != len(runs) {
			t.Fatalf("%d runs of %d, %v", i, len(runs), err)
		}
	})
}

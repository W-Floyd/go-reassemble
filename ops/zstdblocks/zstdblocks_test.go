package zstdblocks_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/W-Floyd/go-zstd/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/blockpack"
	"github.com/W-Floyd/go-reassemble/ops/zstdblocks"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		name, params string
		inputs       []int64
		ok           bool
	}{
		{"one", `{"release":10507,"level":19}`, []int64{5, 32, 9}, true},
		{"the lowest level", `{"release":10308,"level":1}`, []int64{5, 32, 9}, true},
		{"the highest", `{"release":10600,"level":22}`, []int64{5, 32, 9}, true},
		{"no runs", `{"release":10507,"level":19}`, []int64{5}, false},
		{"more residue than file", `{"release":10507,"level":19}`, []int64{101, 32, 9}, false},
		{"runs past what is held", `{"release":10507,"level":19}`, []int64{5, 1<<30 + 1, 9}, false},
		{"level 0", `{"release":10507}`, []int64{5, 32, 9}, false},
		{"level 23", `{"release":10507,"level":23}`, []int64{5, 32, 9}, false},
		{"a level under 0", `{"release":10507,"level":-1}`, []int64{5, 32, 9}, false},
		{"no release", `{"level":19}`, []int64{5, 32, 9}, false},
		{"a release there was not", `{"release":10503,"level":19}`, []int64{5, 32, 9}, false},
		{"a release to come", `{"release":10601,"level":19}`, []int64{5, 32, 9}, false},
		{"not params", `[]`, []int64{5, 32, 9}, false},
	} {
		if err := (zstdblocks.Op{}).Check(json.RawMessage(c.params), c.inputs, 100); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// The runs are read as zlibblocks@1's, whose tests have those that are bad.
func TestBuild(t *testing.T) {
	plain, other := bytes.Repeat([]byte("what a block holds, "), 60_000), bytes.Repeat([]byte("ends "), 100)
	pack := func(b []byte) []byte {
		out, err := zstd.V1_5_7.Simple(19).Compress(t.Context(), nil, b)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	one, ends := pack(plain[:1<<20]), pack(slices.Concat(plain[5:105], other[:7]))
	want := slices.Concat([]byte("a"), one, []byte("bc"), ends, other[1:10], []byte("d"))
	at := int64(3 + len(one))
	runs := blockpack.EncodeRuns([]blockpack.Run{
		{Off: 1, Packed: uint32(len(one)), From: []blockpack.Source{{Input: 2, Len: 1 << 20}}},
		{Off: at, Packed: uint32(len(ends)), From: []blockpack.Source{{Off: 5, Input: 2, Len: 100}, {Input: 3, Len: 7}}},
		{Off: at + int64(len(ends)), From: []blockpack.Source{{Off: 1, Input: 3, Len: 9}}},
	})
	for _, tt := range []struct {
		name, params string
		want         bool
	}{
		{"as it was made", `{"release":10507,"level":19}`, true},
		{"another level", `{"release":10507,"level":1}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(zstdblocks.Op{}); err != nil {
				t.Fatal(err)
			}
			ar := reassemble.New(st, reg)
			defer ar.Close()
			r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Op: "zstdblocks@1", Params: json.RawMessage(tt.params)}
			for _, b := range [][]byte{[]byte("abcd"), runs, plain, other} {
				r.Inputs = append(r.Inputs, reassemble.RefTo(st.PutBlob(b).ID, int64(len(b))))
			}
			r.Target.Size = int64(len(want))
			var got bytes.Buffer
			d, err := ar.BuildRecipe(t.Context(), r, &got)
			if ok := err == nil && bytes.Equal(got.Bytes(), want); ok != tt.want {
				t.Fatalf("built %d bytes of %d, %v", got.Len(), len(want), err)
			}
			if !tt.want {
				return
			}
			r.Target = reassemble.TargetOf(d)
			if _, err := st.PutRecipe(r); err != nil {
				t.Fatal(err)
			}
			optest.RandomRanges(t, ar, d.ID, want, 1, 40)
		})
	}
}

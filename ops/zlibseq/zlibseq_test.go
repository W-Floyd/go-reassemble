package zlibseq_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/zlibseq"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func TestStreams(t *testing.T) {
	six := zlib.Params{Level: 6, WindowBits: 15, MemLevel: 8}
	r := rand.New(rand.NewPCG(1, 2))
	plain := make([]byte, 3<<20)
	for i := range plain {
		plain[i] = byte(r.Uint32() % 7)
	}
	pack := func(b []byte) []byte {
		z, err := zlib.Deflate(nil, b, six)
		if err != nil {
			t.Fatal(err)
		}
		return z
	}
	type streams = []zlibseq.Stream
	z1, z2, z0 := pack(plain[:3000]), pack(plain[3000:3100]), pack(nil)
	n1, n2, n0 := int64(len(z1)), int64(len(z2)), int64(len(z0))
	large := bytes.Repeat([]byte("quick to compress "), zlibseq.MaxStream/18+1) // each range does
	zMax := pack(large[:zlibseq.MaxStream])

	// Thousands of streams, over several batches, with a gap of no, few and many bytes.
	var many streams
	var manyFile, manyResidue []byte
	manyPlain := plain
	for at := 0; at < len(manyPlain); {
		n := min(1+r.IntN(1500), len(manyPlain)-at)
		gap := make([]byte, []int{0, 3, 8, 28, 400}[r.IntN(5)])
		if len(many)%1000 == 999 {
			gap = make([]byte, 300<<10)
		}
		for i := range gap {
			gap[i] = byte(r.Uint32())
		}
		z := pack(manyPlain[at : at+n])
		s := zlibseq.Stream{Gap: int64(len(gap)), Plain: int64(n), Len: int64(len(z))}
		manyFile, manyResidue = append(append(manyFile, gap...), z...), append(manyResidue, gap...)
		if len(many)%50 == 49 { // kept
			s.Len = 0
			manyResidue = append(manyResidue, z...)
		}
		many = append(many, s)
		at += n
	}
	// Bytes a kept stream leaves in the residue are the next one's gap.
	for i := range many {
		if many[i].Len == 0 && i+1 < len(many) {
			many[i+1].Gap += int64(len(pack(manyPlain[plainTo(many[:i]):][:many[i].Plain])))
		}
	}
	manyFile, manyResidue = append(manyFile, "the end"...), append(manyResidue, "the end"...)

	for _, tt := range []struct {
		name    string
		p       zlib.Params
		plain   []byte
		residue string
		ss      streams
		cut     int    // of the index's end
		want    []byte // nil if it fails
	}{
		{"no streams", six, nil, "only this", nil, 0, []byte("only this")},
		{"between residue", six, plain[:3100], "abcd", streams{{1, 3000, n1}, {2, 100, n2}}, 0, slices.Concat([]byte("a"), z1, []byte("bc"), z2, []byte("d"))},
		{"no residue", six, plain[:3100], "", streams{{0, 3000, n1}, {0, 100, n2}}, 0, slices.Concat(z1, z2)},
		{"of nothing", six, plain[:3000], "a", streams{{0, 0, n0}, {1, 3000, n1}, {0, 0, n0}}, 0, slices.Concat(z0, []byte("a"), z1, z0)},
		{"one kept", six, plain[:3100], "abc" + string(z1), streams{{1, 3000, 0}, {2 + n1, 100, n2}}, 0, slices.Concat([]byte("abc"), z1, z2)},
		{"all kept", six, plain[:3000], string(z1), streams{{0, 3000, 0}}, 0, z1},
		{"the largest", six, large[:zlibseq.MaxStream], "", streams{{0, zlibseq.MaxStream, int64(len(zMax))}}, 0, zMax},
		{"thousands", six, manyPlain, string(manyResidue), many, 0, manyFile},

		{"larger than the largest", six, large[:zlibseq.MaxStream+1], "", streams{{0, zlibseq.MaxStream + 1, 100}}, 0, nil},
		{"another length", six, plain[:3000], "", streams{{0, 3000, n1 + 1}}, 0, nil},
		{"another plain length", six, plain[:3000], "", streams{{0, 2999, n1}}, 0, nil},
		{"too short for a stream", six, plain[:3000], "", streams{{0, 3000, 7}}, 0, nil},
		{"past the plain text", six, plain[:100], "", streams{{0, 3000, n1}}, 0, nil},
		{"past the residue", six, plain[:3000], "a", streams{{2, 3000, n1}}, 0, nil},
		{"lengths whose sum overflows", six, plain[:3000], "a", streams{{1 << 62, 1000, n1}, {1 << 62, 1000, n1}, {1 << 62, 1000, n1}, {1 << 62, 0, n1}}, 0, nil},
		{"negative", six, plain[:3000], "a", streams{{-1, 3000, n1}}, 0, nil},
		{"the index cut short", six, plain[:3100], "", streams{{0, 3000, n1}, {0, 100, n2}}, 1, nil},
		{"level 10", zlib.Params{Level: 10, WindowBits: 15, MemLevel: 8}, plain[:3000], "", streams{{0, 3000, n1}}, 0, nil},
		{"raw", zlib.Params{Level: 6, WindowBits: -15, MemLevel: 8}, plain[:3000], "", streams{{0, 3000, n1 - 6}}, 0, nil},
		{"memLevel 0", zlib.Params{Level: 6, WindowBits: 15}, plain[:3000], "", streams{{0, 3000, n1}}, 0, nil},
		{"strategy 5", zlib.Params{Level: 6, WindowBits: 15, MemLevel: 8, Strategy: 5}, plain[:3000], "", streams{{0, 3000, n1}}, 0, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			st := memstore.New()
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(zlibseq.Op{}); err != nil {
				t.Fatal(err)
			}
			ar := reassemble.New(st, reg)
			defer ar.Close()
			r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Op: zlibseq.ID.String()}
			r.Params, _ = json.Marshal(tt.p)
			var index []byte
			r.Target.Size = int64(len(tt.residue))
			for _, s := range tt.ss {
				index = zlibseq.AppendStream(index, s)
				r.Target.Size += s.Len
			}
			if tt.want != nil && int64(len(tt.want)) != r.Target.Size {
				t.Fatalf("the row lays out %d bytes, wants %d", r.Target.Size, len(tt.want))
			}
			for _, b := range [][]byte{tt.plain, []byte(tt.residue), index[:len(index)-tt.cut]} {
				r.Inputs = append(r.Inputs, reassemble.RefTo(st.PutBlob(b).ID, int64(len(b))))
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
			optest.RandomRanges(t, ar, d.ID, tt.want, 1, 60)
		})
	}
}

func plainTo(ss []zlibseq.Stream) (n int64) {
	for _, s := range ss {
		n += s.Plain
	}
	return n
}

// An index saying it has more than it does allocates nothing by it.
func TestIndexHuge(t *testing.T) {
	if err := (zlibseq.Op{}).Check(json.RawMessage(`{"level":6,"windowBits":15,"memLevel":8,"strategy":0}`), []int64{1, 1, zlibseq.MaxIndex + 1}, 1<<40); err == nil {
		t.Error("an index past MaxIndex passes Check")
	}
}

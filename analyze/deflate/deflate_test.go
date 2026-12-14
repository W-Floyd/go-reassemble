package deflate_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/builtin"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// zlibGzip wraps a raw stream the pinned zlib makes in a gzip member.
func zlibGzip(plain []byte, p izlib.Params) []byte {
	raw, err := izlib.Deflate(nil, plain, p)
	if err != nil {
		panic(err)
	}
	b := append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, raw...)
	b = binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(plain))
	return binary.LittleEndian.AppendUint32(b, uint32(len(plain)))
}

// Every path decomposes a gzip into the same plain text and rebuilds it: zlib's own
// streams by zlib@1, others by preflate, large ones split.
func TestAnalyze(t *testing.T) {
	var text bytes.Buffer
	for i := range 20000 {
		fmt.Fprintf(&text, "line %d of some plain text, repeated with a counter\n", i)
	}
	goGzip := func(level int) []byte {
		var gz bytes.Buffer
		w, _ := gzip.NewWriterLevel(&gz, level)
		w.Write(text.Bytes())
		w.Close()
		return gz.Bytes()
	}
	for _, tt := range []struct {
		name       string
		splitAbove int64
		data       []byte
		op         string // the deflate stream's recipe
	}{
		{"stream", 1 << 62, goGzip(gzip.DefaultCompression), "preflate@1"},
		{"split", 0, goGzip(gzip.DefaultCompression), "preflate@1"},
		{"split, stored blocks", 0, goGzip(gzip.NoCompression), "preflate@1"},
		{"split, best", 0, goGzip(gzip.BestCompression), "preflate@1"},
		{"zlib -6", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 8}), "zlib@1"},
		{"zlib -9", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 9, WindowBits: -15, MemLevel: 8}), "zlib@1"},
		{"zlib -6, memLevel 9: not tried per stream", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 9}), "preflate@1"},
		{"zlib -6, filtered", 1 << 62, zlibGzip(text.Bytes(), izlib.Params{Level: 6, WindowBits: -15, MemLevel: 8, Strategy: 1}), "preflate@1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer deflate.SetSplitAbove(tt.splitAbove)()
			gz := bytes.NewBuffer(tt.data)
			st := memstore.New()
			a := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(gz.Bytes()), reassemble.Hint{Path: "x.gz"})
			if err != nil {
				t.Fatal(err)
			}
			dg := reassemble.NewDigester(reassemble.DefaultHash)
			dg.Write(text.Bytes())
			if ok, err := a.Exists(dg.Sum().ID); err != nil || !ok {
				t.Fatalf("plain text not stored: %v", err)
			}
			if _, err := st.BlobSize(d.ID); err == nil {
				t.Error("the gzip is stored whole")
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("rebuild: %v", err)
			}
			var ops []string
			if err := st.AllRecipes(func(r *reassemble.Recipe) error {
				if r.Op != "splice@1" && r.Op != "tar@1" {
					ops = append(ops, r.Op)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if len(ops) != 1 || ops[0] != tt.op {
				t.Errorf("stream decomposed by %v, want %s", ops, tt.op)
			}
		})
	}
}

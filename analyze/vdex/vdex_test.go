package vdex

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// dexFile is a DEX file of size bytes whose header says it is says.
func dexFile(size, says int) []byte {
	b := bytes.Repeat([]byte{9}, size)
	copy(b, "dex\n039\x00")
	binary.LittleEndian.PutUint32(b[0x20:], uint32(says))
	return b
}

// TestWalk: the files are where the sections say, whatever their order, and the spans cover all;
// a header that lies is refused.
func TestWalk(t *testing.T) {
	type section struct{ kind, off, size uint32 }
	file := func(count uint32, ss []section, body ...[]byte) []byte {
		b := binary.LittleEndian.AppendUint32([]byte("vdex027\x00"), count)
		for _, s := range ss {
			for _, v := range []uint32{s.kind, s.off, s.size} {
				b = binary.LittleEndian.AppendUint32(b, v)
			}
		}
		return append(b, slices.Concat(body...)...)
	}
	sums, tail := make([]byte, 8), []byte("tail")
	two := slices.Concat(dexFile(201, 201), make([]byte, 3), dexFile(300, 300))
	type member struct {
		name     string
		off, len int64
	}
	for _, tt := range []struct {
		name  string
		data  []byte
		sniff bool
		want  []member // nil: refused
	}{
		{"two files", file(2, []section{{0, 36, 8}, {1, 44, 504}}, sums, two, tail), true,
			[]member{{"classes.dex", 44, 201}, {"classes2.dex", 248, 300}}},
		{"none between them, nor after", file(2, []section{{0, 36, 8}, {1, 44, 500}}, sums, dexFile(200, 200), dexFile(300, 300)), true,
			[]member{{"classes.dex", 44, 200}, {"classes2.dex", 244, 300}}},
		{"fewer files than checksums", file(2, []section{{0, 36, 8}, {1, 44, 200}}, sums, dexFile(200, 200), tail), true, nil},
		{"more files than checksums", file(2, []section{{0, 36, 4}, {1, 40, 500}}, sums[:4], dexFile(200, 200), dexFile(300, 300)), true, nil},
		{"checksums after", file(2, []section{{1, 36, 504}, {0, 540, 8}}, two, sums), true,
			[]member{{"classes.dex", 36, 201}, {"classes2.dex", 240, 300}}},
		{"a gap before the files", file(2, []section{{0, 36, 4}, {1, 48, 200}}, sums[:4], sums, dexFile(200, 200)), true,
			[]member{{"classes.dex", 48, 200}}},
		{"another version", bytes.Replace(file(2, []section{{0, 36, 8}, {1, 44, 504}}, sums, two), []byte("027"), []byte("021"), 1), false, nil},
		{"Android 10's, for Analyze only", []byte("vdex021\x00002\x00\x01\x00\x00\x00"), true, nil},
		{"Android 10's, cut short", []byte("vdex021\x00002\x00\x01\x00\x00"), false, nil},
		{"Android 10's, of no files", []byte("vdex021\x00002\x00\x00\x00\x00\x00"), false, nil},
		{"Android 10's, without its DEX files", []byte("vdex021\x00000\x00\x01\x00\x00\x00"), false, nil},
		{"version 020", []byte("vdex020\x00002\x00\x01\x00\x00\x00"), false, nil},
		{"no sections", file(0, nil), false, nil},
		{"sections without end", file(1<<32-1, []section{{0, 36, 8}, {1, 44, 504}}, sums, two), false, nil},
		{"checksums without end", file(2, []section{{0, 36, 1<<32 - 4}, {1, 44, 504}}, sums, two), false, nil},
		{"files in the header", file(2, []section{{0, 36, 4}, {1, 8, 200}}, dexFile(200, 200)), false, nil},
		{"files past the end", file(2, []section{{0, 36, 4}, {1, 40, 1<<32 - 1}}, sums[:4], dexFile(200, 200)), true, nil},
		{"a file larger than its section", file(2, []section{{0, 36, 4}, {1, 40, 200}}, sums[:4], dexFile(200, 204), tail), true, nil},
		{"a file of no size", file(2, []section{{0, 36, 4}, {1, 40, 200}}, sums[:4], dexFile(200, 0)), true, nil},
		{"a section less than a file", file(2, []section{{0, 36, 4}, {1, 40, 100}}, sums[:4], dexFile(100, 100), make([]byte, 100)), true, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := (Analyzer{}).Sniff(tt.data, int64(len(tt.data)), reassemble.Hint{}); got != tt.sniff {
				t.Errorf("sniffed: %v", got)
			}
			for _, size := range []int64{int64(len(tt.data)), -1} {
				var got []member
				at := int64(0)
				err := (Analyzer{}).Stream(context.Background(), bytes.NewReader(tt.data), size, func(s reassemble.Span) error {
					if s.Off != at || s.Len <= 0 {
						t.Errorf("a span of %d at %d, after %d", s.Len, s.Off, at)
					}
					if at += s.Len; s.Member != nil {
						got = append(got, member{s.Member.Path, s.Off, s.Len})
					}
					return nil
				})
				if tt.want == nil {
					if err == nil {
						t.Errorf("size %d: taken, as %v", size, got)
					}
					continue
				}
				if err != nil || !slices.Equal(got, tt.want) || at != int64(len(tt.data)) {
					t.Errorf("size %d: %v, %v, to %d of %d", size, got, err, at, len(tt.data))
				}
			}
		})
	}
}

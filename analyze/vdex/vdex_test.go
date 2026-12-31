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

// container is a DEX container of files of sizes, whose headers say what set makes them.
func container(set func(i int, h []byte), sizes ...int) []byte {
	total := 0
	for _, n := range sizes {
		total += n
	}
	var out []byte
	for i, n := range sizes {
		b := dexFile(n, n)
		copy(b, "dex\n041\x00")
		binary.LittleEndian.PutUint32(b[0x70:], uint32(total))
		binary.LittleEndian.PutUint32(b[0x74:], uint32(len(out)))
		if set != nil {
			set(i, b)
		}
		out = append(out, b...)
	}
	return out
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
	// of is a file of n checksums and DEX files.
	of := func(n int, dex ...[]byte) []byte {
		b := slices.Concat(dex...)
		return file(2, []section{{0, 36, uint32(4 * n)}, {1, uint32(36 + 4*n), uint32(len(b))}}, make([]byte, 4*n), b)
	}
	set := func(which, at int, v uint32) func(int, []byte) {
		return func(i int, h []byte) {
			if i == which {
				binary.LittleEndian.PutUint32(h[at:], v)
			}
		}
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
		{"a container of one", of(1, container(nil, 201)), true, []member{{"classes.dex", 40, 201}}},
		{"a container of three", of(3, container(nil, 200, 120, 301)), true, []member{{"classes.dex", 48, 621}}},
		{"a container, a file and a container", of(4, container(nil, 200, 121), make([]byte, 3), dexFile(300, 300), container(nil, 120)), true,
			[]member{{"classes.dex", 52, 321}, {"classes2.dex", 376, 300}, {"classes3.dex", 676, 120}}},
		{"a container of more files than checksums", of(1, container(nil, 200, 120)), true, nil},
		{"a container of fewer files than checksums", of(3, container(nil, 200, 120)), true, nil},
		{"a container of files not aligned", of(2, container(nil, 201, 120)), true, nil},
		{"a container past the end", of(1, container(set(0, 0x70, 1<<32-1), 200)), true, nil},
		{"a container of no size", of(1, container(set(0, 0x70, 0), 200)), true, nil},
		{"a container less than its file", of(1, container(set(0, 0x70, 196), 200)), true, nil},
		{"a container that ends in its second file", of(2, container(func(_ int, h []byte) { binary.LittleEndian.PutUint32(h[0x70:], 260) }, 200, 120)), true, nil},
		{"a container that starts elsewhere", of(1, container(set(0, 0x74, 200), 200)), true, nil},
		{"a container whose second file is elsewhere", of(2, container(set(1, 0x74, 0), 200, 120)), true, nil},
		{"a container whose second file is of another", of(2, container(set(1, 0x70, 120), 200, 120)), true, nil},
		{"a container whose second file is of no size", of(2, container(set(1, 0x20, 0), 200, 120)), true, nil},
		{"a container whose second file is not one", of(2, container(func(i int, h []byte) { copy(h, []string{"dex\n041", "dex\n039"}[i]) }, 200, 120)), true, nil},
		{"a container's header cut short", of(1, container(nil, 200)[:0x74]), true, nil},
		{"a newer version", of(1, bytes.Replace(container(nil, 200), []byte("041"), []byte("042"), 1)), false, nil},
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

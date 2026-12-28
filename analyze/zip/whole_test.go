package zip

import (
	"archive/zip"
	"bytes"
	"slices"
	"strconv"
	"testing"
)

func TestWhole(t *testing.T) {
	make := func(n int, comment string) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for i := range n {
			f, _ := w.CreateHeader(&zip.FileHeader{Name: strconv.Itoa(i)})
			f.Write([]byte("x"))
		}
		w.SetComment(comment)
		w.Close()
		return b.Bytes()
	}
	few, many := make(3, ""), make(1<<16, "") // many: a zip64 end record
	disk := bytes.Clone(few)
	disk[len(disk)-18] = 1
	for _, tt := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"zip", few, true},
		{"zip64", many, true},
		{"comment", make(3, "a comment"), true},
		{"comment like an end record", make(3, string(few[len(few)-22:])+"more"), true},
		{"no files", make(0, ""), false},
		{"empty", nil, false},
		{"a byte before", append([]byte{'P'}, few...), false},
		{"a byte before, zip64", append([]byte{'P'}, many...), false},
		{"a byte after", append(bytes.Clone(few), 0), false},
		{"cut short", few[:len(few)-1], false},
		{"a byte missing", slices.Delete(bytes.Clone(few), 40, 41), false},
		{"a byte missing, zip64", slices.Delete(bytes.Clone(many), 40, 41), false},
		{"a byte more, zip64", slices.Insert(bytes.Clone(many), 40, 0), false},
		{"last of several disks", disk, false},
		{"end record alone", few[len(few)-22:], false},
	} {
		if got := (Analyzer{}).Whole(bytes.NewReader(tt.b), int64(len(tt.b))); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

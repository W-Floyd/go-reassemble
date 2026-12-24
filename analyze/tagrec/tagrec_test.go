package tagrec_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

func record(kind byte, id, data int, body []byte) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte{kind}, uint16(id))
	b = le.AppendUint32(b, uint32(len(body)))
	return append(le.AppendUint16(b, uint16(data)), body...)
}

var first = record(1, 1, 1, []byte{1})

// step is tags alone, and with is tags and their data.
func step(tags string) []byte { return record(2, 7, 0, []byte(tags)) }
func with(tags string, data []byte) []byte {
	return append(record(2, 7, 1, []byte(tags)), record(4, 7, 1, data)...)
}

func TestTagrec(t *testing.T) {
	a, b, c := noise(1, 70_000), noise(2, 5000), noise(3, 200_000)
	file := func(name string, more string) string { return "TargetPath=/fs/sda0/;Name=" + name + ";Tag=FIL;" + more }
	img := func(rs ...[]byte) []byte { return slices.Concat(append([][]byte{first}, rs...)...) }
	of := func(name string, data []byte) []byte { return with(file(name, ""), data) }
	type want map[string][]byte
	good := img(step("Tag=NOP;CPU=x;"), of("a", a), of("b", b), step("Tag=NOP;"))
	edit := func(at int, v ...byte) []byte { b := slices.Clone(good); copy(b[at:], v); return b }
	const tagsAt = 10 // of the first tags record
	for _, tt := range []struct {
		name string
		data []byte
		want want // nil if it is refused
	}{
		{"files and steps", good, want{"fs/sda0/a": a, "fs/sda0/b": b}},
		{"one, to the end", img(of("a", a)), want{"fs/sda0/a": a}},
		{"in parts", img(with(file("c", ""), c[:90_000]), with(file("c", "Append=On;"), c[90_000:180_000]), with(file("c", "Append=On;"), c[180_000:]), of("b", b)),
			want{"fs/sda0/c": c, "fs/sda0/b": b}},
		{"parts with a step between", img(with(file("c", ""), c[:90_000]), step("Tag=NOP;"), with(file("c", "Append=On;"), c[90_000:])), want{"fs/sda0/c": c}},
		{"images of one name", img(with("Name=boot;Tag=NOR_FLASH;SEL_VARIANT=[1];", a), with("Name=boot;Tag=NOR_FLASH;SEL_VARIANT=[2];", b), with("Name=boot (2);Tag=IPL;", c)),
			want{"boot": a, "boot (2)": b, "boot (2) (2)": c}},
		{"files of one path", img(of("a", a), of("a", b)), want{"fs/sda0/a": a, "fs/sda0/a (2)": b}},
		{"files of one content", img(of("a", a), of("a2", a)), want{"fs/sda0/a": a, "fs/sda0/a2": a}},
		{"no name", img(with("Tag=IPL;", a), with("CPU=x;", b)), want{"IPL": a, "data": b}},
		{"an empty file", img(of("a", nil), of("b", b)), want{"fs/sda0/a": nil, "fs/sda0/b": b}},
		{"slashes", img(with("TargetPath=//fs//x/;Name=/a;", a)), want{"fs/x/a": a}},

		{"nothing", img(), nil},
		{"steps only", img(step("Tag=NOP;")), nil},
		{"empty files only", img(of("a", nil)), nil},
		{"cut in data", good[:len(good)-30-9-8], nil},
		{"cut in a header", good[:len(good)-13], nil},
		{"cut in tags", good[:len(good)-2], nil},
		{"tags with no data after them", img(of("a", a), record(2, 7, 1, []byte("Tag=FIL;Name=b;"))), nil},
		{"tags in place of data", img(of("a", a), record(2, 7, 1, []byte("Tag=FIL;Name=b;")), of("b", b)), nil},
		{"data of another id", img(of("a", a), record(2, 7, 1, []byte("Tag=FIL;Name=b;")), record(4, 8, 1, b)), nil},
		{"data with no tags", img(of("a", a), record(4, 7, 1, b)), nil},
		{"two data records", img(of("a", a), record(2, 7, 2, []byte("Tag=FIL;Name=b;")), record(4, 7, 1, b), record(4, 7, 1, b)), nil},
		{"an unknown type", img(of("a", a), record(3, 7, 1, b)), nil},
		{"a second start", img(of("a", a), first, of("b", b)), nil},
		{"another start", edit(0, 1, 2), nil},
		{"tags longer than the file", edit(tagsAt+3, 0xff, 0xff, 0xff, 0xff), nil},
		{"bytes after the last record", append(slices.Clone(good), 0), nil},
		{"continues nothing", img(with(file("a", "Append=On;"), a)), nil},
		{"continues another", img(of("a", a), with(file("b", "Append=On;"), b)), nil},
		{"continues one further back", img(of("a", a), of("b", b), with(file("a", "Append=On;"), c)), nil},
		{"tags that do not end", img(of("a", a), step("Tag=NOP")), nil},
		{"a tag with no value", img(of("a", a), step("Tag=NOP;Name;")), nil},
		{"a tag twice", img(of("a", a), step("Tag=NOP;Tag=FIL;")), nil},
		{"binary tags", img(of("a", a), step("Tag=\x00NOP;")), nil},
		{"a path up", img(of("../../a", a)), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			defer ar.Close()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "x.bin"})
			if err != nil {
				t.Fatal(err)
			}
			build := func(h reassemble.Hash) []byte {
				var got bytes.Buffer
				if err := ar.Build(ctx, h, &got); err != nil {
					t.Error(err)
				}
				return got.Bytes()
			}
			if !bytes.Equal(build(d.ID), tt.data) {
				t.Error("rebuilt otherwise")
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == nil {
				if len(rs) != 0 {
					t.Errorf("recipe %+v", rs[0])
				}
				return
			}
			if len(rs) != 1 || rs[0].Op != "splice@1" || rs[0].Meta.Analyzer != "tagrec@1" {
				t.Fatalf("recipes %+v", rs)
			}
			got := map[string][]byte{}
			for _, e := range rs[0].Meta.Entries {
				got[e.Path] = build(rs[0].Inputs[e.Input].Ref.ID)
			}
			for _, e := range rs[0].Meta.Empty {
				got[e.Path] = nil
			}
			for name, want := range tt.want {
				if g, ok := got[name]; !ok || !bytes.Equal(g, want) {
					t.Errorf("%s is %d bytes, want %d as it holds (listed: %v)", name, len(g), len(want), ok)
				}
			}
			if len(got) != len(tt.want) || len(rs[0].Meta.Entries)+len(rs[0].Meta.Empty) != len(tt.want) {
				t.Errorf("%d files, want %d", len(got), len(tt.want))
			}
		})
	}
}

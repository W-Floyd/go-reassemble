package fdt_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/fdt"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/ops/dtb"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// ingest is what the tree b is stored as: its source, and the recipe's inputs, 0 if it is kept whole.
func ingest(t *testing.T, name string, b []byte) (source string, inputs int) {
	t.Helper()
	// Rebuilt, as the analyzer's word that it compared them is not enough here.
	a := reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithLog(t.Logf), reassemble.WithRebuildAll(true))
	defer a.Close()
	ctx := context.Background()
	d, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: name})
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), b) {
		t.Fatalf("rebuild: %v", err)
	}
	rs, err := a.Store().Recipes(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		return "", 0
	}
	if rs[0].Op != "dtb@1" || rs[0].Meta.Analyzer != "fdt@1" {
		t.Fatalf("%s by %s", rs[0].Op, rs[0].Meta.Analyzer)
	}
	if got := rs[0].Meta.Entries[0].Path; got != "tree.dts" {
		t.Errorf("source called %s", got)
	}
	var src bytes.Buffer
	if err := a.Build(ctx, rs[0].Inputs[0].Ref.ID, &src); err != nil {
		t.Fatal(err)
	}
	return src.String(), len(rs[0].Inputs)
}

const board = `/dts-v1/;

/memreserve/ 0x80000000 0x10000;

/ {
	compatible = "a,board", "a,soc";
	#address-cells = <0x1>;
	#size-cells = <0x1>;
	interrupt-parent = <&gic>;

	aliases {
		serial0 = "/soc/uart@100";
	};

	gic: gic {
		#interrupt-cells = <0x3>;
		interrupt-controller;
		phandle = <0x1>;
	};

	soc {
		#address-cells = <0x1>;
		#size-cells = <0x1>;
		ranges;

		clk_a: clk@0 {
			#clock-cells = <0x1>;
			reg = <0x0 0x10>, <0x20 0x10>;
			phandle = <0x2>;
		};

		serial0: uart@100 {
			reg = <0x100 0x10>;
			interrupts = <0x0 0x1 0x4>, <0x0 0x2 0x4>;
			clocks = <&clk_a 0x5>, <0x0>, <&clk_a 0x6>;
			phandle = <0x3>;
			label = "a \"quoted\"\\\n";
			empty = "";
			mac = [00 11 22 33 44 55];
			odd = [00 00 41];
			vendor,on-gpio = <0x2 0x18 0x0>;
			vendor,clocks = <0x2 0x1>;
		};

		dma {
			sound-dai = <0x3>;
			next-level-cache = <&serial0>;
			resets = <0x9 0x1>;
		};
	};
};
`

func compile(t *testing.T, src string, pad int) []byte {
	t.Helper()
	b, err := dtb.Compile([]byte(src), nil, dtb.Params{}, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, make([]byte, pad)...)
	binary.BigEndian.PutUint32(b[4:], uint32(len(b)))
	return b
}

func TestIngest(t *testing.T) {
	src := strings.ReplaceAll(board, "clk_a", "clk_0")
	plain := compile(t, src, 0)
	be := binary.BigEndian
	mod := func(f func(b []byte) []byte) []byte {
		b := f(bytes.Clone(plain))
		be.PutUint32(b[4:], uint32(len(b)))
		return b
	}
	stringsAt := int(be.Uint32(plain[12:]))
	fit := "/dts-v1/;\n/ {\n\tdata = <" + strings.Repeat("0x90abcdef ", 20<<10) + ">;\n};\n"
	deep := "/dts-v1/;\n/ {" + strings.Repeat("a {", dtb.MaxDepth-1) + strings.Repeat("};", dtb.MaxDepth) + "\n"
	for _, tt := range []struct {
		name   string
		data   []byte
		inputs int    // 0: kept whole
		source string // "" if any will do
	}{
		{"references and lists", plain, 1, src},
		{"padded", compile(t, src, 4096), 1, src},
		{"a partition of it", append(bytes.Clone(plain), make([]byte, 1<<20)...), 1, src},
		{"two nodes of a name", compile(t, `/dts-v1/;
/ {
	x { a: r { phandle = <1>; }; };
	y { b: r { phandle = <2>; }; };
	z { vcc-supply = <&a>; vdd-supply = <&b>; };
};`, 0), 1, `/dts-v1/;

/ {
	x {
		x_r: r {
			phandle = <0x1>;
		};
	};

	y {
		y_r: r {
			phandle = <0x2>;
		};
	};

	z {
		vcc-supply = <&x_r>;
		vdd-supply = <&y_r>;
	};
};
`},
		{"a phandle two nodes say", compile(t, "/dts-v1/;\n/ { a { phandle = <1>; }; b { phandle = <1>; x-supply = <1>; }; };", 0), 1, ""},
		{"labels it says", compile(t, "/dts-v1/;\n/ { a@1 { phandle = <1>; }; b { x-supply = <1>; }; __symbols__ { vcc = \"/a@1\"; }; };", 0), 1,
			"/dts-v1/;\n\n/ {\n\tvcc: a@1 {\n\t\tphandle = <0x1>;\n\t};\n\n\tb {\n\t\tx-supply = <&vcc>;\n\t};\n\n\t__symbols__ {\n\t\tvcc = \"/a@1\";\n\t};\n};\n"},
		{"boot CPU", mod(func(b []byte) []byte { b[31] = 3; return b }), 1, src},
		{"a name no property has, first", mod(func(b []byte) []byte {
			be.PutUint32(b[32:], be.Uint32(b[32:])+7)
			b = slices.Insert(b, stringsAt, []byte("unused\x00")...)
			return moveNames(b, 7)
		}), 2, src},
		{"a name no property has, last", mod(func(b []byte) []byte {
			be.PutUint32(b[32:], be.Uint32(b[32:])+7)
			return append(b, "unused\x00"...)
		}), 2, src},
		{"as deep as may be", compile(t, deep, 0), 1, ""},
		{"no properties", compile(t, "/dts-v1/;\n/ {};", 0), 1, "/dts-v1/;\n\n/ {\n};\n"},

		{"a file in it", compile(t, fit, 0), 0, ""},
		{"cut short", plain[:len(plain)-1], 0, ""},
		{"bytes after it", append(bytes.Clone(plain), 0, 1), 0, ""},
		{"two", append(bytes.Clone(plain), plain...), 0, ""},
		{"padded with more than zeros", mod(func(b []byte) []byte { return append(b, 0, 1) }), 0, ""},
		{"a version before", mod(func(b []byte) []byte { b[23] = 16; return b }), 0, ""},
		{"padding in the tree that is not zero", mod(func(b []byte) []byte {
			b[bytes.Index(b, []byte("aliases\x00"))-1]++ // the token before it
			return b
		}), 0, ""},
		{"a no-op in the tree", mod(func(b []byte) []byte {
			be.PutUint32(b[12:], uint32(stringsAt+4))
			be.PutUint32(b[36:], be.Uint32(b[36:])+4)
			return slices.Insert(b, stringsAt-4, 0, 0, 0, 4)
		}), 0, ""},
		{"a property past the end", mod(func(b []byte) []byte { b[int(be.Uint32(b[8:]))+12] = 0xff; return b }), 0, ""},
		{"a name past the end", mod(func(b []byte) []byte { b[int(be.Uint32(b[8:]))+16] = 0xff; return b }), 0, ""},
		{"a name of other bytes", mod(func(b []byte) []byte { b[stringsAt] = '\n'; return b }), 0, ""},
		{"a tree at no such place", mod(func(b []byte) []byte { be.PutUint32(b[8:], 0xfffffff0); return b }), 0, ""},
		{"nothing but a header", mod(func(b []byte) []byte { return b[:40] }), 0, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, inputs := ingest(t, "board.dtb", tt.data)
			if inputs != tt.inputs {
				t.Fatalf("%d inputs, want %d", inputs, tt.inputs)
			}
			if tt.source != "" && got != tt.source {
				t.Errorf("source:\n%s\nwant:\n%s", got, tt.source)
			}
		})
	}
}

// A tree has one recipe wherever it is, so what its source is called cannot go by the tree's
// name there, which would be that of whichever place was looked at first.
func TestName(t *testing.T) {
	b := compile(t, board, 0)
	for _, names := range [][]string{{"board.dtb", "0-1-2.dtb"}, {"0-1-2.dtb", "board.dtb"}, {"over.dtbo", ""}} {
		a := reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithLog(t.Logf))
		defer a.Close()
		for _, name := range names {
			d, err := a.Ingest(t.Context(), bytes.NewReader(b), reassemble.Hint{Path: name})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := a.Store().Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(rs) != 1 || len(rs[0].Meta.Entries) != 1 || rs[0].Meta.Entries[0].Path != "tree.dts" {
				t.Errorf("%q, after %q: %d recipes, entries %+v", names, name, len(rs), rs[0].Meta.Entries)
			}
		}
	}
}

// moveNames adds by to where each property of the tree b says its name is.
func moveNames(b []byte, by uint32) []byte {
	be := binary.BigEndian
	for at := int(be.Uint32(b[8:])); ; {
		token := be.Uint32(b[at:])
		at += 4
		switch token {
		case dtb.BeginNode:
			at += (bytes.IndexByte(b[at:], 0) + 4) &^ 3
		case dtb.Property:
			be.PutUint32(b[at+4:], be.Uint32(b[at+4:])+by)
			at += 8 + int(be.Uint32(b[at:])+3)&^3
		case dtb.End:
			return b
		}
	}
}

type object struct{ *bytes.Reader }

func (object) Digests() reassemble.Digests { return reassemble.Digests{} }
func (object) Hint() reassemble.Hint       { return reassemble.Hint{Path: "board.dtb"} }

// kept is an Emitter that keeps the inputs an analyzer gives it.
type kept struct {
	reassemble.Emitter
	inputs [][]byte
}

func (k *kept) Child(r io.Reader, _ reassemble.Hint) (reassemble.InputSpec, error) {
	b, err := io.ReadAll(r)
	k.inputs = append(k.inputs, b)
	return reassemble.InputSpec{}, err
}
func (k *kept) Raw(r io.Reader) (reassemble.InputSpec, error) { return k.Child(r, reassemble.Hint{}) }
func (k *kept) Data(b []byte) (reassemble.InputSpec, error)   { return k.Raw(bytes.NewReader(b)) }

// Whatever a tree is, what the analyzer proposes for it, if anything, builds it.
func FuzzAnalyze(f *testing.F) {
	b, err := dtb.Compile([]byte(board), nil, dtb.Params{}, 1<<30)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= 8 && int64(binary.BigEndian.Uint32(b[4:])) > int64(len(b)) {
			binary.BigEndian.PutUint32(b[4:], uint32(len(b)))
		}
		var k kept
		p, err := fdt.Analyzer{}.Analyze(t.Context(), object{bytes.NewReader(b)}, &k)
		if err != nil {
			return
		}
		got, err := dtb.Compile(k.inputs[0], append(k.inputs, nil)[1], p.Params.(dtb.Params), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		if got = append(got, make([]byte, len(b)-len(got))...); !bytes.Equal(got, b) {
			t.Error("builds another tree")
		}
	})
}

// TestTrees ingests the trees in $DTB_DIR, if set, and says how many are kept whole.
func TestTrees(t *testing.T) {
	dir := os.Getenv("DTB_DIR")
	if dir == "" {
		t.Skip("DTB_DIR not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.dtb"))
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) < 4 || binary.BigEndian.Uint32(b) != dtb.Magic {
			continue
		}
		src, inputs := ingest(t, filepath.Base(p), b)
		t.Logf("RESULT %s: %d bytes, %d inputs, source %d", filepath.Base(p), len(b), inputs, len(src))
		if out := os.Getenv("DTS_OUT"); out != "" && inputs > 0 {
			if err := os.WriteFile(filepath.Join(out, filepath.Base(p)+".dts"), []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

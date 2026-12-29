package dtb

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestCompile(t *testing.T) {
	in := func(s string) string { return "/dts-v1/;\n/ {" + s + "};" }
	for _, tt := range []struct {
		name, source string
		tree         string // the structure block in hex, spaces aside; "" if it does not compile
		strings      string
	}{
		{"empty", in(""), "00000001 00000000 00000002 00000009", ""},
		{"no value, and cells", in("a; b = <1 0x2>;"), "00000001 00000000 00000003 00000000 00000000 00000003 00000008 00000002 00000001 00000002 00000002 00000009", "a\x00b\x00"},
		{"a name that ends another", in("ab; b;"), "00000001 00000000 00000003 00000000 00000000 00000003 00000000 00000001 00000002 00000009", "ab\x00"},
		{"a string, padded", in(`a = "\"\\";`), "00000001 00000000 00000003 00000003 00000000 225c0000 00000002 00000009", "a\x00"},
		{"a comment in a string", in(`a = "//";`), "00000001 00000000 00000003 00000003 00000000 2f2f0000 00000002 00000009", "a\x00"},
		{"a label", in("a = <&l>; l: n { phandle = <5>; };"), "00000001 00000000 00000003 00000004 00000000 00000005 00000001 6e000000 00000003 00000004 00000002 00000005 00000002 00000002 00000009", "a\x00phandle\x00"},

		{"nothing", "", "", ""},
		{"no version", "/ {};", "", ""},
		{"no end", "/dts-v1/;\n/ {", "", ""},
		{"text after it", in("") + " x", "", ""},
		{"two roots", in("") + "/ {};", "", ""},
		{"a comment with no end", in("") + "/* ", "", ""},
		{"a comment that is its own end", in("") + "/*/", "", ""},
		{"a string with no end", "/dts-v1/;\n/ {a = \"", "", ""},
		{"a string that ends in a backslash", "/dts-v1/;\n/ {a = \"\\", "", ""},
		{"another escape", in(`a = "\x41";`), "", ""},
		{"a string over two lines", in("a = \"\n\";"), "", ""},
		{"half a byte", in("a = [1];"), "", ""},
		{"a cell of 33 bits", in("a = <0x100000000>;"), "", ""},
		{"a cell in octal", in("a = <010>;"), "", ""},
		{"a cell with a sign", in("a = <-1>;"), "", ""},
		{"a cell with an underscore", in("a = <1_0>;"), "", ""},
		{"no digits", in("a = <0x>;"), "", ""},
		{"no semicolon", in("a"), "", ""},
		{"no value after =", in("a = ;"), "", ""},
		{"no value after a comma", in("a = <1>,;"), "", ""},
		{"no such label", in("a = <&l>;"), "", ""},
		{"a label of a node with no phandle", in("a = <&l>; l: n {};"), "", ""},
		{"a label twice", in("l: n {}; l: m {};"), "", ""},
		{"a label of a property", in("l: a;"), "", ""},
		{"a label that is a number", in("1: n {};"), "", ""},
		{"a phandle that is a reference", in("l: n { phandle = <&l>; };"), "", ""},
		{"a property after a node", in("n {}; a;"), "", ""},
		{"nodes too deep", in(strings.Repeat("a {", 1<<20)), "", ""},
		{"an include", "/dts-v1/;\n/include/ \"/etc/passwd\"\n/ {};", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, err := Compile([]byte(tt.source), nil, Params{}, 1<<20)
			if tt.tree == "" {
				if err == nil {
					t.Error("compiles")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tree, err := hex.DecodeString(strings.ReplaceAll(tt.tree, " ", ""))
			if err != nil {
				t.Fatal(err)
			}
			if want := append(tree, tt.strings...); !bytes.Equal(b[HeaderLen+16:], want) {
				t.Errorf("compiles to\n%x, want\n%x", b[HeaderLen+16:], want)
			}
			if _, err := Compile([]byte(tt.source), nil, Params{}, int64(len(b)-1)); err == nil {
				t.Error("compiles to more than its size")
			}
		})
	}
}

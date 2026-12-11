package reassemble

import (
	"strings"
	"testing"
)

func TestCanonical(t *testing.T) {
	tests := []struct {
		in, want, wantErr string
	}{
		{in: `{"b":1, "a":[true,null,"x"]}`, want: `{"a":[true,null,"x"],"b":1}`},
		{in: ` { "z" : { "y":2,"x":-0 } } `, want: `{"z":{"x":0,"y":2}}`},
		{in: `"A\n\t\u0001\"\\/é<>&"`, want: `"A\n\t\u0001\"\\/é<>&"`},
		{in: `[1e3]`, wantErr: "integer"},
		{in: `[1.5]`, wantErr: "integer"},
		{in: `[9223372036854775808]`, wantErr: "integer"},
		{in: `{"é":1}`, wantErr: "ASCII"},
		{in: `{} {}`, wantErr: "trailing"},
	}
	for _, tt := range tests {
		got, err := Canonical([]byte(tt.in))
		switch {
		case tt.wantErr != "":
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("%s: error %v, want %q", tt.in, err, tt.wantErr)
			}
		case err != nil:
			t.Errorf("%s: %v", tt.in, err)
		case string(got) != tt.want:
			t.Errorf("%s: got %s, want %s", tt.in, got, tt.want)
		}
	}
}

// TestRecipeID pins one recipe's encoding and ID: they name every stored recipe, so they
// are as frozen as an op.
func TestRecipeID(t *testing.T) {
	r, err := DecodeRecipe([]byte(`{
		"reassemble": 1,
		"target": {"sha256": "` + strings.Repeat("ab", 32) + `", "size": 12,
		           "sha1": "` + strings.Repeat("cd", 20) + `", "md5": "` + strings.Repeat("ef", 16) + `"},
		"op": "splice@1",
		"params": {"segments": [[0, 0, 5], [-1, 0, 7]]},
		"inputs": [{"data": "aGVsbG8="}],
		"meta": {"analyzer": "x@1", "entries": [{"input": 0, "path": "p"}]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	const wantEnc = `{"inputs":[{"data":"aGVsbG8="}],"meta":{"analyzer":"x@1","entries":[{"input":0,"path":"p"}]},"op":"splice@1","params":{"segments":[[0,0,5],[-1,0,7]]},"reassemble":1,"target":{"md5":"efefefefefefefefefefefefefefefef","sha1":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","sha256":"abababababababababababababababababababababababababababababababab","size":12}}`
	if string(enc) != wantEnc {
		t.Errorf("encoding changed:\n got %s\nwant %s", enc, wantEnc)
	}
	id, err := r.ID()
	if err != nil {
		t.Fatal(err)
	}
	if got := id.String(); got != recipeIDPin {
		t.Errorf("ID changed: got %s, want %s", got, recipeIDPin)
	}
}

const recipeIDPin = "cb64cbf635fea0cef59620fec1549b3f703aa365c327c39fa973cfbb75fa60f9"

func TestDecodeRejects(t *testing.T) {
	target := `"target":{"sha256":"` + strings.Repeat("ab", 32) + `","size":1,"sha1":"` + strings.Repeat("cd", 20) + `","md5":"` + strings.Repeat("ef", 16) + `"}`
	tests := []struct{ name, doc, wantErr string }{
		{"future schema", `{"reassemble":2,` + target + `,"op":"a@1","params":{},"inputs":[]}`, "schema 2"},
		{"unknown field", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[],"x":1}`, "unknown field"},
		{"bad op", `{"reassemble":1,` + target + `,"op":"a@01","params":{},"inputs":[]}`, "positive integer"},
		{"params not object", `{"reassemble":1,` + target + `,"op":"a@1","params":[],"inputs":[]}`, "object"},
		{"input both forms", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[{"data":"","sha256":"` + strings.Repeat("ab", 32) + `","size":0}]}`, "must be"},
		{"inline too big", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[{"data":"` + strings.Repeat("AAAA", 1366) + `"}]}`, "over"},
		{"uppercase hex", strings.Replace(`{"reassemble":1,`+target+`,"op":"a@1","params":{},"inputs":[]}`, "abab", "ABAB", 1), "lowercase"},
		{"entry past inputs", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[],"meta":{"entries":[{"input":0,"path":"p"}]}}`, "names input"},
	}
	for _, tt := range tests {
		_, err := DecodeRecipe([]byte(tt.doc))
		if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: error %v, want %q", tt.name, err, tt.wantErr)
		}
	}
}

func TestParseDigest(t *testing.T) {
	tests := []struct {
		in   string
		want Digest
		ok   bool
	}{
		{"md5:" + strings.Repeat("a", 32), Digest{KindMD5, strings.Repeat("a", 32)}, true},
		{strings.Repeat("b", 40), Digest{KindSHA1, strings.Repeat("b", 40)}, true},
		{strings.Repeat("c", 64), Digest{KindSHA256, strings.Repeat("c", 64)}, true},
		{"sha1:" + strings.Repeat("a", 32), Digest{}, false},
		{strings.Repeat("g", 32), Digest{}, false},
		{"release-1", Digest{}, false},
	}
	for _, tt := range tests {
		got, err := ParseDigest(tt.in)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("%s: got %v, %v", tt.in, got, err)
		}
	}
}

func TestPathKey(t *testing.T) {
	tests := []struct{ in, want string }{
		{"portable-ruby/4.0.8/bin/ruby", "portable-ruby/#/bin/ruby"},
		{"portable-ruby/4.0.7_1/bin/ruby", "portable-ruby/#/bin/ruby"},
		{"lib/ruby/4.0.0/x86_64-linux/etc.so", "lib/ruby/#/#/etc.so"},
		{"./lib/libssl.so.3", "lib/libssl.so.#"},
		{"fw_v12_b345.bin", "fw_v#_b#.bin"},
		{"README", "README"},
	}
	for _, tt := range tests {
		if got := PathKey(tt.in); got != tt.want {
			t.Errorf("PathKey(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

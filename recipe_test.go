package reassemble

import (
	"bytes"
	"crypto/sha256"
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
		"target": {"id": "` + strings.Repeat("ab", 32) + `", "size": 12},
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
	const wantEnc = `{"inputs":[{"data":"aGVsbG8="}],"meta":{"analyzer":"x@1","entries":[{"input":0,"path":"p"}]},"op":"splice@1","params":{"segments":[[0,0,5],[-1,0,7]]},"reassemble":1,"target":{"id":"abababababababababababababababababababababababababababababababab","size":12}}`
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

// TestKnownID: a recipe read from a store has the ID it was kept under, and one made from it by
// changing any of its fields has its own. EncodeID gives what Encode and ID do.
func TestKnownID(t *testing.T) {
	kept := Hash{9} // no recipe's own, to tell which is given
	for _, tt := range []struct {
		name   string
		change func(r *Recipe)
		kept   bool
	}{
		{"as read", func(r *Recipe) {}, true},
		{"meta", func(r *Recipe) { r.Meta = &Meta{Tool: "t"} }, true},
		{"no meta", func(r *Recipe) { r.Meta = nil }, true},
		{"op", func(r *Recipe) { r.Op = "splice@2" }, false},
		{"target", func(r *Recipe) { r.Target.ID[0]++ }, false},
		{"size", func(r *Recipe) { r.Target.Size++ }, false},
		{"params", func(r *Recipe) { r.Params = []byte(`{"a":2}`) }, false},
		{"params alike", func(r *Recipe) { r.Params = bytes.Clone(r.Params) }, false},
		{"an input more", func(r *Recipe) { r.Inputs = append(r.Inputs, InputSpec{Data: []byte("x")}) }, false},
		{"an input less", func(r *Recipe) { r.Inputs = r.Inputs[:1] }, false},
		{"no inputs", func(r *Recipe) { r.Inputs = []InputSpec{} }, false},
		{"meta as another key says it", func(r *Recipe) {
			r.Op, r.Meta = "splice@3", &Meta{Entries: []Entry{{Path: `a","meta":{"tool":"t"}`}}}
		}, false},
	} {
		r := &Recipe{Schema: 1, Target: Target{Hash{1}, 3}, Op: "splice@1", Params: []byte(`{"meta":{"tool":"t"}}`),
			Inputs: []InputSpec{RefTo(Hash{2}, 2), {Data: []byte(`,"meta":`)}}, Meta: &Meta{Tool: "t", Analyzer: `<x>,"meta":`}}
		r.SetID(kept)
		c := *r
		tt.change(&c)
		plain := Recipe{Schema: c.Schema, Target: c.Target, Op: c.Op, Params: c.Params, Inputs: c.Inputs}
		b, err := plain.Encode()
		if err != nil {
			t.Fatal(err)
		}
		own := Hash(sha256.Sum256(b))
		want := own
		if tt.kept {
			want = kept
		}
		if got, err := c.ID(); err != nil || got != want {
			t.Errorf("%s: ID %s, %v, want %s", tt.name, got, err, want)
		}
		enc, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if b, id, err := c.EncodeID(); err != nil || !bytes.Equal(b, enc) || id != own {
			t.Errorf("%s: EncodeID %s, %v, want %s of\n%s", tt.name, id, err, own, enc)
		}
	}
}

const recipeIDPin = "29c57dfc2763fcc19bd9d0e6a41a2d070c563e7f95601c6f4cb267066edeb361"

func TestDecodeRejects(t *testing.T) {
	target := `"target":{"id":"` + strings.Repeat("ab", 32) + `","size":1}`
	tests := []struct{ name, doc, wantErr string }{
		{"future schema", `{"reassemble":2,` + target + `,"op":"a@1","params":{},"inputs":[]}`, "schema 2"},
		{"unknown field", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[],"x":1}`, "unknown field"},
		{"bad op", `{"reassemble":1,` + target + `,"op":"a@01","params":{},"inputs":[]}`, "positive integer"},
		{"params not object", `{"reassemble":1,` + target + `,"op":"a@1","params":[],"inputs":[]}`, "object"},
		{"input both forms", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[{"data":"","id":"` + strings.Repeat("ab", 32) + `","size":0}]}`, "must be"},
		{"inline too big", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[{"data":"` + strings.Repeat("AAAA", 1366) + `"}]}`, "over"},
		{"uppercase hex", strings.Replace(`{"reassemble":1,`+target+`,"op":"a@1","params":{},"inputs":[]}`, "abab", "ABAB", 1), "lowercase"},
		{"input neither form", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[null]}`, "must be"},
		{"input unknown field", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[{"data":"","y":1}]}`, "unknown field"},
		{"no inputs", `{"reassemble":1,` + target + `,"op":"a@1","params":{}}`, "must be a list"},
		{"entry past inputs", `{"reassemble":1,` + target + `,"op":"a@1","params":{},"inputs":[],"meta":{"entries":[{"input":0,"path":"p"}]}}`, "names input"},
	}
	for _, tt := range tests {
		_, err := DecodeRecipe([]byte(tt.doc))
		if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: error %v, want %q", tt.name, err, tt.wantErr)
		}
		_, err = DecodeStoredSummary(Hash{}, []byte(tt.doc))
		if skips := tt.name == "params not object" || tt.name == "inline too big"; skips != (err == nil) || !skips && !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: summary: error %v, want %q", tt.name, err, tt.wantErr)
		}
	}
}

func TestParseDigest(t *testing.T) {
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 40), strings.Repeat("c", 64)
	tests := []struct {
		in   string
		want Digest
		ok   bool
	}{
		{"md5:" + a, Digest{KindMD5, a, NoSize}, true},
		{b, Digest{KindSHA1, b, NoSize}, true},
		{c, Digest{KindID, c, NoSize}, true},
		{"sha256:" + c, Digest{KindSHA256, c, NoSize}, true},
		{"blake3:" + c, Digest{KindBLAKE3, c, NoSize}, true},
		{"id:" + c + "@12", Digest{KindID, c, 12}, true},
		{strings.Repeat("d", 128), Digest{KindSHA512, strings.Repeat("d", 128), NoSize}, true},
		{"crc32:cbf43926@9", Digest{KindCRC32, "cbf43926", 9}, true},
		{"crc32:cbf43926", Digest{KindCRC32, "cbf43926", NoSize}, true},
		{"xxh64:ef46db3751d8e999@0", Digest{KindXXH64, "ef46db3751d8e999", 0}, true},
		{"s3-8m:" + a + "-3", Digest{KindS3x8M, a, NoSize}, true},
		{"s3-8m:" + a + "-0", Digest{}, false},
		{"md5:" + a + "-3", Digest{}, false},
		{"crc32:cbf43926@-1", Digest{}, false},
		{"crc32:cbf43926@09", Digest{}, false},
		{"cbf43926", Digest{}, false}, // short checksums name their kind
		{"crc32:CBF43926", Digest{}, false},
		{"sha1:" + a, Digest{}, false},
		{"tiger:" + a, Digest{}, false},
		{strings.Repeat("g", 32), Digest{}, false},
		{"release-1", Digest{}, false},
	}
	for _, tt := range tests {
		got, err := ParseDigest(tt.in)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("%s: got %v, %v", tt.in, got, err)
		}
		if err == nil && !strings.Contains(tt.in, "-") {
			if again, err := ParseDigest(got.String()); err != nil || again != got {
				t.Errorf("%s: %s parses as %v, %v", tt.in, got, again, err)
			}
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

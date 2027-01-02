package zstd

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/W-Floyd/go-zstd/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func TestCheck(t *testing.T) {
	const enc = `{"release":10507,"level":19}`
	with := func(old, new string) string {
		return `{"frames":[{"encoder":` + strings.Replace(enc, old, new, 1) + `,"sizes":[100]}]}`
	}
	runs := func(r string) string { return `{"frames":[` + strings.ReplaceAll(r, "ENC", `"encoder":`+enc) + `]}` }
	for _, c := range []struct {
		name   string
		params string
		inputs []int64
		ok     bool
	}{
		{"one", with("", ""), []int64{100}, true},
		{"the lowest level", with("19", "-131072"), []int64{100}, true},
		{"a window", with("19", `19,"window":27`), []int64{100}, true},
		{"of nothing", runs(`{ENC,"sizes":[0]}`), []int64{0}, true},
		{"frames, one skippable", runs(`{ENC,"sizes":[60,0]},{"skip":8},{ENC,"sizes":[40]}`), []int64{100, 8}, true},
		{"only a skippable one", runs(`{"skip":9}`), []int64{0, 9}, true},
		{"no inputs", with("", ""), nil, false},
		{"another size", with("", ""), []int64{99}, false},
		{"a second input for nothing", with("", ""), []int64{100, 0}, false},
		{"no skippable input", runs(`{ENC,"sizes":[100]},{"skip":8}`), []int64{100}, false},
		{"a skippable input too long", runs(`{ENC,"sizes":[100]},{"skip":8}`), []int64{100, 9}, false},
		{"three", runs(`{ENC,"sizes":[100]},{"skip":8}`), []int64{100, 8, 8}, false},
		{"no frames", `{}`, []int64{0}, false},
		{"not params", `[]`, []int64{0}, false},
		{"a release not listed", with("10507", "10503"), []int64{100}, false},
		{"release 0", with("10507", "0"), []int64{100}, false},
		{"a release to come", with("10507", "10601"), []int64{100}, false},
		{"level 0", with("19", "0"), []int64{100}, false},
		{"level 23", with("19", "23"), []int64{100}, false},
		{"a level under all", with("19", "-131073"), []int64{100}, false},
		{"a window of 9 bits", with("19", `19,"window":9`), []int64{100}, false},
		{"a window of 32 bits", with("19", `19,"window":32`), []int64{100}, false},
		{"a window under 0", with("19", `19,"window":-10`), []int64{100}, false},
		{"overlap 10", with("19", `19,"overlap":10`), []int64{100}, false},
		{"overlap under 0", with("19", `19,"overlap":-1`), []int64{100}, false},
		{"a run of nothing", runs(`{}`), []int64{0}, false},
		{"an encoder without sizes", runs(`{ENC}`), []int64{0}, false},
		{"both kinds at once", runs(`{ENC,"sizes":[100],"skip":8}`), []int64{100, 8}, false},
		{"a skippable one with sizes", runs(`{"sizes":[100],"skip":8}`), []int64{100, 8}, false},
		{"a skippable one under its header", runs(`{"skip":7}`), []int64{0, 7}, false},
		{"skips that overflow", runs(`{"skip":9223372036854775807},{"skip":9223372036854775807}`), []int64{0, -2}, false},
		{"a size under 0", runs(`{ENC,"sizes":[-1,101]}`), []int64{100}, false},
		{"sizes that overflow", runs(`{ENC,"sizes":[9223372036854775807,9223372036854775807]}`), []int64{-2}, false},
		{"over what a file may hold", runs(`{ENC,"sizes":[536870912,1]}`), []int64{536870913}, false},
	} {
		if err := (Op{}).Check(json.RawMessage(c.params), c.inputs, 100); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// Each of go-zstd's releases is one zstd@1 may name, or a recipe's file might not be made by it.
func TestReleases(t *testing.T) {
	for _, r := range zstd.Releases() {
		p, _, err := ParamsOf(zstd.Recipe{Frames: []zstd.Frame{{Size: 9, Encoder: r.File(3)}}})
		if err != nil || p.Frames[0].Encoder.Release != int(r) {
			t.Errorf("%v: %+v, %v", r, p, err)
		}
	}
}

func TestParamsOf(t *testing.T) {
	e := zstd.V1_5_5.Pipe(3)
	other := e
	other.HashLog = 20
	skip := []byte("\x50\x2a\x4d\x18\x01\x00\x00\x00a")
	for _, c := range []struct {
		name   string
		frames []zstd.Frame
		want   string // "" for an error
	}{
		{"runs", []zstd.Frame{{Size: 5, Encoder: e}, {Size: 6, Encoder: e}, {Skippable: skip}, {Size: 7, Encoder: e}, {Size: 8, Encoder: zstd.V1_4_8.Simple(-5)}},
			`{"frames":[{"encoder":{"release":10505,"level":3,"jobs":true,"checksum":true,"apart":true},"sizes":[5,6]},{"skip":9},` +
				`{"encoder":{"release":10505,"level":3,"jobs":true,"checksum":true,"apart":true},"sizes":[7]},{"encoder":{"release":10408,"level":-5,"oneshot":true},"sizes":[8]}]}`},
		{"a setting it has no name for", []zstd.Frame{{Size: 5, Encoder: other}}, ""},
		{"none", nil, ""},
		{"too much", []zstd.Frame{{Size: MaxPlain, Encoder: e}, {Size: 1, Encoder: e}}, ""},
	} {
		p, _, err := ParamsOf(zstd.Recipe{Frames: c.frames})
		b, _ := json.Marshal(p)
		if (err != nil) != (c.want == "") || err == nil && string(b) != c.want {
			t.Errorf("%s: %s, %v", c.name, b, err)
		}
	}
}

type memInput []byte

func (m memInput) Size() int64                    { return int64(len(m)) }
func (m memInput) Open() (io.ReadCloser, error)   { return m.OpenRange(0, m.Size()) }
func (m memInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(m), nil }
func (m memInput) Stored() bool                   { return true }
func (m memInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(bytes.NewReader(m), off, n)), nil
}

// Short of memory, a build makes the same with one job at a time.
func TestMemory(t *testing.T) {
	defer SetMemory(DefaultMemory)
	plain := bytes.Repeat([]byte("zstd takes this in jobs of 512 KiB. "), 200_000)
	params := json.RawMessage(`{"frames":[{"encoder":{"release":10507,"level":1,"window":17,"jobs":true},"sizes":[7200000]}]}`)
	var want bytes.Buffer
	e := zstd.Encoder{Release: zstd.V1_5_7, Level: 1, WindowLog: 17, Jobs: true}
	if err := e.CompressTo(t.Context(), &want, plain, 1); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int64{DefaultMemory, 1} {
		SetMemory(n)
		var b bytes.Buffer
		if err := (Op{}).Build(t.Context(), nil, params, []reassemble.Input{memInput(plain)}, int64(want.Len()), &b); err != nil || !bytes.Equal(b.Bytes(), want.Bytes()) {
			t.Errorf("with %d: %d bytes, %v", n, b.Len(), err)
		}
		if got := held.UpTo(1, n); got != 1 {
			t.Errorf("with %d: not all given back", n)
		} else {
			held.Release(n)
		}
	}
	if err := (Op{}).Build(t.Context(), nil, params, []reassemble.Input{memInput(plain)}, int64(want.Len())-1, io.Discard); err == nil {
		t.Error("another size than asked for")
	}
}

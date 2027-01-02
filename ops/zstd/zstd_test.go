package zstd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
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
	each, _ := e.Memory(len(plain))
	for _, op := range []interface {
		Holds(json.RawMessage, []int64) int64
	}{Op{}, Op2{}} {
		if got := op.Holds(json.RawMessage(`{"frames":[]}`), []int64{1000}); got != 1000 {
			t.Errorf("with no frames: holds %d, want 1000", got)
		}
		if got := op.Holds(json.RawMessage(`x`), nil); got != 0 {
			t.Errorf("of no params: holds %d, want 0", got)
		}
	}
	if got := (Op{}).Holds(params, []int64{7_200_000}); got != 7_200_000+each {
		t.Errorf("holds %d, want %d and %d", got, 7_200_000, each)
	}
	if err := (Op{}).Build(t.Context(), nil, params, []reassemble.Input{memInput(plain)}, int64(want.Len())-1, io.Discard); err == nil {
		t.Error("another size than asked for")
	}
}

// counted is what was read of a memInput.
type counted struct {
	memInput
	n *atomic.Int64
}

func (c counted) Open() (io.ReadCloser, error) { return c.OpenRange(0, c.Size()) }
func (c counted) OpenRange(off, n int64) (io.ReadCloser, error) {
	c.n.Add(n)
	return c.memInput.OpenRange(off, n)
}

// cacheEnv is an Env with a Cache of no bound.
type cacheEnv struct {
	reassemble.Env
	sync.Map
}

func (c *cacheEnv) Cache() reassemble.Cache        { return c }
func (c *cacheEnv) Get(key string) (any, bool)     { return c.Load(key) }
func (c *cacheEnv) Put(key string, v any, _ int64) { c.Store(key, v) }

// ranged is a file of a frame in 8 jobs, skippable ones, and one that only builds whole.
func ranged(t *testing.T) (params json.RawMessage, file []byte, inputs []reassemble.Input, read *atomic.Int64) {
	r := rand.New(rand.NewPCG(1, 2))
	plain := make([]byte, 9<<20)
	for i := range plain {
		plain[i] = "etaoin shrdlu"[r.IntN(13)]
	}
	skip := []byte("\x50\x2a\x4d\x18\x01\x00\x00\x00a")
	jobs := zstd.V1_5_7.File(1)
	jobs.WindowLog = 17
	frames := []zstd.Frame{{Skippable: skip}, {Size: 8 << 20, Encoder: jobs}, {Skippable: skip}, {Size: 1 << 20, Encoder: zstd.V1_4_8.Simple(1)}}
	file, err := (zstd.Recipe{Frames: frames}).Compress(t.Context(), nil, plain)
	if err != nil {
		t.Fatal(err)
	}
	p, skipped, err := ParamsOf(zstd.Recipe{Frames: frames})
	if err != nil {
		t.Fatal(err)
	}
	p2, parts, err := Params2Of(p, file)
	if err != nil || parts != 9 {
		t.Fatalf("%d parts, %v; want 9", parts, err)
	}
	if params, err = json.Marshal(p2); err != nil {
		t.Fatal(err)
	}
	read = new(atomic.Int64)
	return params, file, []reassemble.Input{counted{plain, read}, memInput(skipped)}, read
}

func TestBuildRange(t *testing.T) {
	params, file, inputs, read := ranged(t)
	size := int64(len(file))
	if err := (Op2{}).Check(params, []int64{inputs[0].Size(), inputs[1].Size()}, size); err != nil {
		t.Fatal(err)
	}
	var p Params2
	if err := json.Unmarshal(params, &p); err != nil {
		t.Fatal(err)
	}
	ps, err := p.pieces(size)
	if err != nil {
		t.Fatal(err)
	}
	type span struct{ off, n int64 }
	spans := []span{{0, size}, {0, 0}, {size, 0}, {size / 3, size / 3}}
	for _, c := range ps { // about each end of each
		spans = append(spans, span{c.at, c.size}, span{c.at, 1}, span{c.at + c.size - 1, min(2, size-c.at-c.size+1)})
	}
	for _, env := range []reassemble.Env{nil, &cacheEnv{}} {
		for _, s := range spans {
			var b bytes.Buffer
			if err := (Op2{}).BuildRange(t.Context(), env, params, inputs, size, s.off, s.n, &b); err != nil || !bytes.Equal(b.Bytes(), file[s.off:s.off+s.n]) {
				t.Errorf("[%d, +%d): %d bytes, %v", s.off, s.n, b.Len(), err)
			}
		}
	}
	// One byte of a job takes 1 MiB and the overlap before it, once however many ask for it.
	read.Store(0)
	env := &cacheEnv{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := (Op2{}).BuildRange(t.Context(), env, params, inputs, size, ps[3].at, 1, io.Discard); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := read.Load(); got < 1<<20 || got > 1<<20+1<<17 {
		t.Errorf("read %d bytes of the input for one job's, 8 times", got)
	}
}

// A part whose maker was stopped is made by who waits for it.
func TestBuildRangeStopped(t *testing.T) {
	params, file, inputs, _ := ranged(t)
	env := &cacheEnv{}
	f := &flight{done: make(chan struct{})}
	env.Store("part/3", f)
	var p Params2
	if err := json.Unmarshal(params, &p); err != nil {
		t.Fatal(err)
	}
	ps, err := p.pieces(int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	c := ps[3]
	done := make(chan error)
	var b bytes.Buffer
	go func() {
		done <- (Op2{}).BuildRange(t.Context(), env, params, inputs, int64(len(file)), c.at, c.size, &b)
	}()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := (Op2{}).BuildRange(canceled, env, params, inputs, int64(len(file)), c.at, 1, io.Discard); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled while it waits: %v", err)
	}
	f.err = context.Canceled
	close(f.done)
	if err := <-done; err != nil || !bytes.Equal(b.Bytes(), file[c.at:c.at+c.size]) {
		t.Errorf("%d bytes, %v", b.Len(), err)
	}
}

func TestCheck2(t *testing.T) {
	const jobs = `{"encoder":{"release":10507,"level":1,"window":17,"jobs":true,"checksum":true},"sizes":[2097152]`
	const whole = `{"encoder":{"release":10507,"level":1},"sizes":[100]`
	for _, c := range []struct {
		name   string
		runs   string
		inputs []int64
		ok     bool
	}{
		{"jobs, and a checksum", jobs + `,"parts":[50,46]}`, []int64{2 << 20}, true},
		{"a whole frame", whole + `,"parts":[100]}`, []int64{100}, true},
		{"a skippable one too", whole + `,"parts":[91]},{"skip":9}`, []int64{100, 9}, true},
		{"none", whole + `}`, []int64{100}, false},
		{"one of two jobs", jobs + `,"parts":[96]}`, []int64{2 << 20}, false},
		{"three of two jobs", jobs + `,"parts":[50,40,6]}`, []int64{2 << 20}, false},
		{"less than the file", jobs + `,"parts":[50,45]}`, []int64{2 << 20}, false},
		{"more", jobs + `,"parts":[50,47]}`, []int64{2 << 20}, false},
		{"under 0", jobs + `,"parts":[-50,146]}`, []int64{2 << 20}, false},
		{"that overflow", jobs + `,"parts":[9223372036854775807,9223372036854775807]}`, []int64{2 << 20}, false},
		{"of nothing", jobs + `,"parts":[0,96]}`, []int64{2 << 20}, false},
		{"of a skippable one", whole + `,"parts":[91]},{"skip":9,"parts":[9]}`, []int64{100, 9}, false},
		{"another input", whole + `,"parts":[100]}`, []int64{99}, false},
	} {
		if err := (Op2{}).Check(json.RawMessage(`{"frames":[`+c.runs+`]}`), c.inputs, 100); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

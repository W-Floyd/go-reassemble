package verity

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/veritytest"
)

type input struct {
	b      []byte
	opened *int
}

func (in input) Size() int64                    { return int64(len(in.b)) }
func (in input) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(in.b), nil }
func (in input) Stored() bool                   { return true }

func (in input) Open() (io.ReadCloser, error) {
	*in.opened++
	return io.NopCloser(bytes.NewReader(in.b)), nil
}

func (in input) OpenRange(off, n int64) (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(bytes.NewReader(in.b), off, n)), nil
}

type env struct {
	mu sync.Mutex
	m  map[string]any
}

func (e *env) CreateTemp() (reassemble.TempFile, error) { panic("no scratch") }
func (e *env) Cache() reassemble.Cache                  { return e }

func (e *env) Get(k string) (any, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.m[k]
	return v, ok
}

func (e *env) Put(k string, v any, _ int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.m[k] = v
}

// TestBuild builds images whole and by range against veritytest's.
func TestBuild(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 1100*Block)
	for i := range noise {
		noise[i] = byte(r.Uint32())
	}
	tests := []struct {
		name   string
		blocks int
		salt   string
		roots  int
		tail   int
	}{
		{"one block, no tree", 1, "00ff", 2, 9},
		{"two blocks", 2, "", 2, 0},
		{"no FEC", 5, "abcd", 0, 100},
		{"a full leaf", 128, "01", 2, 1},
		{"two levels", 129, "01", 2, 1},
		{"a full round", 251, "02", 2, 1}, // with a tree of two leaves, and none above
		{"two rounds", 252, "02", 2, 1},
		{"more than a window", 1100, "0102030405", 2, 5000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img, tail := noise[:tt.blocks*Block], noise[7:7+tt.tail]
			salt, _ := hex.DecodeString(tt.salt)
			want := slices.Concat(img, veritytest.Tree(img, salt))
			if tt.roots > 0 {
				want = append(want, veritytest.FEC(want)...)
			}
			want = append(want, tail...)
			size := int64(len(want))
			opened := 0
			ins := []reassemble.Input{input{img, &opened}, input{tail, &opened}}
			params, _ := json.Marshal(Params{tt.salt, tt.roots})
			if err := (Op{}).Check(params, []int64{int64(len(img)), int64(tt.tail)}, size); err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := (Op{}).Build(context.Background(), nil, params, ins, size, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("Build differs (%v)", err)
			}
			opened = 0
			e := &env{m: map[string]any{}}
			var wg sync.WaitGroup
			i := int64(len(img))
			for _, off := range []int64{0, 1, i - 1, i, i + 33, size - int64(tt.tail) - 1, size - int64(tt.tail), size - 1, size} {
				for _, n := range []int64{0, 1, 3, Block + 1, size} {
					wg.Go(func() {
						var got bytes.Buffer
						if err := (Op{}).BuildRange(context.Background(), e, params, ins, size, off, n, &got); err != nil || !bytes.Equal(got.Bytes(), want[off:min(size, off+n)]) {
							t.Errorf("BuildRange(%d, %d) differs (%v)", off, n, err)
						}
					})
				}
			}
			wg.Wait()
			if tt.name == "more than a window" && opened >= 45 {
				t.Errorf("the image was read whole for each of %d ranges", opened)
			}
		})
	}
}

func TestCheckRefuses(t *testing.T) {
	for _, tt := range []struct {
		name, params string
		inputs       []int64
		size         int64
	}{
		{"no tail", `{"salt":"","fec_roots":0}`, []int64{Block}, Block},
		{"a salt not hex", `{"salt":"0g","fec_roots":0}`, []int64{Block, 0}, Block},
		{"other roots", `{"salt":"","fec_roots":4}`, []int64{Block, 0}, Block},
		{"negative roots", `{"salt":"","fec_roots":-2}`, []int64{Block, 0}, Block},
		{"part of a block", `{"salt":"","fec_roots":0}`, []int64{Block + 1, 0}, Block + 1},
		{"no image", `{"salt":"","fec_roots":0}`, []int64{0, 0}, 0},
		{"another size", `{"salt":"","fec_roots":2}`, []int64{Block, 0}, Block},
		{"sizes that overflow", `{"salt":"","fec_roots":2}`, []int64{1<<63 - Block, 0}, Block},
	} {
		if (Op{}).Check([]byte(tt.params), tt.inputs, tt.size) == nil {
			t.Errorf("%s: taken", tt.name)
		}
	}
}

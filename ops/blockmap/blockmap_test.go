package blockmap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/zstdpatch"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

const bs = 4096

type extent struct {
	file      int
	fileBlock int64
	block     int64 // where it sits in the image
	count     int64
}

func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

// layout writes files into an image at the extents, and random metadata blocks.
func layout(rng *rand.Rand, size int64, files [][]byte, extents []extent, meta []int64) []byte {
	img := make([]byte, size)
	for _, e := range extents {
		src := files[e.file][min(int64(len(files[e.file])), e.fileBlock*bs):min(int64(len(files[e.file])), (e.fileBlock+e.count)*bs)]
		copy(img[e.block*bs:], src) // the rest of a tail block stays zero
	}
	for _, b := range meta {
		copy(img[b*bs:], randBytes(rng, bs))
	}
	return img
}

func TestMapBuild(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	a, b := randBytes(rng, 5*bs), randBytes(rng, 3*bs+100)
	withZeroBlock := append(append(randBytes(rng, bs), make([]byte, bs)...), randBytes(rng, bs)...)
	// More files, each read twice far apart, than CopySegments streams at once.
	var many [][]byte
	var interleaved []extent
	for i := range 70 {
		many = append(many, randBytes(rng, 2*bs))
		interleaved = append(interleaved, extent{i, 0, int64(i), 1}, extent{i, 1, int64(100 + i), 1})
	}

	tests := []struct {
		name    string
		size    int64
		files   [][]byte
		extents []extent
		meta    []int64
		// Built by Op.Build from inputs built on demand: bytes kept aside in scratch space,
		// read again behind their input's stream, and inputs read at random instead.
		scratch   int64
		readerAts int
	}{
		{"contiguous", 32 * bs, [][]byte{a, b}, []extent{{0, 0, 2, 5}, {1, 0, 10, 4}}, []int64{0, 1, 20}, 0, 0},
		{"fragmented out of order", 32 * bs, [][]byte{a}, []extent{{0, 3, 4, 2}, {0, 0, 12, 3}}, []int64{0}, 3 * bs, 0},
		// The second extent starts behind the stream and ends ahead of it.
		{"fragmented, partly behind", 32 * bs, [][]byte{a}, []extent{{0, 2, 4, 2}, {0, 1, 10, 4}}, []int64{0}, 3 * bs, 0},
		{"fragmented in order", 32 * bs, [][]byte{a}, []extent{{0, 0, 4, 2}, {0, 3, 12, 2}}, []int64{0}, 0, 0},
		// Mapped to the first file's blocks both times.
		{"same content twice", 32 * bs, [][]byte{a, a}, []extent{{0, 0, 2, 5}, {1, 0, 20, 5}}, []int64{0}, 5 * bs, 0},
		{"partial tail block", 16 * bs, [][]byte{b}, []extent{{0, 0, 3, 4}}, nil, 0, 0},
		{"image not block aligned", 16*bs + 1234, [][]byte{a}, []extent{{0, 0, 1, 5}}, []int64{15}, 0, 0},
		{"zero block inside a file", 16 * bs, [][]byte{withZeroBlock}, []extent{{0, 0, 5, 3}}, []int64{0}, 0, 0},
		{"no sources", 8 * bs, nil, nil, []int64{0, 7}, 0, 0},
		{"more files open than streams", 200 * bs, many, interleaved, nil, 0, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img := layout(rng, tt.size, tt.files, tt.extents, tt.meta)
			sources := make([]Source, len(tt.files))
			for i, f := range tt.files {
				sources[i] = Source{ID: string(rune('A' + i)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(f)), nil }}
			}
			runs, size, err := Map(bytes.NewReader(img), sources, bs)
			if err != nil {
				t.Fatal(err)
			}
			if size != tt.size {
				t.Fatalf("mapped %d bytes, want %d", size, tt.size)
			}
			sizes := make([]int64, len(tt.files))
			for i, f := range tt.files {
				sizes[i] = int64(len(f))
			}
			if err := checkRuns(runs, bs, sizes, size); err != nil {
				t.Fatalf("Map made runs Check rejects: %v", err)
			}
			var out bytes.Buffer
			err = Build(context.Background(), &out, size, bs, runs, func(i int64) (io.ReaderAt, error) { return bytes.NewReader(tt.files[i]), nil })
			if err != nil {
				t.Fatal(err)
			}
			got := out.Bytes()
			if int64(len(got)) != tt.size {
				t.Fatalf("rebuilt %d bytes, want %d", len(got), tt.size)
			}
			// Every block is rebuilt exactly except metadata and a partial last block, which
			// come out as zeros for the delta to fill in.
			isMeta := map[int64]bool{}
			for _, b := range tt.meta {
				isMeta[b] = true
			}
			for off := int64(0); off < tt.size; off += bs {
				end := min(off+bs, tt.size)
				want := img[off:end]
				if isMeta[off/bs] || end-off < bs {
					want = make([]byte, end-off)
				}
				if !bytes.Equal(got[off:end], want) {
					t.Errorf("block %d differs", off/bs)
				}
			}
			if _, _, err := zstdpatch.Encode(got, img); err != nil {
				t.Fatal(err)
			}

			// The op, from inputs built on demand, writes the same bytes, opening each input
			// once and keeping aside only what it reads again behind the stream.
			shifted := make([]Run, len(runs)) // input 0 holds them
			for i, r := range runs {
				r.Input++
				shifted[i] = r
			}
			// With inputs built ahead or not, and a budget so small every chunk ahead waits.
			for _, ahead := range []int64{0, 1, 256 << 20} {
				defer func(old int64) { reassemble.BuildAhead = old }(reassemble.BuildAhead)
				reassemble.BuildAhead = ahead
				inputs := []reassemble.Input{bytesInput(EncodeRuns(shifted))}
				counts := make([]onDemand, len(tt.files))
				for i, f := range tt.files {
					counts[i].b = f
					inputs = append(inputs, &counts[i])
				}
				params, _ := json.Marshal(Params{BlockSize: bs, RunsInput: new(int64)})
				if err := (Op{}).Check(params, inputSizes(inputs), size); err != nil {
					t.Fatal(err)
				}
				env := &scratch{Store: memstore.New()}
				var op bytes.Buffer
				if err := (Op{}).Build(context.Background(), env, params, inputs, size, &op); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(op.Bytes(), got) {
					t.Errorf("build-ahead %d: Op.Build differs from Build", ahead)
				}
				readerAts := 0
				for i, c := range counts {
					if c.opens > 1 {
						t.Errorf("build-ahead %d: input %d opened %d times", ahead, i, c.opens)
					}
					readerAts += c.readerAts
				}
				if env.n != tt.scratch || readerAts != tt.readerAts {
					t.Errorf("build-ahead %d: kept %d bytes aside and read %d inputs at random, want %d and %d", ahead, env.n, readerAts, tt.scratch, tt.readerAts)
				}
				// BuildRange gives the same bytes as Build at a range: at the edges, at the
				// boundaries of runs, and across them.
				ranges := [][2]int64{{0, size}, {size - 1, 1}, {size / 2, size / 2}}
				for _, r := range runs {
					off := r.Block * bs
					ranges = append(ranges,
						[2]int64{off, 1},
						[2]int64{max(off-1, 0), 2},
						[2]int64{off, min(r.Count*bs, size-off)},
						[2]int64{max(off-bs, 0), min(2*bs, size-max(off-bs, 0))},
					)
				}
				for _, rg := range ranges {
					var rb bytes.Buffer
					if err := (Op{}).BuildRange(context.Background(), env, params, inputs, size, rg[0], rg[1], &rb); err != nil {
						t.Fatalf("build-ahead %d: [%d, +%d): %v", ahead, rg[0], rg[1], err)
					}
					if !bytes.Equal(rb.Bytes(), got[rg[0]:rg[0]+rg[1]]) {
						t.Errorf("build-ahead %d: BuildRange [%d, +%d) differs from Build", ahead, rg[0], rg[1])
					}
				}
			}
		})
	}
}

func TestRunsInputRoundTrip(t *testing.T) {
	runs := []Run{{0, 1, 2, 3}, {10, 0, 0, 1 << 40}}
	b := EncodeRuns(runs)
	got, err := readRuns(bytesInput(b))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(runs) || got[0] != runs[0] || got[1] != runs[1] {
		t.Fatalf("got %v, want %v", got, runs)
	}
}

type bytesInput []byte

func (b bytesInput) Size() int64                    { return int64(len(b)) }
func (b bytesInput) Open() (io.ReadCloser, error)   { return io.NopCloser(bytes.NewReader(b)), nil }
func (b bytesInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(b), nil }
func (b bytesInput) Stored() bool                   { return true }

func (b bytesInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("negative range [%d, +%d)", off, n)
	}
	if off >= int64(len(b)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(bytes.NewReader(b[off : off+min(n, int64(len(b))-off)])), nil
}

// countingReadsInput is a runs input that counts every ReadAt call, to check a range
// reads only the runs it overlaps, not the whole runs input.
type countingReadsInput struct {
	bytesInput
	reads int
}

func (c *countingReadsInput) ReaderAt() (io.ReaderAt, error) {
	return freadAt{f: func(p []byte, off int64) (int, error) {
		c.reads++
		return bytes.NewReader(c.bytesInput).ReadAt(p, off)
	}}, nil
}

// freadAt adapts a function to io.ReaderAt.
type freadAt struct {
	f func(p []byte, off int64) (int, error)
}

func (f freadAt) ReadAt(p []byte, off int64) (int, error) { return f.f(p, off) }

// TestBuildRangeReadsOnlyTheRunsItOverlaps checks BuildRange with the runs in an input
// reads the run input's ReaderAt only for the runs overlapping the range, not the whole
// runs input: a built runs input is not rebuilt per range request.
func TestBuildRangeReadsOnlyTheRunsItOverlaps(t *testing.T) {
	const count = 100
	f := randBytes(rand.New(rand.NewPCG(3, 4)), count*bs)
	runs := make([]Run, count)
	for i := range runs {
		runs[i] = Run{Block: int64(i) * 2, Input: 0, InputBlock: int64(i), Count: 1}
	}
	runsInput := &countingReadsInput{bytesInput: EncodeRuns(runs)}
	inputs := []reassemble.Input{fixedInput{b: f}, runsInput}
	size := int64(count * 2 * bs)
	runsIdx := int64(1)
	params, _ := json.Marshal(Params{BlockSize: bs, RunsInput: &runsIdx})
	if err := (Op{}).Check(params, inputSizes(inputs), size); err != nil {
		t.Fatal(err)
	}

	// A one-block range at the start overlaps run 0 only.
	var got bytes.Buffer
	runsInput.reads = 0
	if err := (Op{}).BuildRange(context.Background(), &scratch{Store: memstore.New()}, params, inputs, size, 0, bs, &got); err != nil {
		t.Fatal(err)
	}
	// A binary search over 100 runs is at most 7 reads, plus the covering run: far fewer
	// than the 100 a whole runs-input read would take.
	if runsInput.reads > 9 {
		t.Errorf("read the runs input %d times for a one-run range, want no more than a binary search and the covering run", runsInput.reads)
	}
	if !bytes.Equal(got.Bytes(), f[:bs]) {
		t.Errorf("range [0, +%d) differs from Build's bytes", bs)
	}

	// A one-block range in the middle overlaps run 50 only.
	got.Reset()
	runsInput.reads = 0
	mid := int64(50 * 2 * bs)
	if err := (Op{}).BuildRange(context.Background(), &scratch{Store: memstore.New()}, params, inputs, size, mid, bs, &got); err != nil {
		t.Fatal(err)
	}
	if runsInput.reads > 9 { // binary search over 100 runs is at most 7 reads, plus the covering run
		t.Errorf("read the runs input %d times for a one-run range in the middle, want no more than a binary search and the covering run", runsInput.reads)
	}
	if !bytes.Equal(got.Bytes(), f[50*bs:51*bs]) {
		t.Errorf("range [%d, +%d) differs from Build's bytes", mid, bs)
	}
}

// fixedInput is bytes that are not stored, so a range is read through OpenRange.
type fixedInput struct{ b []byte }

func (in fixedInput) Size() int64                    { return int64(len(in.b)) }
func (in fixedInput) Stored() bool                   { return false }
func (in fixedInput) ReaderAt() (io.ReaderAt, error) { return bytes.NewReader(in.b), nil }
func (in fixedInput) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(in.b)), nil
}
func (in fixedInput) OpenRange(off, n int64) (io.ReadCloser, error) {
	if off >= int64(len(in.b)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(bytes.NewReader(in.b[off : off+min(n, int64(len(in.b))-off)])), nil
}

func inputSizes(inputs []reassemble.Input) []int64 {
	out := make([]int64, len(inputs))
	for i, in := range inputs {
		out[i] = in.Size()
	}
	return out
}

// onDemand is an input that is not stored, counting how it is read.
type onDemand struct {
	b                []byte
	opens, readerAts int
}

func (o *onDemand) Size() int64 { return int64(len(o.b)) }
func (o *onDemand) Open() (io.ReadCloser, error) {
	o.opens++
	return io.NopCloser(bytes.NewReader(o.b)), nil
}
func (o *onDemand) ReaderAt() (io.ReaderAt, error) {
	o.readerAts++
	return bytes.NewReader(o.b), nil
}
func (o *onDemand) Stored() bool { return false }

func (o *onDemand) OpenRange(off, n int64) (io.ReadCloser, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("negative range [%d, +%d)", off, n)
	}
	if off >= int64(len(o.b)) {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return io.NopCloser(bytes.NewReader(o.b[off : off+min(n, int64(len(o.b))-off)])), nil
}

// scratch counts bytes written to its store's scratch space.
type scratch struct {
	*memstore.Store
	n int64
}

type countedTemp struct {
	reassemble.TempFile
	n *int64
}

func (t countedTemp) Write(p []byte) (int, error) {
	*t.n += int64(len(p))
	return t.TempFile.Write(p)
}

func (s *scratch) CreateTemp() (reassemble.TempFile, error) {
	f, err := s.Store.CreateTemp()
	return countedTemp{f, &s.n}, err
}

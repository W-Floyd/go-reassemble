package fsstore

import (
	"bytes"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// BenchmarkSeekableRead reads a 64 MiB seekable blob through, 32 KiB a read, as a verify
// streams one.
func BenchmarkSeekableRead(b *testing.B) {
	data := bytes.Repeat([]byte("<item id=\"1\" name=\"res\" value=\"x\"/>\n"), (64<<20)/37)
	path := filepath.Join(b.TempDir(), "blob")
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := compress(f, bytes.NewReader(data), int64(len(data))); err != nil {
		b.Fatal(err)
	}
	f.Close()
	buf := make([]byte, 32<<10)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		s, err := openSeekable(path)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.CopyBuffer(io.Discard, struct{ io.Reader }{s}, buf); err != nil {
			b.Fatal(err)
		}
		s.Close()
	}
}

// TestFrameReuse reads blobs at random from many goroutines with a frame cache far smaller
// than they need, so frames are evicted and their buffers reused while others still copy
// from them: every byte must be the blob's.
func TestFrameReuse(t *testing.T) {
	defer func(m int) { frames.max = m }(frames.max)
	frames.max = 4
	var blobs [][]byte
	var paths []string
	for i := range 4 {
		data := stream(byte(40+i), 6<<20+12345)
		path := filepath.Join(t.TempDir(), "blob")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := compress(f, bytes.NewReader(data), int64(len(data))); err != nil {
			t.Fatal(err)
		}
		f.Close()
		blobs, paths = append(blobs, data), append(paths, path)
	}
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(g), 9))
			for range 200 {
				i := r.IntN(len(blobs))
				s, err := openSeekable(paths[i])
				if err != nil {
					t.Error(err)
					return
				}
				off := r.Int64N(int64(len(blobs[i])))
				p := make([]byte, min(r.IntN(3<<20)+1, len(blobs[i])-int(off)))
				if _, err := s.ReadAt(p, off); err != nil && err != io.EOF {
					t.Error(err)
				} else if !bytes.Equal(p, blobs[i][off:off+int64(len(p))]) {
					t.Errorf("blob %d at %d: other bytes", i, off)
				}
				s.Close()
			}
		})
	}
	wg.Wait()
}

// TestFrameShared: a stored blob's frames outlive the open that decoded them, for the next.
func TestFrameShared(t *testing.T) {
	data := stream(50, 3<<20)
	path := filepath.Join(t.TempDir(), "blob")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compress(f, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	f.Close()
	for i := range 2 {
		s, err := openSeekable(path)
		if err != nil {
			t.Fatal(err)
		}
		frames.mu.Lock()
		_, cached := frames.m[frameKey{path: path, start: chunkSize, end: 2 * chunkSize}]
		frames.mu.Unlock()
		if cached != (i == 1) {
			t.Errorf("open %d: frame cached %v", i, cached)
		}
		p := make([]byte, 10)
		if _, err := s.ReadAt(p, chunkSize+5); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(p, data[chunkSize+5:chunkSize+15]) {
			t.Fatal("other bytes")
		}
		s.Close()
	}
}

package fsstore

import (
	"container/list"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/klauspost/compress/zstd"
)

// Blobs are compressed at rest in zstd's seekable format
// (contrib/seekable_format in the zstd repository): independent frames of chunkSize bytes,
// then a skippable frame holding each frame's compressed and decompressed size. A read at
// any offset decodes one frame, and `zstd -d` reads the file as ordinary zstd.
const chunkSize = 1 << 20

const (
	skippableMagic = 0x184D2A5E
	seekableMagic  = 0x8F92EAB1
	footerLen      = 9
)

var (
	// blobEnc encodes as many frames at once as there are CPUs, across every blob being
	// stored; EncodeAll waits for a free encoder.
	blobEnc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(runtime.GOMAXPROCS(0)))
	blobDec, _ = zstd.NewReader(nil, zstd.WithDecoderMaxWindow(4*chunkSize), zstd.WithDecoderConcurrency(0)) // the default is 4
)

// batchFrames is how many frames of one blob are compressed at once.
var batchFrames = min(runtime.GOMAXPROCS(0), 16)

// compress writes size bytes of src to dst in the seekable format and returns how many
// bytes it wrote. Frames are independent, so a batch of them is compressed in parallel.
func compress(dst io.Writer, src io.ReaderAt, size int64) (int64, error) {
	var table []byte
	var written int64
	var frames uint32
	bufs := make([][]byte, batchFrames)
	out := make([][]byte, batchFrames)
	for off := int64(0); off < size; {
		k := 0
		for ; k < batchFrames && off < size; k++ {
			n := min(int64(chunkSize), size-off)
			if bufs[k] == nil {
				bufs[k] = make([]byte, chunkSize)
			}
			if _, err := src.ReadAt(bufs[k][:n], off); err != nil && err != io.EOF {
				return 0, err
			}
			bufs[k] = bufs[k][:n]
			off += n
		}
		var wg sync.WaitGroup
		for i := range k {
			wg.Go(func() { out[i] = blobEnc.EncodeAll(bufs[i], out[i][:0]) })
		}
		wg.Wait()
		for i := range k {
			if _, err := dst.Write(out[i]); err != nil {
				return 0, err
			}
			written += int64(len(out[i]))
			table = binary.LittleEndian.AppendUint32(table, uint32(len(out[i])))
			table = binary.LittleEndian.AppendUint32(table, uint32(len(bufs[i])))
			frames++
			bufs[i] = bufs[i][:cap(bufs[i])]
		}
	}
	st := seekTable(table, frames)
	if _, err := dst.Write(st); err != nil {
		return 0, err
	}
	return written + int64(len(st)), nil
}

// seekTable is the skippable frame that ends a seekable blob of frames whose sizes are
// entries.
func seekTable(entries []byte, frames uint32) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, skippableMagic)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(entries)+footerLen))
	b = append(b, entries...)
	b = binary.LittleEndian.AppendUint32(b, frames)
	b = append(b, 0) // descriptor: no checksums; the identity hash checks whole blobs
	return binary.LittleEndian.AppendUint32(b, seekableMagic)
}

// seekableBlob reads a blob in the seekable format.
type seekableBlob struct {
	f       *os.File
	id      uint64  // its frames' key in frames, unless path is
	path    string  // a stored blob's: its frames outlive it, for the next open of it
	offsets []int64 // compressed start of each frame, then the table's start
	starts  []int64 // decompressed start of each frame, then the total size
	pos     int64
}

var seekableIDs atomic.Uint64

func newSeekable(f *os.File, offsets, starts []int64) *seekableBlob {
	return &seekableBlob{f: f, id: seekableIDs.Add(1), offsets: offsets, starts: starts}
}

// openSeekable opens the stored blob at path, whose frames are cached under the path for any
// open of it: a chunked delta's windows each open its base, overlapping their neighbours'.
// Its bytes never change, and a frame is keyed by where it lies in them, so a blob deleted
// and stored again, framed otherwise, still finds only its own bytes.
func openSeekable(path string) (*seekableBlob, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	b, err := readSeekTable(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("fsstore: %s: %w", path, err)
	}
	b.id, b.path = 0, path
	return b, nil
}

func readSeekTable(f *os.File) (*seekableBlob, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := fi.Size()
	if size < 8+footerLen {
		return nil, errors.New("too short for a seek table")
	}
	var foot [footerLen]byte
	if _, err := f.ReadAt(foot[:], size-footerLen); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(foot[5:]) != seekableMagic || foot[4] != 0 {
		return nil, errors.New("not a seekable zstd blob")
	}
	n := int64(binary.LittleEndian.Uint32(foot[:4]))
	tableStart := size - footerLen - 8*n - 8
	if n > size || tableStart < 0 {
		return nil, errors.New("bad seek table")
	}
	table := make([]byte, 8*n+8)
	if _, err := f.ReadAt(table, tableStart); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(table) != skippableMagic {
		return nil, errors.New("bad seek table frame")
	}
	b := newSeekable(f, make([]int64, n+1), make([]int64, n+1))
	for i := int64(0); i < n; i++ {
		e := table[8+8*i:]
		b.offsets[i+1] = b.offsets[i] + int64(binary.LittleEndian.Uint32(e))
		b.starts[i+1] = b.starts[i] + int64(binary.LittleEndian.Uint32(e[4:]))
	}
	if b.offsets[n] != tableStart {
		return nil, errors.New("seek table does not match the frames")
	}
	return b, nil
}

func (b *seekableBlob) Size() int64 { return b.starts[len(b.starts)-1] }

func (b *seekableBlob) Close() error {
	if b.path == "" {
		frames.drop(b.id)
	}
	return b.f.Close()
}

func (b *seekableBlob) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("fsstore: negative offset")
	}
	n := 0
	for n < len(p) {
		if off >= b.Size() {
			return n, io.EOF
		}
		i := sort.Search(len(b.starts)-1, func(i int) bool { return b.starts[i+1] > off })
		f, err := frames.get(frameKey{b.id, b.path, b.starts[i], b.starts[i+1]}, func() ([]byte, error) { return b.decode(i) })
		if err != nil {
			return n, err
		}
		k := copy(p[n:], f.b[off-b.starts[i]:])
		f.release()
		n += k
		off += int64(k)
	}
	return n, nil
}

func (b *seekableBlob) Read(p []byte) (int, error) {
	n, err := b.ReadAt(p, b.pos)
	b.pos += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// decode decodes frame i into a buffer from framePool, its compressed bytes read into one
// from zPool: a verify allocating both for every frame spent 6 of its 15 CPU minutes in the
// kernel.
func (b *seekableBlob) decode(i int) ([]byte, error) {
	zp := zPool.Get().(*[]byte)
	defer zPool.Put(zp)
	n := b.offsets[i+1] - b.offsets[i]
	if int64(cap(*zp)) < n {
		*zp = make([]byte, n)
	}
	z := (*zp)[:n]
	if _, err := b.f.ReadAt(z, b.offsets[i]); err != nil {
		return nil, err
	}
	out := framePool.Get().([]byte)
	if int64(cap(out)) < b.starts[i+1]-b.starts[i] {
		out = make([]byte, 0, b.starts[i+1]-b.starts[i])
	}
	chunk, err := blobDec.DecodeAll(z, out[:0])
	if err != nil {
		framePool.Put(out[:0])
		return nil, err
	}
	if int64(len(chunk)) != b.starts[i+1]-b.starts[i] {
		return nil, fmt.Errorf("frame %d decoded to %d bytes, table says %d", i, len(chunk), b.starts[i+1]-b.starts[i])
	}
	return chunk, nil
}

// frames are the frames last decoded, of every seekable blob open, shared so that memory is
// bounded however many are open. A blob read by several goroutines at once, as a member's
// scratch copy is while its own members are hashed concurrently, needs a frame per reader:
// with one, each 32 KiB read decoded a whole frame.
var frames = &frameCache{max: max(16, 2*runtime.GOMAXPROCS(0)), m: map[frameKey]*list.Element{}}

type frameKey struct {
	blob       uint64
	path       string
	start, end int64 // the frame's bytes in the blob
}

var (
	zPool     = sync.Pool{New: func() any { return new([]byte) }}
	framePool = sync.Pool{New: func() any { return make([]byte, 0, chunkSize) }}
)

type cachedFrame struct {
	key   frameKey
	ready chan struct{} // closed once b and err are set
	b     []byte        // never written once ready, so readers copy from it unlocked
	err   error
	// refs is the cache's hold, while the frame is in it, and each reader's until it has
	// copied out: the last to let go returns b to framePool, so a frame evicted while still
	// being copied from is not decoded into meanwhile.
	refs atomic.Int32
}

// release lets go of a hold on f.
func (f *cachedFrame) release() {
	if f.refs.Add(-1) == 0 && f.b != nil {
		framePool.Put(f.b[:0])
	}
}

type frameCache struct {
	mu  sync.Mutex
	max int
	m   map[frameKey]*list.Element
	lru list.List // front: most recent
}

// get returns frame k, held for the caller to release once copied from, decoding it if it is
// not cached; readers of a frame being decoded wait for it rather than decoding it again.
func (c *frameCache) get(k frameKey, decode func() ([]byte, error)) (*cachedFrame, error) {
	c.mu.Lock()
	if e, ok := c.m[k]; ok {
		c.lru.MoveToFront(e)
		f := e.Value.(*cachedFrame)
		f.refs.Add(1) // under mu: the cache's hold keeps it alive till now
		c.mu.Unlock()
		<-f.ready
		if f.err != nil {
			err := f.err
			f.release()
			return nil, err
		}
		return f, nil
	}
	f := &cachedFrame{key: k, ready: make(chan struct{})}
	f.refs.Store(2) // the cache's, and this caller's
	c.m[k] = c.lru.PushFront(f)
	for c.lru.Len() > c.max {
		c.evict(c.lru.Back())
	}
	c.mu.Unlock()
	f.b, f.err = decode()
	close(f.ready)
	if f.err != nil {
		c.mu.Lock()
		if e, ok := c.m[k]; ok && e.Value == f {
			c.evict(e)
		}
		c.mu.Unlock()
		f.release()
		return nil, f.err
	}
	return f, nil
}

// evict drops e from the cache, and the cache's hold on its frame; under mu.
func (c *frameCache) evict(e *list.Element) {
	f := e.Value.(*cachedFrame)
	c.lru.Remove(e)
	delete(c.m, f.key)
	f.release()
}

// drop forgets a closed blob's frames.
func (c *frameCache) drop(blob uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for e := c.lru.Front(); e != nil; {
		next := e.Next()
		if e.Value.(*cachedFrame).key.blob == blob {
			c.evict(e)
		}
		e = next
	}
}

package fsstore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"sync"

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
	blobDec, _ = zstd.NewReader(nil, zstd.WithDecoderMaxWindow(4*chunkSize))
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
	var hdr []byte
	hdr = binary.LittleEndian.AppendUint32(hdr, skippableMagic)
	hdr = binary.LittleEndian.AppendUint32(hdr, uint32(len(table)+footerLen))
	table = binary.LittleEndian.AppendUint32(table, frames)
	table = append(table, 0) // descriptor: no checksums; the identity hash checks whole blobs
	table = binary.LittleEndian.AppendUint32(table, seekableMagic)
	if _, err := dst.Write(append(hdr, table...)); err != nil {
		return 0, err
	}
	return written + int64(len(hdr)+len(table)), nil
}

// seekableBlob reads a blob in the seekable format.
type seekableBlob struct {
	f       *os.File
	offsets []int64 // compressed start of each frame, then the table's start
	starts  []int64 // decompressed start of each frame, then the total size
	pos     int64

	mu     sync.Mutex
	cached int // index of the frame in chunk, or -1
	chunk  []byte
}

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
	b := &seekableBlob{f: f, offsets: make([]int64, n+1), starts: make([]int64, n+1), cached: -1}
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

func (b *seekableBlob) Size() int64  { return b.starts[len(b.starts)-1] }
func (b *seekableBlob) Close() error { return b.f.Close() }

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
		b.mu.Lock()
		chunk, err := b.frame(i)
		k := 0
		if err == nil {
			k = copy(p[n:], chunk[off-b.starts[i]:])
		}
		b.mu.Unlock()
		if err != nil {
			return n, err
		}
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

// frame decodes frame i, keeping the last one decoded for the next read. b.mu is held.
func (b *seekableBlob) frame(i int) ([]byte, error) {
	if b.cached == i {
		return b.chunk, nil
	}
	z := make([]byte, b.offsets[i+1]-b.offsets[i])
	if _, err := b.f.ReadAt(z, b.offsets[i]); err != nil {
		return nil, err
	}
	chunk, err := blobDec.DecodeAll(z, b.chunk[:0])
	if err != nil {
		return nil, err
	}
	if int64(len(chunk)) != b.starts[i+1]-b.starts[i] {
		return nil, fmt.Errorf("frame %d decoded to %d bytes, table says %d", i, len(chunk), b.starts[i+1]-b.starts[i])
	}
	b.cached, b.chunk = i, chunk
	return chunk, nil
}

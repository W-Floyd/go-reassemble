package lzma

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync/atomic"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// An index is indexVersion, then u32 the length of a state and u32 how many points there are,
// then each point: u64 the plain text, prefix included, and u64 the stream, header not
// included, before it, and the encoder's state (go-lzma's lzma/STATE.md). Little-endian.
const indexVersion = 1

const (
	indexHead = 9
	pointHead = 16
	// maxIndex bounds the index input, which every read holds: a point per 16 MiB of a
	// 60 GB image.
	maxIndex = 256 << 20
)

// point is where an encoder may be resumed: Plain bytes compressed to Stream.
type point struct {
	plain, stream int64
	state         []byte
}

// Spacing is how far apart an index's points are best put. Resuming at one compresses nothing
// but costs passing a dictionary of plain text through the match finder, some 40% of
// compressing it: at two dictionaries a point, a fifth more work.
func Spacing(p Props) int64 { return max(16<<20, 2*int64(p.Dict)) }

// counted is w, and how much was written to it.
type counted struct {
	w io.Writer
	n int64
}

func (c *counted) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// DefaultWorkers is SetWorkers' default: 40 MiB takes 7.0 s with none, 3.4 s with 2, 3.2 s with 4.
const DefaultWorkers = 2

var workers atomic.Int64

func init() { workers.Store(DefaultWorkers) }

// SetWorkers sets how many goroutines search for matches ahead of each encoder that BuildIndex
// runs, for some 100 MB more memory each encoder; 0: none. 1 slows the fast mode with hash chains. What it writes is the same. Builds
// have none: they compress a stretch on every core already.
func SetWorkers(n int) { workers.Store(int64(n)) }

// BuildIndex compresses plain, all a stream's plain text with its prefix, by s to w, and
// returns an index with a point about every spacing bytes: nil if there are none.
func BuildIndex(ctx context.Context, p Props, s Settings, plain io.Reader, spacing int64, w io.Writer) ([]byte, error) {
	enc, err := Encoder(p, s)
	if err != nil {
		return nil, err
	}
	enc.Workers = int(workers.Load())
	out := &counted{w: w}
	e, err := enc.NewEncoder(out)
	if err != nil {
		return nil, err
	}
	x := binary.LittleEndian.AppendUint32([]byte{indexVersion}, uint32(enc.StateLen()))
	x = append(x, 0, 0, 0, 0)
	count := uint32(0)
	buf, free := reassemble.Buffer(256 << 10)
	defer free()
	for due, done := spacing, false; !done; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		k, err := io.ReadFull(plain, buf)
		if done = err == io.EOF || err == io.ErrUnexpectedEOF; err != nil && !done {
			return nil, err
		}
		for b := buf[:k]; ; {
			n, pos, ok, err := e.PauseAt(due, b)
			if err != nil {
				return nil, err
			}
			if b = b[n:]; !ok {
				break // it goes on in the next buffer
			}
			state, err := e.State()
			if err != nil {
				return nil, err
			}
			x = binary.LittleEndian.AppendUint64(x, uint64(pos))
			x = binary.LittleEndian.AppendUint64(x, uint64(out.n))
			x = append(x, state...)
			count++
			due = max(due+spacing, pos+1)
		}
	}
	if err := e.Close(); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, nil
	}
	binary.LittleEndian.PutUint32(x[5:], count)
	return x, nil
}

// parseIndex reads the index of a stream of size bytes, after its header, of plain bytes. The
// points returned start with the stream's own start, which has no state.
func parseIndex(b []byte, stateLen int, plain, size int64) ([]point, error) {
	if len(b) < indexHead {
		return nil, io.ErrUnexpectedEOF
	}
	if b[0] != indexVersion {
		return nil, fmt.Errorf("an index of version %d", b[0])
	}
	n, count := int64(binary.LittleEndian.Uint32(b[1:])), int64(binary.LittleEndian.Uint32(b[5:]))
	if n != int64(stateLen) {
		return nil, fmt.Errorf("an index of states of %d bytes, want %d", n, stateLen)
	}
	if b = b[indexHead:]; int64(len(b)) != count*(pointHead+n) {
		return nil, fmt.Errorf("an index of %d points in %d bytes", count, len(b))
	}
	points := make([]point, 1, count+1)
	for ; len(b) > 0; b = b[pointHead+n:] {
		last := points[len(points)-1]
		pt := point{int64(binary.LittleEndian.Uint64(b)), int64(binary.LittleEndian.Uint64(b[8:])), b[pointHead : pointHead+n]}
		if pt.plain <= last.plain || pt.plain > plain || pt.stream < last.stream || pt.stream >= size {
			return nil, errors.New("an index out of order")
		}
		points = append(points, pt)
	}
	return points, nil
}

// Package reassemble stores containers as references to the content they hold and rebuilds
// them byte-exact.
package reassemble

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// DefaultBlockSize is ext4's usual block size, and the alignment file data has in most
// filesystem images.
const DefaultBlockSize = 4096

// Source is a file whose blocks an image may hold. Map opens one at a time.
type Source struct {
	ID   string // its identity in the content store, such as its SHA-256
	Open func() (io.ReadCloser, error)
}

// Run says Count blocks of the image from Block on are the blocks of Sources[Source] from
// SourceBlock on. A source's last block is padded with zeros, as filesystems store it.
type Run struct {
	Block       int64 `json:"b"`
	Source      int   `json:"s"`
	SourceBlock int64 `json:"o"`
	Count       int64 `json:"n"`
}

// BlockMap rebuilds an image as zeros overlaid with runs of its sources' blocks. What the
// runs do not cover (filesystem metadata, data no source holds) comes out as zeros, for a
// delta to correct.
type BlockMap struct {
	Size      int64    `json:"size"`
	BlockSize int      `json:"bs"`
	Sources   []string `json:"sources"`
	Runs      []Run    `json:"runs"`
}

type blockKey [16]byte

type blockLoc struct {
	source int
	block  int64
}

func keyOf(b []byte) blockKey {
	s := sha256.Sum256(b)
	return blockKey(s[:16])
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Map finds where the sources' blocks sit in image, reading each once. It looks at whole
// blocks only, so it needs no knowledge of the filesystem; a hash collision costs only a
// larger delta, never a wrong rebuild, because the delta is taken against Build's output.
func Map(image io.Reader, sources []Source, blockSize int) (*BlockMap, error) {
	if blockSize <= 0 {
		return nil, errors.New("reassemble: block size must be positive")
	}
	m := &BlockMap{BlockSize: blockSize, Sources: make([]string, len(sources))}
	where := map[blockKey]blockLoc{}
	buf := make([]byte, blockSize)
	for i, s := range sources {
		m.Sources[i] = s.ID
		if err := indexSource(where, s, i, buf); err != nil {
			return nil, fmt.Errorf("reassemble: source %s: %w", s.ID, err)
		}
	}

	r := bufio.NewReaderSize(image, 1<<20)
	for b := int64(0); ; b++ {
		n, err := io.ReadFull(r, buf)
		m.Size += int64(n)
		if n < blockSize {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return m, nil // a partial last block is left to the delta
			}
			return nil, err
		}
		if isZero(buf) {
			continue
		}
		loc, ok := where[keyOf(buf)]
		if !ok {
			continue
		}
		if k := len(m.Runs) - 1; k >= 0 {
			last := &m.Runs[k]
			if last.Block+last.Count == b && last.Source == loc.source && last.SourceBlock+last.Count == loc.block {
				last.Count++
				continue
			}
		}
		m.Runs = append(m.Runs, Run{Block: b, Source: loc.source, SourceBlock: loc.block, Count: 1})
	}
}

func indexSource(where map[blockKey]blockLoc, s Source, i int, buf []byte) error {
	rc, err := s.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	r := bufio.NewReaderSize(rc, 1<<20)
	for b := int64(0); ; b++ {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			clear(buf[n:])
			if !isZero(buf) {
				k := keyOf(buf)
				if _, ok := where[k]; !ok {
					where[k] = blockLoc{i, b}
				}
			}
		}
		switch err {
		case nil:
		case io.EOF, io.ErrUnexpectedEOF:
			return nil
		default:
			return err
		}
	}
}

// Build writes the image the map describes to w, in order, so it can stream. open gives
// the source at an index of Sources; Build holds one open at a time, closing it (if it is an
// io.Closer) when a run needs another.
func (m *BlockMap) Build(w io.Writer, open func(i int) (io.ReaderAt, error)) (err error) {
	bs := int64(m.BlockSize)
	cur, ra := -1, io.ReaderAt(nil)
	release := func() error {
		if c, ok := ra.(io.Closer); ok {
			return c.Close()
		}
		return nil
	}
	defer func() {
		if cerr := release(); err == nil {
			err = cerr
		}
	}()
	var pos int64
	for _, r := range m.Runs {
		start, end := r.Block*bs, (r.Block+r.Count)*bs
		if start < pos || end > m.Size || r.Count <= 0 {
			return fmt.Errorf("reassemble: run at block %d is out of order or past the image", r.Block)
		}
		if err := writeZeros(w, start-pos); err != nil {
			return err
		}
		if r.Source != cur {
			if err := release(); err != nil {
				return err
			}
			cur, ra = r.Source, nil
			if ra, err = open(r.Source); err != nil {
				return err
			}
		}
		n, err := io.Copy(w, io.NewSectionReader(ra, r.SourceBlock*bs, end-start))
		if err != nil {
			return err
		}
		if err := writeZeros(w, end-start-n); err != nil { // the source's padded last block
			return err
		}
		pos = end
	}
	return writeZeros(w, m.Size-pos)
}

var zeros = make([]byte, 1<<20)

func writeZeros(w io.Writer, n int64) error {
	for n > 0 {
		k := min(n, int64(len(zeros)))
		if _, err := w.Write(zeros[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

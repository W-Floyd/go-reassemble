package blockmap

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/zeebo/blake3"
)

// Source is a file whose blocks an image may hold. Map opens one at a time.
type Source struct {
	ID   string
	Open func() (io.ReadCloser, error)
}

type blockKey [16]byte

type blockLoc struct {
	source int64
	block  int64
}

func keyOf(b []byte) blockKey {
	s := blake3.Sum256(b)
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

// Map finds where the sources' blocks sit in image, reading each once, and returns the runs
// (whose Input is the source's index) and the image's size. It looks at whole blocks only,
// so it needs no knowledge of the filesystem. A hash collision costs only a larger delta,
// never a wrong rebuild, because the delta is taken against what Build writes.
func Map(image io.Reader, sources []Source, blockSize int) ([]Run, int64, error) {
	if blockSize <= 0 {
		return nil, 0, errors.New("blockmap: block size must be positive")
	}
	where := map[blockKey]blockLoc{}
	buf := make([]byte, blockSize)
	for i, s := range sources {
		if err := indexSource(where, s, int64(i), buf); err != nil {
			return nil, 0, fmt.Errorf("blockmap: source %s: %w", s.ID, err)
		}
	}
	var runs []Run
	var size int64
	r := bufio.NewReaderSize(image, 1<<20)
	for b := int64(0); ; b++ {
		n, err := io.ReadFull(r, buf)
		size += int64(n)
		if n < blockSize {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return runs, size, nil // a partial last block is left to the delta
			}
			return nil, 0, err
		}
		if isZero(buf) {
			continue
		}
		loc, ok := where[keyOf(buf)]
		if !ok {
			continue
		}
		if k := len(runs) - 1; k >= 0 {
			last := &runs[k]
			if last.Block+last.Count == b && last.Input == loc.source && last.InputBlock+last.Count == loc.block {
				last.Count++
				continue
			}
		}
		runs = append(runs, Run{Block: b, Input: loc.source, InputBlock: loc.block, Count: 1})
	}
}

func indexSource(where map[blockKey]blockLoc, s Source, i int64, buf []byte) error {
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

// Package verity finds dm-verity's data after a filesystem image, as Android Verified Boot (AVB)
// appends it, for the filesystem's analyzer to propose the image without it, as a verity@1 of that
// and what comes after: the hash tree and its error correction are computed, not kept.
//
// Only SHA-256 trees of 4096-byte blocks are read, right after the image, and error correction of
// 2 roots, right after the tree, or none.
package verity

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"

	reassemble "github.com/W-Floyd/go-reassemble"
	op "github.com/W-Floyd/go-reassemble/ops/verity"
)

const (
	footerLen   = 64
	headerLen   = 256 // of the vbmeta
	maxMeta     = 1 << 20
	hashtree    = 1 // a descriptor's tag
	hashtreeLen = 164
)

// errOther is of verity data the op does not make.
type errOther struct{ error }

func otherf(format string, args ...any) error { return errOther{fmt.Errorf(format, args...)} }

// find is how long the image in obj is, and what makes its trailer; 0 if obj has no footer.
func find(obj io.ReaderAt, size int64) (image int64, p op.Params, err error) {
	read := func(off, n int64) ([]byte, error) {
		b := make([]byte, n)
		if k, err := obj.ReadAt(b, off); int64(k) < n {
			return nil, err
		}
		return b, nil
	}
	if size < headerLen+footerLen {
		return 0, p, nil
	}
	foot, err := read(size-footerLen, footerLen)
	if err != nil || !bytes.HasPrefix(foot, []byte("AVBf")) {
		return 0, p, err
	}
	be := binary.BigEndian
	at, n := be.Uint64(foot[20:]), be.Uint64(foot[28:])
	if n < headerLen || n > maxMeta || at > uint64(size-footerLen) || n > uint64(size-footerLen)-at {
		return 0, p, otherf("a vbmeta of %d bytes at %d", n, at)
	}
	meta, err := read(int64(at), int64(n))
	if err != nil {
		return 0, p, err
	}
	if !bytes.HasPrefix(meta, []byte("AVB0")) {
		return 0, p, otherf("no vbmeta")
	}
	// The signature's block, then one that holds the descriptors.
	aux, err := cut(meta[headerLen:], be.Uint64(meta[12:]), be.Uint64(meta[20:]))
	if err != nil {
		return 0, p, err
	}
	b, err := cut(aux, be.Uint64(meta[96:]), be.Uint64(meta[104:]))
	if err != nil {
		return 0, p, err
	}
	for len(b) >= 16 {
		tag := be.Uint64(b)
		d, err := cut(b[16:], 0, be.Uint64(b[8:]))
		if err != nil {
			return 0, p, err
		}
		if tag == hashtree {
			return parse(d, size)
		}
		b = b[16+len(d):]
	}
	return 0, p, otherf("no hash tree")
}

// cut is n bytes of b from off on.
func cut(b []byte, off, n uint64) ([]byte, error) {
	if off > uint64(len(b)) || n > uint64(len(b))-off {
		return nil, otherf("%d bytes at %d of %d", n, off, len(b))
	}
	return b[off : off+n], nil
}

// parse reads a hash tree's descriptor, and holds it to where the op puts things.
func parse(d []byte, size int64) (image int64, p op.Params, err error) {
	if len(d) < hashtreeLen {
		return 0, p, otherf("a hash tree's descriptor of %d bytes", len(d))
	}
	be := binary.BigEndian
	i64 := func(at int) int64 { return int64(be.Uint64(d[at:])) }
	image = i64(4)
	roots := be.Uint32(d[36:])
	alg := string(bytes.TrimRight(d[56:88], "\x00"))
	switch {
	case be.Uint32(d) != 1 || be.Uint32(d[28:]) != op.Block || be.Uint32(d[32:]) != op.Block || alg != "sha256":
		return 0, p, otherf("version %d, blocks of %d and %d, %q", be.Uint32(d), be.Uint32(d[28:]), be.Uint32(d[32:]), alg)
	case roots != 0 && roots != op.Roots:
		return 0, p, otherf("%d FEC roots", roots)
	case image <= 0 || image%op.Block != 0 || image > size:
		return 0, p, otherf("an image of %d bytes", image)
	}
	tree, fec := op.Sizes(image, int(roots))
	if i64(12) != image || i64(20) != tree || roots != 0 && (i64(40) != image+tree || i64(48) != fec) || image+tree+fec > size {
		return 0, p, otherf("a tree of %d bytes at %d and FEC of %d at %d, for an image of %d", i64(20), i64(12), i64(48), i64(40), image)
	}
	salt, err := cut(d[hashtreeLen:], uint64(be.Uint32(d[88:])), uint64(be.Uint32(d[92:])))
	if err != nil {
		return 0, p, err
	}
	return image, op.Params{Salt: hex.EncodeToString(salt), FECRoots: int(roots)}, nil
}

// Propose proposes obj, a filesystem image, as the image without its verity data, for the analyzer
// that asks to take in turn; nil if it has none that verity@1 makes to the byte.
func Propose(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	p, err := propose(ctx, obj, emit)
	if o := (errOther{}); errors.As(err, &o) {
		reassemble.LogOf(ctx).Info("verity: kept as it is", "path", obj.Hint().Path, "why", o.error)
		return nil, nil
	}
	return p, err
}

func propose(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	image, params, err := find(obj, size)
	if err != nil || image == 0 {
		return nil, err
	}
	if _, ok := obj.(reassemble.Unread); ok {
		return nil, errors.New("verity data, to be compared with the image's")
	}
	want, err := op.Trailer(ctx, params, io.NewSectionReader(obj, 0, image), image)
	if err != nil {
		return nil, err
	}
	tail := image + int64(len(want))
	buf := make([]byte, 1<<20)
	for off := image; off < tail; off += int64(len(buf)) {
		w := want[off-image:]
		w = w[:min(len(w), len(buf))]
		if k, err := obj.ReadAt(buf[:len(w)], off); k < len(w) {
			return nil, err
		}
		if !bytes.Equal(buf[:len(w)], w) {
			return nil, otherf("another tree or FEC than the image's, from %d on", off)
		}
	}
	name := "image"
	if p := obj.Hint().Path; p != "" {
		name = path.Base(p)
	}
	in, err := emit.Child(io.NewSectionReader(obj, 0, image), reassemble.Hint{Path: name})
	if err != nil {
		return nil, err
	}
	rest, err := emit.Raw(io.NewSectionReader(obj, tail, size-tail))
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op:      op.ID,
		Params:  params,
		Inputs:  []reassemble.InputSpec{in, rest},
		Entries: []reassemble.Entry{{Input: 0, Path: name}},
		// Trailer is what the op writes, compared with obj's; the inputs are ranges of obj.
		Verified: true,
	}, nil
}

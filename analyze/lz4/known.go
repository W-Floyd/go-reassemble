package lz4

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	golz4 "github.com/W-Floyd/go-lz4/lz4"
	"github.com/W-Floyd/go-lz4/lz4frame"
	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	op "github.com/W-Floyd/go-reassemble/ops/lz4"
)

// libraryNote is the namespace of the libraries that made frames the store holds, each an
// op.Library's JSON. They are no part of what the analyzer is recorded as having tried: they
// change how soon it finds one, not whether.
const libraryNote = "lz4.library"

// known are the libraries found to have made a frame: the next is mostly by one of them. To try them
// all on a block takes many times what one does, and at the highest levels that is long.
var known = knownLibraries{searching: make(chan struct{}, 1)}

// searches counts, for tests, the frames tried with every library.
var searches atomic.Int64

type knownLibraries struct {
	mu   sync.Mutex
	list []op.Library // the last to fit first, then those that fitted a block as well as it did
	// searching is held by the one frame searched at a time: those that come with it, of one
	// release's images say, may then do with what it finds.
	searching chan struct{}
}

// all is the libraries known, those of notes after those found by this process.
func (k *knownLibraries) all(notes []string) []op.Library {
	k.mu.Lock()
	out := slices.Clone(k.list)
	k.mu.Unlock()
	slices.Sort(notes)
	for _, n := range notes {
		var l op.Library
		if json.Unmarshal([]byte(n), &l) == nil && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// fits says that l made a frame, and that others may have, by a block of it.
func (k *knownLibraries) fits(l op.Library, others ...op.Library) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.list = slices.DeleteFunc(k.list, func(o op.Library) bool { return o == l })
	k.list = slices.Insert(k.list, 0, l)
	for _, o := range others {
		if !slices.Contains(k.list, o) {
			k.list = append(k.list, o)
		}
	}
}

// find gives the library that rebuilds obj, by lz4@1, and its header: a known one if one does, or else
// the first of all.
func find(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (op.Params, error) {
	f, err := openFrame(obj)
	if err != nil {
		return op.Params{}, err
	}
	notes, err := emit.Recall(libraryNote)
	if err != nil {
		return op.Params{}, err
	}
	tried := map[op.Library]bool{}
	try := func(ls []op.Library) (op.Params, bool, error) {
		for _, l := range ls {
			if tried[l] {
				continue
			}
			tried[l] = true
			if ok, err := f.madeBy(ctx, l); ok || err != nil {
				return op.Params{Header: hex.EncodeToString(f.header), Library: l}, ok, err
			}
		}
		return op.Params{}, false, nil
	}
	for searching := false; ; {
		ls := slices.DeleteFunc(known.all(notes), func(l op.Library) bool { return tried[l] })
		if len(ls) == 0 && searching {
			break
		}
		if len(ls) > 0 {
			if searching { // those that wait may try them too
				<-known.searching
				searching = false
			}
			if p, ok, err := try(ls); err != nil {
				return p, err
			} else if ok {
				known.fits(p.Library)
				return p, nil
			}
		}
		select {
		case known.searching <- struct{}{}:
			searching = true
		case <-ctx.Done():
			return op.Params{}, ctx.Err()
		}
	}
	defer func() { <-known.searching }()
	searches.Add(1)
	some, err := f.libraries(ctx)
	if err != nil {
		return op.Params{}, err
	}
	p, ok, err := try(some)
	if err != nil {
		return p, err
	} else if !ok {
		return p, golz4.ErrNotFound
	}
	known.fits(p.Library, some...)
	note, err := json.Marshal(p.Library)
	if err != nil {
		return p, err
	}
	return p, emit.Remember(libraryNote, string(note))
}

// frame is an object that is to be one of independent blocks, or a legacy one.
type frame struct {
	obj    reassemble.Object
	header []byte
	op.Header
	blocks []block
	sample golz4.Pair // the block that shrank most nearly to half, which tells most of its library
}

// block is where a block's bytes are.
type block struct {
	at     int64
	size   int
	plain  int
	stored bool
}

// openFrame reads all of obj, which verifies its checksums: were one wrong, that would otherwise show
// only once what obj holds is stored. And find waits, and has others wait, only then: what obj is read
// from may be being built yet, by what in turn waits for them.
func openFrame(obj reassemble.Object) (*frame, error) {
	r, size := io.NewSectionReader(obj, 0, obj.Size()), obj.Size()
	head := make([]byte, min(size, 32))
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	h, err := op.ParseHeader(head)
	if err != nil {
		return nil, err
	}
	f := &frame{obj: obj, header: head[:h.Len], Header: h}
	at, end := int64(h.Len), int64(0)
	if !h.Legacy {
		end = 4 // the mark
	}
	if h.ContentChecksum {
		end += 4
	}
	plain, buf := f.plain(), make([]byte, h.BlockSize)
	best := -1
	for at < size-end {
		if len(f.blocks) > 0 && f.blocks[len(f.blocks)-1].plain < h.BlockSize {
			return nil, errors.New("lz4: a frame that lz4@1 cannot make: blocks of uneven sizes")
		}
		var word [4]byte
		if _, err := obj.ReadAt(word[:], at); err != nil {
			return nil, noEOF(err)
		}
		n := binary.LittleEndian.Uint32(word[:])
		b := block{at: at + 4, stored: !h.Legacy && n&op.Stored != 0}
		if !h.Legacy {
			n &^= op.Stored
		}
		if n == 0 || int64(n) > int64(golz4.Bound(h.BlockSize)) {
			return nil, fmt.Errorf("lz4: a block of %d bytes", n)
		}
		b.size = int(n)
		if b.plain, err = io.ReadFull(plain, buf); err != nil && err != io.ErrUnexpectedEOF {
			return nil, noEOF(err)
		}
		if off := max(b.size-h.BlockSize/2, h.BlockSize/2-b.size); !b.stored && (best < 0 || off < best) {
			best = off
			f.sample.Plain = append(f.sample.Plain[:0], buf[:b.plain]...)
			f.sample.Packed = slices.Grow(f.sample.Packed[:0], b.size)[:b.size]
			if _, err := obj.ReadAt(f.sample.Packed, b.at); err != nil {
				return nil, noEOF(err)
			}
		}
		f.blocks = append(f.blocks, b)
		if at = b.at + int64(b.size); h.BlockChecksum {
			at += 4
		}
	}
	if n, err := io.Copy(io.Discard, plain); err != nil {
		return nil, err
	} else if at != size-end || n > 0 {
		return nil, errors.New("lz4: a frame that does not end with its object")
	}
	return f, nil
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (f *frame) plain() io.Reader {
	return lz4frame.NewReader(io.NewSectionReader(f.obj, 0, f.obj.Size()))
}

// libraries are those that make the sample.
func (f *frame) libraries(ctx context.Context) ([]op.Library, error) {
	if f.sample.Packed == nil {
		return []op.Library{{Release: int(golz4.Encoders(1)[0].Version.Release), Level: golz4.Encoders(1)[0].Level}}, nil
	}
	es, err := golz4.Search{MaxAcceleration: 1}.Find(ctx, f.sample) // lz4@1 has no acceleration
	if err != nil {
		return nil, err
	}
	var out []op.Library
	for _, e := range es {
		l := op.Library{Release: int(e.Version.Release), Machine: machines[e.Version.Machine], Level: e.Level}
		if _, err := l.Encoder(); err == nil { // go-lz4 may know releases that the op does not
			out = append(out, l)
		}
	}
	return out, nil
}

// madeBy reports whether l gives every block, and stores those that are stored.
func (f *frame) madeBy(ctx context.Context, l op.Library) (bool, error) {
	if _, err := l.Encoder(); err != nil {
		return false, nil // noted by a later version of the op
	}
	e := golz4.Encoder{Version: golz4.Version{Release: golz4.Release(l.Release)}, Level: l.Level}
	for m, name := range machines {
		if name == l.Machine {
			e.Version.Machine = m
		}
	}
	plain := f.plain()
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(runtime.GOMAXPROCS(0))
	for _, b := range f.blocks {
		if gctx.Err() != nil {
			break
		}
		src, packed := make([]byte, b.plain), make([]byte, b.size)
		if _, err := io.ReadFull(plain, src); err != nil {
			return false, errors.Join(err, g.Wait())
		}
		if _, err := f.obj.ReadAt(packed, b.at); err != nil {
			return false, errors.Join(noEOF(err), g.Wait())
		}
		g.Go(func() error {
			same := false
			switch {
			case b.stored:
				again, err := e.Compress(gctx, nil, src)
				if err != nil {
					return err
				}
				same = len(again) >= len(src)
			case f.Legacy || b.size < b.plain:
				same = e.CompressesTo(gctx, packed, src)
			}
			if !same {
				return errDiffers
			}
			return nil
		})
	}
	err := g.Wait()
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	return err == nil, nil
}

var errDiffers = errors.New("lz4: not the frame's bytes")

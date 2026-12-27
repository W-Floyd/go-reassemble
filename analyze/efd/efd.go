// Package efd decomposes update packages of several partition images (EFD, version 5) into
// their images, each an lzma@1 of it and the table before it, and a splice@1 of those streams
// and the rest: headers, sections of other kinds, and bytes of no known meaning.
package efd

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/lzma"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var (
	ID       = reassemble.OpID{Name: "efd", Version: 1}
	StreamID = reassemble.OpID{Name: "efd-stream", Version: 1}
)

// KindStream marks a section's LZMA settings and stream.
const KindStream = "efd-stream"

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "streams measured, and analyzed (ChildAsync), at once" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return parseHeader(head, size) == nil
}

// image is a section whose stream holds a whole image.
type image struct {
	at, n int64 // of its settings and stream; n is 0 if it does not decode to what it says
	size  int64
	name  string
}

// measure finds im's end, which only its stream's marker says.
func (im *image) measure(ctx context.Context, obj io.ReaderAt, limit int64) error {
	h := make([]byte, lzma.PropsLen)
	if _, err := obj.ReadAt(h, im.at); err != nil {
		return err
	}
	p, err := lzma.ParseProps(h)
	if err != nil {
		return nil
	}
	d, err := lzma.NewDecoder(io.NewSectionReader(obj, im.at+lzma.PropsLen, limit-im.at-lzma.PropsLen), p)
	if err != nil {
		return nil // not LZMA
	}
	want := int64(tableLen(im.size)) + im.size
	buf, free := reassemble.Buffer(1 << 20)
	defer free()
	for n := int64(0); n <= want; {
		if err := ctx.Err(); err != nil {
			return err
		}
		k, err := d.Read(buf)
		n += int64(k)
		if err == io.EOF && n == want {
			im.n = lzma.PropsLen + d.Used()
		}
		if err != nil {
			return nil
		}
	}
	return nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	h := make([]byte, min(size, sectionLen))
	if _, err := obj.ReadAt(h, 0); err != nil && err != io.EOF {
		return nil, err
	}
	if err := parseHeader(h, size); err != nil {
		return nil, err
	}
	at, err := sections(obj, size, ctx.Err)
	if err != nil {
		return nil, err
	}
	images := make([]image, len(at))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(min(runtime.GOMAXPROCS(0), 8)) // each holds its dictionary
	for i, off := range at {
		limit := size
		if i+1 < len(at) {
			limit = at[i+1]
		}
		h := make([]byte, sectionLen)
		if limit-off < sectionLen+lzma.PropsLen {
			continue
		} else if _, err := obj.ReadAt(h, off); err != nil {
			return nil, err
		}
		n, err := parseSection(h)
		if err != nil {
			continue
		}
		im := &images[i]
		*im = image{at: off + sectionLen, size: n, name: fmt.Sprintf("%02d.img", i)}
		g.Go(func() error { return im.measure(gctx, obj, limit) })
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	// The rest is an object for each stretch between streams, not a splice.Builder's one
	// residue, which it holds in memory: a third of a package, seen.
	var b splice.Builder
	done, found := int64(0), false
	rest := func(end int64) error {
		r := io.NewSectionReader(obj, done, end-done)
		done = end
		if r.Size() == 0 {
			return nil
		}
		if r.Size() > reassemble.MaxInline {
			in, err := emit.Raw(r)
			b.Input(in, 0, r.Size())
			return err
		}
		p, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		in, err := emit.Data(p)
		b.Input(in, 0, r.Size())
		return err
	}
	for _, im := range images {
		if im.n == 0 {
			continue
		}
		if err := rest(im.at); err != nil {
			return nil, err
		}
		hint := reassemble.Hint{Path: im.name, Kind: KindStream, Synthetic: true}
		in := emit.ChildAsync(io.NewSectionReader(obj, im.at, im.n), hint)
		b.Entry(b.Pending(in, im.n), reassemble.Entry{Path: hint.Path, Kind: hint.Kind})
		done, found = im.at+im.n, true
	}
	if !found {
		return nil, errors.New("efd: no images")
	}
	if err := rest(size); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

// Stream decomposes a section's stream into its image.
type Stream struct{}

func (Stream) ID() reassemble.OpID { return StreamID }

func (Stream) Parallel() string { return "the image, beside the pass that indexes its stream" }

// IndexSpacing is how far apart the points of an image's index are.
var IndexSpacing = lzma.Spacing

// index compresses the image again beside its analysis, from a decoder of its own so that
// neither waits for the other, and returns what lets later builds do it at once in stretches.
// It is a task of its own, over the plain bytes of the stream: on one core, it ends last.
func index(ctx context.Context, obj reassemble.Object, p lzma.Props, s lzma.Settings, plain int64) ([]byte, error) {
	ctx, t := reassemble.StartTask(ctx, "index", obj.Hint().Path, plain)
	defer t.End()
	d, err := lzma.NewDecoder(io.NewSectionReader(obj, lzma.PropsLen, obj.Size()-lzma.PropsLen), p)
	if err != nil {
		return nil, err
	}
	c := compare{obj: obj, at: lzma.PropsLen, size: obj.Size()}
	return lzma.BuildIndex(ctx, p, s, &counted{d, t}, IndexSpacing(p), &c)
}

// counted is r, what is read of it being t's progress.
type counted struct {
	r io.Reader
	t *reassemble.Task
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.t.Add(int64(n))
	return n, err
}

func (Stream) Sniff(head []byte, _ int64, hint reassemble.Hint) bool {
	if hint.Kind != KindStream {
		return false
	}
	_, err := lzma.ParseProps(head)
	return err == nil
}

// settings are those tried of an encoder, the only ones seen first: others are what common
// levels of LZMA programs use.
var settings = []lzma.Settings{{Finder: "bt4", Nice: 64}, {Finder: "bt4", Nice: 32}, {Finder: "bt4", Nice: 273}, {Finder: "bt4", Nice: 128}}

// tryLen is how much of a stream's plain text encoders are tried on.
const tryLen = 1 << 20

var errDiffers = errors.New("efd: another encoder's stream")

// compare is a writer that holds what an encoder writes to obj's bytes from at on.
type compare struct {
	obj      io.ReaderAt
	at, size int64
	have     []byte
}

func (c *compare) Write(b []byte) (int, error) {
	if c.at+int64(len(b)) > c.size {
		return 0, errDiffers
	}
	if len(c.have) < len(b) {
		c.have = make([]byte, max(len(b), 64<<10))
	}
	if _, err := c.obj.ReadAt(c.have[:len(b)], c.at); err != nil && err != io.EOF {
		return 0, err
	}
	if c.at += int64(len(b)); !bytes.Equal(b, c.have[:len(b)]) {
		return 0, errDiffers
	}
	return len(b), nil
}

// identify finds the settings that compress plain, all of what obj holds or its start, to the
// bytes after obj's header.
func identify(obj io.ReaderAt, size int64, p lzma.Props, plain []byte, all bool) (lzma.Settings, error) {
	for _, s := range settings {
		enc, err := lzma.Encoder(p, s)
		if err != nil {
			return s, err
		}
		c := compare{obj: obj, at: lzma.PropsLen, size: size}
		e, err := enc.NewEncoder(&c)
		if err != nil {
			return s, err
		}
		if _, err = e.Write(plain); err == nil && all {
			err = e.Close()
		}
		if err == nil && (!all || c.at == size) {
			return s, nil
		}
		if err != nil && err != errDiffers {
			return s, err
		}
	}
	return lzma.Settings{}, errDiffers
}

// parseTable gives the size of the image after the table at the start of b.
func parseTable(b []byte) (int64, error) {
	// How many blocks it lists shows only in what follows them: the most that fit.
	for n := min(len(b)/10, maxBlocks); n > 0; n-- {
		at := (n - 1) * 8
		size := int64(n-1)*blockLen + int64(uint32(b[at+4])|uint32(b[at+5])<<8|uint32(b[at+6])<<16|uint32(b[at+7])<<24)
		if tableLen(size) == n*10+4 && bytes.HasPrefix(b, table(size)) {
			return size, nil
		}
	}
	return 0, errors.New("efd: no table of blocks")
}

func (Stream) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	h := make([]byte, lzma.PropsLen)
	if _, err := obj.ReadAt(h, 0); err != nil && err != io.EOF {
		return nil, err
	}
	p, err := lzma.ParseProps(h)
	if err != nil {
		return nil, err
	}
	d, err := lzma.NewDecoder(io.NewSectionReader(obj, lzma.PropsLen, obj.Size()-lzma.PropsLen), p)
	if err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(d, tryLen+1)
	start, err := r.Peek(tryLen + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	size, err := parseTable(start)
	if err != nil {
		return nil, err
	}
	s, err := identify(obj, obj.Size(), p, start[:min(len(start), tryLen)], len(start) <= tryLen)
	if err != nil {
		return nil, err
	}
	prefix := table(size)
	if _, err := r.Discard(len(prefix)); err != nil {
		return nil, err
	}
	name := obj.Hint().Path
	var x []byte
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g, gctx := errgroup.WithContext(cctx)
	if n := int64(len(prefix)) + size; n > IndexSpacing(p) {
		g.Go(func() (err error) { x, err = index(gctx, obj, p, s, n); return })
	}
	in, err := emit.Child(&exactly{ctx: gctx, r: r, left: size}, reassemble.Hint{Path: name})
	if err != nil {
		cancel()
	}
	if ierr := g.Wait(); ierr != nil && !errors.Is(ierr, context.Canceled) {
		return nil, ierr // why the child failed, if it did
	} else if err = cmp.Or(err, ierr); err != nil {
		return nil, err
	}
	if n := lzma.PropsLen + d.Used(); n != obj.Size() {
		return nil, fmt.Errorf("efd: a stream of %d bytes in %d", n, obj.Size())
	}
	inputs := []reassemble.InputSpec{in}
	if x != nil {
		in, err := emit.Raw(bytes.NewReader(x))
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	return &reassemble.Proposal{
		Op:      lzma.ID,
		Params:  lzma.NewParams(h, prefix, s),
		Inputs:  inputs,
		Entries: []reassemble.Entry{{Input: 0, Path: name}},
	}, nil
}

// exactly is r, which must end after left bytes, until ctx is done.
type exactly struct {
	ctx  context.Context
	r    io.Reader
	left int64
}

func (e *exactly) Read(p []byte) (int, error) {
	if err := e.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := e.r.Read(p)
	if e.left -= int64(n); e.left < 0 || err == io.EOF && e.left != 0 {
		return 0, fmt.Errorf("efd: an image %d bytes from the size its table says", -e.left)
	}
	return n, err
}

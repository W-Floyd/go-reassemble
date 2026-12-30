// Package cpioscan decomposes files that carry cpio archives in the newc format partway in,
// such as a bare-metal image with a RAM disk after its code, into the archives, which the cpio
// analyzer decomposes in turn, and the bytes around them, as a splice@1 of the two. A file
// that starts as random bytes, encrypted or densely compressed, is not searched: an archive
// further into one is missed.
package cpioscan

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/kimage"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "cpio-scan", Version: 1}

const (
	// Kind is an archive's, which this analyzer therefore leaves alone.
	Kind = "cpio"
	// KindRest is the kind of the bytes around the archives.
	KindRest = "cpio-scan-rest"

	magic     = "07070" // then 1, or 2 with checksums
	headerLen = 110
	trailer   = "TRAILER!!!"
	maxName   = 4096 // Linux's own limit
	block     = 512  // what archives are padded to
	minSize   = 2*headerLen + len(trailer) + 1

	window    = 1 << 20
	lookahead = headerLen + maxName

	headLen = 64 << 10 // what a packed object builds on its own
	skipped = 4 << 10  // of the head, maybe a plain header before ciphertext
	minHead = 16 << 10 // judged; a file with less costs little to read
	// maxChi is under what bytes not random score: random ones score 255, give or take 23.
	maxChi = 400
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "archives analyzed at once (ChildAsync)" }

// SniffsHintOnly: a head says nothing of what is further in, and accepting all of them is no
// evidence of a format.
func (Analyzer) SniffsHintOnly() {}

// Sniff leaves out what a container knows the format of, but for a kernel's code, which may have a
// RAM disk in it.
func (Analyzer) Sniff(_ []byte, size int64, hint reassemble.Hint) bool {
	return size >= int64(minSize) && (hint.Kind == "" || hint.Kind == kimage.KindRest)
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	// Not Sniff's to judge: one that SniffsHintOnly may be given no head.
	head := make([]byte, min(size, headLen))
	if err := readAt(obj, head, 0); err != nil || random(head) {
		return nil, err
	}
	found, err := find(ctx, obj, size)
	if err != nil || len(found) == 0 || found[0] == (extent{0, size}) {
		return nil, err
	}
	var b splice.Builder
	// The hint has the file's path, by which pack finds the same part in another release; the
	// entry's name has not, being listed under the file, wherever that is.
	child := func(e extent, name, kind string, n int, data bool) {
		hint := reassemble.Hint{Path: obj.Hint().Path + "#" + kind, Kind: kind, Synthetic: true, Data: data}
		if n > 0 {
			nth := fmt.Sprintf("-%d", n+1)
			name += nth
			hint.Path += nth
		}
		in := emit.ChildAsync(io.NewSectionReader(obj, e.off, e.end-e.off), hint)
		b.Entry(b.Pending(in, e.end-e.off), reassemble.Entry{Path: name, Kind: kind})
	}
	rests := 0
	rest := func(e extent) error {
		if e.end-e.off > reassemble.MaxInline {
			child(e, "rest", KindRest, rests, true)
			rests++
			return nil
		}
		p := make([]byte, e.end-e.off)
		if err := readAt(obj, p, e.off); err != nil {
			return err
		}
		b.Literal(p)
		return nil
	}
	at := int64(0)
	for i, e := range found {
		if err := rest(extent{at, e.off}); err != nil {
			return nil, err
		}
		child(e, "cpio", Kind, i, false)
		at = e.end
	}
	if err := rest(extent{at, size}); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}

// random reports whether a file with this head is not worth reading: past a plain header its
// bytes are uniform, by chi-square, and no archive starts among them, whose own members may be
// what is random.
func random(head []byte) bool {
	if len(head) < skipped+minHead || bytes.Contains(head, []byte(magic)) {
		return false
	}
	var counts [256]int
	for _, c := range head[skipped:] {
		counts[c]++
	}
	want := float64(len(head)-skipped) / 256
	chi := 0.0
	for _, n := range counts {
		d := float64(n) - want
		chi += d * d / want
	}
	return chi < maxChi
}

type extent struct{ off, end int64 }

// chain is headers each where the one before says the next is.
type chain struct {
	start int64
	files bool // a regular file among them, without which cpio takes no archive
}

// find returns the archives in r, in order and apart, those within a member of another left
// out. It reads r once, forwards: where a header leads depends on it alone, so a chain is
// kept by the offset its next header is due at, and each header is looked at once however
// many chains are false.
func find(ctx context.Context, r io.ReaderAt, size int64) ([]extent, error) {
	due := map[int64]chain{}
	var found []extent
	buf := make([]byte, min(size, window+lookahead))
	for base := int64(0); base < size; base += window {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := buf[:min(size-base, int64(len(buf)))]
		if err := readAt(r, b, base); err != nil {
			return nil, err
		}
		hits := b[:min(len(b), window+len(magic)-1)]
		for i := 0; ; i++ {
			j := bytes.Index(hits[i:], []byte(magic))
			if j < 0 {
				break
			}
			i += j
			off := base + int64(i)
			h, ok := parse(b[i:])
			data := off + align4(headerLen+h.name)
			if !ok || data+h.size > size {
				continue
			}
			c, ok := due[off]
			if ok {
				delete(due, off)
			} else {
				c.start = off
			}
			if h.last {
				if c.files {
					found = append(found, extent{c.start, min(data, size)})
				}
				continue
			}
			c.files = c.files || h.file
			next := data + align4(h.size)
			if o, ok := due[next]; !ok || c.start < o.start {
				due[next] = c
			}
		}
	}
	slices.SortFunc(found, func(x, y extent) int { return cmp.Compare(x.off, y.off) })
	out := found[:0]
	end := int64(0)
	for _, e := range found {
		if e.off < end {
			continue
		}
		var err error
		if e.end, err = padded(r, e, size); err != nil {
			return nil, err
		}
		out = append(out, e)
		end = e.end
	}
	return out, nil
}

// padded is e's end with the zeros that pad it to a whole number of blocks, if they are there.
func padded(r io.ReaderAt, e extent, size int64) (int64, error) {
	end := e.off + (e.end-e.off+block-1)/block*block
	if end > size {
		return e.end, nil
	}
	p := make([]byte, end-e.end)
	if err := readAt(r, p, e.end); err != nil {
		return 0, err
	}
	if len(bytes.Trim(p, "\x00")) > 0 {
		return e.end, nil
	}
	return end, nil
}

type header struct {
	name, size int64
	file, last bool
}

// parse reads the header b starts with, its name included.
func parse(b []byte) (h header, ok bool) {
	if len(b) < headerLen || b[5] != '1' && b[5] != '2' {
		return h, false
	}
	var f [13]int64
	for i := range f {
		for _, c := range b[6+8*i : 14+8*i] {
			switch {
			case '0' <= c && c <= '9':
				c -= '0'
			case 'a' <= c|0x20 && c|0x20 <= 'f':
				c = c | 0x20 - 'a' + 10
			default:
				return h, false
			}
			f[i] = f[i]<<4 | int64(c)
		}
	}
	h.size, h.name = f[6], f[11]
	if h.name < 1 || h.name > maxName || headerLen+h.name > int64(len(b)) || b[headerLen+h.name-1] != 0 {
		return h, false
	}
	h.file = f[1]&0o170000 == 0o100000
	h.last = h.size == 0 && string(b[headerLen:headerLen+h.name-1]) == trailer
	return h, true
}

func align4(n int64) int64 { return (n + 3) &^ 3 }

// readAt fills p.
func readAt(r io.ReaderAt, p []byte, off int64) error {
	if n, err := r.ReadAt(p, off); n < len(p) {
		return cmp.Or(err, io.ErrUnexpectedEOF)
	}
	return nil
}

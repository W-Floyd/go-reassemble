// Package kimage decomposes arm64 Linux kernels (Image, not compressed) that carry files into those
// and the code around them, as a splice@1 of the two: the configuration (CONFIG_IKCONFIG), the
// archive of headers (CONFIG_IKHEADERS), unpacked to a tar that stays whole, and what else is in .xz,
// decomposed in turn.
package kimage

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"

	goxz "github.com/W-Floyd/go-lzma/xz"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/ops/xz"
)

var ID = reassemble.OpID{Name: "kimage", Version: 1}

const (
	// KindRest is the kind of the code around the files.
	KindRest = "kimage-rest"
	// KindHeaders is the kind of the archive of headers, and of the tar in it, which stays whole: its
	// 5,000 small files take several times the archive's space, and a delta of it between releases
	// some 50 KB.
	KindHeaders = "kheaders"

	magic   = "ARMd" // at magicAt
	magicAt = 56
	// maxSize bounds what is read at once.
	maxSize = 256 << 20
	// maxFalse is how many headers of .xz may start nothing: each is looked for the end of to the
	// kernel's.
	maxFalse = 16

	configStart, configEnd = "IKCFG_ST", "IKCFG_ED"
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files analyzed at once (ChildAsync)" }

func (Analyzer) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	return size <= maxSize && len(head) >= 64 && string(head[magicAt:magicAt+len(magic)]) == magic && hint.Kind != KindRest
}

type file struct {
	name     string
	kind     string
	off, end int
}

// files are those that the kernel b carries, in order.
func files(b []byte) []file {
	var out []file
	var config file
	if i := bytes.Index(b, []byte(configStart+"\x1f\x8b\x08")); i >= 0 {
		i += len(configStart)
		if n := bytes.Index(b[i:], []byte(configEnd)); n >= 0 {
			config = file{name: "config.gz", off: i, end: i + n}
		}
	}
	others, wrong := 0, 0
	for at := 0; wrong < maxFalse; {
		i := bytes.Index(b[at:], []byte(xz.Magic))
		if i < 0 {
			break
		}
		at += i
		n := xz.StreamLen(b[at:])
		if n == 0 {
			if xz.IsHeader(b[at:]) {
				wrong++
			}
			at++
			continue
		}
		f := file{"kheaders.tar.xz", KindHeaders, at, at + n}
		at = f.end
		if config.off < f.end && f.off < config.end {
			continue
		}
		if !isTar(b[f.off:f.end]) {
			if f.name, f.kind = "data.xz", ""; others > 0 {
				f.name = fmt.Sprintf("data-%d.xz", others+1)
			}
			others++
		}
		out = append(out, f)
	}
	if config.end > 0 {
		out = append(out, config)
		slices.SortFunc(out, func(x, y file) int { return x.off - y.off })
	}
	return out
}

func isTar(b []byte) bool {
	h := make([]byte, 512)
	_, err := io.ReadFull(goxz.NewReader(bytes.NewReader(b)), h)
	return err == nil && string(h[257:262]) == "ustar"
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	b := make([]byte, obj.Size())
	if _, err := io.ReadFull(io.NewSectionReader(obj, 0, obj.Size()), b); err != nil {
		return nil, err
	}
	found := files(b)
	if len(found) == 0 {
		return nil, nil
	}
	// The code is one input: apart, a part that changed more than the rest is stored whole, where all of
	// it is a delta of another release's.
	type wait = func() (reassemble.InputSpec, error)
	var code []byte
	at := 0
	waits := make([]wait, len(found))
	for i, f := range found {
		code, at = append(code, b[at:f.off]...), f.end
		waits[i] = emit.ChildAsync(bytes.NewReader(b[f.off:f.end]), reassemble.Hint{Path: f.name, Kind: f.kind})
	}
	code = append(code, b[at:]...)
	// By the kernel's path, pack finds the same in another release.
	in, err := emit.Child(bytes.NewReader(code), reassemble.Hint{Path: obj.Hint().Path + "#rest", Kind: KindRest, Synthetic: true})
	if err != nil {
		return nil, err
	}
	var s splice.Builder
	at, used := 0, int64(0)
	rest := func(end int) int {
		n := int64(end - at)
		used += n
		return s.Input(in, used-n, n)
	}
	for i, f := range found {
		k := rest(f.off)
		if i == 0 {
			s.Entry(k, reassemble.Entry{Path: "rest", Kind: KindRest})
		}
		s.Entry(s.Pending(waits[i], int64(f.end-f.off)), reassemble.Entry{Path: f.name, Kind: f.kind})
		at = f.end
	}
	rest(len(b))
	return s.Finish(emit)
}

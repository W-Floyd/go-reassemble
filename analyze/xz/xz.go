// Package xz decomposes .xz files into what they hold, as an xz@1 of it, if a release of liblzma
// compresses it to the same bytes: which one, and its settings, is found by trying them. A file that
// holds over 512 MiB stays whole.
package xz

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync/atomic"

	golzma "github.com/W-Floyd/go-lzma/lzma"
	goxz "github.com/W-Floyd/go-lzma/xz"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/kimage"
	op "github.com/W-Floyd/go-reassemble/ops/xz"
)

var ID = reassemble.OpID{Name: "xz", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string {
	return "files at once, and up to 8 blocks of each, as far as the op's SetMemory allows"
}

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 32 && op.IsHeader(head)
}

// maxWorkers is how many blocks of a file are compressed at once. The encoders are tried on one
// core for each block: more shorten a search by a twentieth, each with memory of its own.
const maxWorkers = 8

// pace is about how many bytes a second an encoder takes at level 6.
const pace = 5e6

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if obj.Size() > op.MaxPlain {
		return nil, fmt.Errorf("xz: a file of %d bytes, over %d", obj.Size(), op.MaxPlain)
	}
	// All of it, before waiting: what obj is read from may be being built yet.
	file := make([]byte, obj.Size())
	if _, err := io.ReadFull(io.NewSectionReader(obj, 0, obj.Size()), file); err != nil {
		return nil, err
	}
	params, plain, index, err := find(ctx, file)
	if err != nil {
		return nil, err
	}
	name := "content"
	base := path.Base(obj.Hint().Path)
	if s, ok := strings.CutSuffix(base, ".xz"); ok && s != "" {
		name = s
	} else if s, ok := strings.CutSuffix(base, ".txz"); ok && s != "" {
		name = s + ".tar"
	}
	hint := reassemble.Hint{Path: name}
	if obj.Hint().Kind == kimage.KindHeaders {
		hint.Kind = kimage.KindHeaders
	}
	in, err := emit.Child(bytes.NewReader(plain), hint)
	if err != nil {
		return nil, err
	}
	inputs := []reassemble.InputSpec{in}
	if index != nil {
		if in, err = emit.Raw(bytes.NewReader(index)); err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	return &reassemble.Proposal{
		Op:      op.ID,
		Params:  params,
		Inputs:  inputs,
		Entries: []reassemble.Entry{{Input: 0, Path: name, Kind: hint.Kind}},
	}, nil
}

// find gives the params that rebuild file, what it holds, and an index for that. It has compressed
// all of it by them.
func find(ctx context.Context, file []byte) (p op.Params, plain, index []byte, err error) {
	size := int64(len(file))
	shape, err := op.ShapeOf(file) // before anything takes memory for what the file claims
	if err != nil {
		return p, nil, nil, err
	}
	reassemble.ReportBehind(ctx, 0, size) // it was read, and nothing done
	// All it holds is compressed twice, to find the encoder and to make the index.
	reassemble.ReportCost(ctx, 2*shape.Plain*reassemble.UsualPace/pace)
	pass := func(i int64) context.Context {
		var n atomic.Int64
		return golzma.WithProgress(ctx, func(more int) {
			done := i*shape.Plain + min(n.Add(int64(more)), shape.Plain)
			reassemble.ReportBehind(ctx, int64(float64(size)*float64(done)/float64(2*shape.Plain)), size)
		})
	}
	workers := int64(max(1, min(maxWorkers, shape.Blocks)))
	release, err := op.Reserve(ctx, 2*shape.Plain+size+workers*op.EncoderMemory(shape.Dict, shape.Plain))
	if err != nil {
		return p, nil, nil, err
	}
	defer release()
	r, plain, err := goxz.Search{Search: golzma.Search{Workers: int(workers)}, Limit: op.MaxPlain}.Find(pass(0), file)
	if errors.Is(err, golzma.ErrNotFound) {
		return p, nil, nil, errors.New("xz: no known encoder makes it")
	} else if err != nil {
		return p, nil, nil, err
	}
	if len(plain) == 0 {
		return p, nil, nil, errors.New("xz: a file of nothing")
	}
	if p, err = op.ParamsOf(r); err != nil {
		return p, nil, nil, err
	}
	reassemble.ReportBehind(ctx, size/2, size)
	again, index, err := op.Compress(pass(1), p, plain)
	reassemble.ReportBehind(ctx, size, size)
	if err == nil && !bytes.Equal(again, file) {
		err = errors.New("xz: its encoder makes another file")
	}
	return p, plain, index, err
}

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

	golzma "github.com/W-Floyd/go-lzma/lzma"
	goxz "github.com/W-Floyd/go-lzma/xz"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/kimage"
	op "github.com/W-Floyd/go-reassemble/ops/xz"
)

var ID = reassemble.OpID{Name: "xz", Version: 1}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "encoders tried, and blocks compressed, on every core" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= 32 && op.IsHeader(head)
}

// searching is held by the one file searched at a time: each takes every core, and memory for an
// encoder on each.
var searching = make(chan struct{}, 1)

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
	select {
	case searching <- struct{}{}:
		defer func() { <-searching }()
	case <-ctx.Done():
		return p, nil, nil, ctx.Err()
	}
	r, plain, err := goxz.Search{Limit: op.MaxPlain}.Find(ctx, file)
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
	again, index, err := op.Compress(ctx, p, plain)
	if err == nil && !bytes.Equal(again, file) {
		err = errors.New("xz: its encoder makes another file")
	}
	return p, plain, index, err
}

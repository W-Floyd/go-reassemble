// Package lz4 decomposes LZ4 frames of independent blocks, and legacy frames, into what they hold, as an lz4@1 of
// it, if a release of the LZ4 library compresses it to the same bytes: which one, and its
// level, is found by trying them.
package lz4

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	golz4 "github.com/W-Floyd/go-lz4/lz4"
	"github.com/W-Floyd/go-lz4/lz4frame"

	reassemble "github.com/W-Floyd/go-reassemble"
	op "github.com/W-Floyd/go-reassemble/ops/lz4"
)

// ID is at version 2 since legacy frames are decomposed.
var ID = reassemble.OpID{Name: "lz4", Version: 2}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

// SniffVersion is raised with version 2, for what that sniffs as well.
func (Analyzer) SniffVersion() int { return 2 }

func (Analyzer) Parallel() string { return "encoders tried, and blocks checked, on every core" }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	h, err := op.ParseHeader(head)
	if err != nil || int64(h.Len)+4 > size {
		return false
	}
	if h.Legacy { // four bytes alone are weak evidence, of a key say: the first block must fit
		if len(head) < 8 {
			return false
		}
		n := int64(binary.LittleEndian.Uint32(head[4:]))
		return n > 0 && n <= int64(golz4.Bound(h.BlockSize)) && 8+n <= size
	}
	return true
}

// machines are go-lz4's as a recipe names them.
var machines = map[golz4.Machine]string{golz4.LittleEndian64: "", golz4.LittleEndian32: "le32", golz4.ARM64: "arm64", golz4.BigEndian64: "be64"}

// find gives the params that rebuild obj. The search verifies obj's checksums first: were
// one wrong, that would otherwise show only once what obj holds is stored.
func find(ctx context.Context, obj reassemble.Object) (op.Params, error) {
	// lz4@1 has no acceleration.
	r, err := lz4frame.Search{MaxAcceleration: 1}.Find(ctx, obj, obj.Size())
	if err != nil {
		return op.Params{}, err
	}
	if r.Header.Linked || r.AppendedSize || r.BlockBytes != 0 || r.Encoder.Acceleration > 1 {
		return op.Params{}, errors.New("lz4: a frame that lz4@1 cannot make")
	}
	m, ok := machines[r.Encoder.Version.Machine]
	if !ok {
		return op.Params{}, fmt.Errorf("lz4: machine %d", r.Encoder.Version.Machine)
	}
	p := op.Params{Header: hex.EncodeToString(r.HeaderBytes), Library: op.Library{Release: int(r.Encoder.Version.Release), Machine: m, Level: r.Encoder.Level}}
	_, err = p.Encoder() // go-lz4 may know releases that the op does not
	return p, err
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	plain := lz4frame.NewReader(io.NewSectionReader(obj, 0, obj.Size()))
	if n, err := plain.Read(make([]byte, 1)); n == 0 {
		return nil, fmt.Errorf("lz4: a frame of nothing: %w", err)
	}
	params, err := find(ctx, obj)
	if err != nil {
		return nil, err
	}
	name := "content"
	if s, ok := strings.CutSuffix(path.Base(obj.Hint().Path), ".lz4"); ok && s != "" {
		name = s
	}
	in, err := emit.Child(lz4frame.NewReader(io.NewSectionReader(obj, 0, obj.Size())), reassemble.Hint{Path: name})
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{
		Op:      op.ID,
		Params:  params,
		Inputs:  []reassemble.InputSpec{in},
		Entries: []reassemble.Entry{{Input: 0, Path: name}},
	}, nil
}

// Package zstd decomposes .zst files into what they hold, as a zstd@2 of it, or a zstd@1 if it is
// small or all one part, if a release of zstd from 1.3.8 on compresses it to the same bytes: which
// one, its level and how it was called is found by trying them. A file that holds over 512 MiB stays whole.
package zstd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync/atomic"

	"github.com/W-Floyd/go-zstd/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	op "github.com/W-Floyd/go-reassemble/ops/zstd"
)

// Version 2: a file of several parts is a zstd@2, which builds ranges.
var ID = reassemble.OpID{Name: "zstd", Version: 2}

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string {
	return "files at once, and 4 encoders tried on each, as far as the op's SetMemory allows"
}

// Sniff finds a frame that is not skippable: LZ4 has those too, of the same number.
func (Analyzer) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	for len(head) >= 8 {
		magic := binary.LittleEndian.Uint32(head)
		if magic == 0xfd2fb528 {
			return true
		}
		n := 8 + int64(binary.LittleEndian.Uint32(head[4:]))
		if magic&^15 != 0x184d2a50 || n > int64(len(head)) {
			return false
		}
		head = head[n:]
	}
	return false
}

// workers is how many encoders are tried at once on a file, each with memory of its own.
const workers = 4

// minRanged is what a file holds from which its ranges are worth finding: less is soon built whole.
const minRanged = 1 << 20

// pace is about how many bytes a second an encoder takes at level 19.
const pace = 3e6

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if obj.Size() > op.MaxPlain {
		return nil, fmt.Errorf("zstd: a file of %d bytes, over %d", obj.Size(), op.MaxPlain)
	}
	// All of it, before waiting: what obj is read from may be being built yet.
	file := make([]byte, obj.Size())
	if _, err := io.ReadFull(io.NewSectionReader(obj, 0, obj.Size()), file); err != nil {
		return nil, err
	}
	params, plain, skipped, err := find(ctx, file)
	if err != nil {
		return nil, err
	}
	name := "content"
	base := path.Base(obj.Hint().Path)
	for _, end := range [][2]string{{".zst", ""}, {".zstd", ""}, {".tzst", ".tar"}} {
		if s, ok := strings.CutSuffix(base, end[0]); ok && s != "" {
			name = s + end[1]
		}
	}
	in, err := emit.Child(bytes.NewReader(plain), reassemble.Hint{Path: name})
	if err != nil {
		return nil, err
	}
	inputs := []reassemble.InputSpec{in}
	if len(skipped) > 0 {
		if in, err = emit.Raw(bytes.NewReader(skipped)); err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	id, ps := op.ID, any(params)
	if len(plain) >= minRanged {
		p2, n, err := op.Params2Of(params, file)
		if err != nil {
			return nil, err
		}
		if n > 1 {
			id, ps = op.ID2, p2
		}
	}
	return &reassemble.Proposal{
		Op:      id,
		Params:  ps,
		Inputs:  inputs,
		Entries: []reassemble.Entry{{Input: 0, Path: name}},
	}, nil
}

// find gives the params that rebuild file, what it holds and its skippable frames. It has compressed
// all of it by them.
func find(ctx context.Context, file []byte) (p op.Params, plain, skipped []byte, err error) {
	size := int64(len(file))
	info, err := zstd.Inspect(file) // before anything takes memory for what the file claims
	if err != nil {
		return p, nil, nil, err
	}
	if info.Exact && info.Size > op.MaxPlain {
		return p, nil, nil, fmt.Errorf("zstd: holds %d bytes, over %d", info.Size, op.MaxPlain)
	}
	most := min(info.Size, op.MaxPlain)
	reassemble.ReportBehind(ctx, 0, size) // it was read, and nothing done
	reassemble.ReportCost(ctx, most*reassemble.UsualPace/pace)
	search := zstd.Search{Workers: workers}
	release, err := op.Reserve(ctx, 2*most+size+search.Memory(info))
	if err != nil {
		return p, nil, nil, err
	}
	defer release()
	var n atomic.Int64
	r, plain, err := search.Find(zstd.WithProgress(ctx, func(more int) {
		reassemble.ReportBehind(ctx, int64(float64(size)*float64(min(n.Add(int64(more)), most))/float64(most)), size)
	}), file, op.MaxPlain)
	reassemble.ReportBehind(ctx, size, size)
	switch {
	case errors.Is(err, zstd.ErrNotFound):
		return p, nil, nil, errors.New("zstd: no known encoder makes it")
	case err != nil:
		return p, nil, nil, err
	case len(plain) == 0:
		return p, nil, nil, errors.New("zstd: a file of nothing")
	}
	p, skipped, err = op.ParamsOf(r)
	return p, plain, skipped, err
}

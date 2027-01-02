// Command approx is a spike: files that an op makes nearly, but not to the byte, kept as that op's
// output and a delta. See REPORT.md.
//
//	go run ./spike/approx pair APPROX TARGET ...   # what TARGET costs as a delta on APPROX
//	go run ./spike/approx lz4 FILE...              # LZ4 frames through an archive, and back
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/W-Floyd/go-lz4/lz4frame"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/internal/libzstd"
	"github.com/W-Floyd/go-reassemble/internal/xxh32"
	"github.com/W-Floyd/go-reassemble/ops/hdiffpatch"
	"github.com/W-Floyd/go-reassemble/ops/lz4"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: approx pair APPROX TARGET ... | lz4 FILE...")
	}
	for as := args[1:]; len(as) > 0; {
		switch args[0] {
		case "pair":
			if len(as) < 2 {
				return errors.New("an approximation, and no target")
			}
			if err := pair(as[0], as[1]); err != nil {
				return err
			}
			as = as[2:]
		case "lz4":
			if err := through(as[0]); err != nil {
				return fmt.Errorf("%s: %w", as[0], err)
			}
			as = as[1:]
		default:
			return fmt.Errorf("%q", args[0])
		}
	}
	return nil
}

func alone(b []byte) int {
	d, _, err := libzstd.Delta(nil, b, 3, 0)
	if err != nil {
		panic(err)
	}
	return len(d)
}

func pair(ap, tp string) error {
	a, err := os.ReadFile(ap)
	if err != nil {
		return err
	}
	t, err := os.ReadFile(tp)
	if err != nil {
		return err
	}
	whole := alone(t)
	d, _, err := hdiffpatch.Differ{}.DiffThreads(a, t, 2)
	if err != nil {
		return err
	}
	fmt.Printf("%-10s from %-10s %9d alone %9d delta %5.1f%%\n", filepath.Base(tp), filepath.Base(ap), whole, len(d), 100*float64(len(d))/float64(whole))
	return nil
}

// worth is the most of its target a delta may be: past it the target stays whole.
const worth = 0.5

// approx opens LZ4 frames that lz4@1 cannot make: it gives as a child what lz4@1 does make of their
// plain text, which the exact analyzer opens as any other frame, and builds them from that by a delta.
type approx struct{}

func (approx) ID() reassemble.OpID { return reassemble.OpID{Name: "lz4-approx", Version: 1} }

func (approx) Sniff(head []byte, _ int64, h reassemble.Hint) bool {
	return !h.Synthetic && len(head) >= 7 && bytes.HasPrefix(head, []byte{0x04, 0x22, 0x4d, 0x18})
}

// header is head's frame header with the blocks independent, which lz4@1 can make.
func header(head []byte) []byte {
	n := 7
	if head[4]&8 != 0 {
		n += 8
	}
	h := bytes.Clone(head[:n])
	h[4] |= 0x20
	h[n-1] = byte(xxh32.Sum(h[4:n-1]) >> 8)
	return h
}

func (approx) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	want, err := io.ReadAll(io.NewSectionReader(obj, 0, obj.Size()))
	if err != nil {
		return nil, err
	}
	plain, err := io.ReadAll(lz4frame.NewReader(bytes.NewReader(want)))
	if err != nil {
		return nil, err
	}
	head := header(want)
	h, err := lz4.ParseHeader(head)
	if err != nil {
		return nil, err
	}
	var best, base []byte
	var by int
	for _, level := range []int{0, 3, 9, 12} {
		e, err := lz4.Library{Release: 11101, Level: level}.Encoder()
		if err != nil {
			return nil, err
		}
		got := bytes.Clone(head)
		for at := 0; at < len(plain); at += h.BlockSize {
			if got, err = e.AppendBlock(ctx, got, plain[at:min(len(plain), at+h.BlockSize)], h); err != nil {
				return nil, err
			}
		}
		got = append(got, 0, 0, 0, 0)
		if h.ContentChecksum {
			s := xxh32.Sum(plain)
			got = append(got, byte(s), byte(s>>8), byte(s>>16), byte(s>>24))
		}
		d, _, err := hdiffpatch.Differ{}.Diff(got, want)
		if err != nil {
			return nil, err
		}
		if best == nil || len(d) < len(best) {
			best, base, by = d, got, level
		}
	}
	if float64(len(best)) > worth*float64(len(want)) {
		return nil, fmt.Errorf("a delta of %d bytes on the nearest, for %d", len(best), len(want))
	}
	fmt.Printf("  nearest: level %d, header %s, delta %d\n", by, hex.EncodeToString(head), len(best))
	in, err := emit.Child(bytes.NewReader(base), reassemble.Hint{Path: "approximation.lz4", Synthetic: true})
	if err != nil {
		return nil, err
	}
	patch, err := emit.Raw(bytes.NewReader(best))
	if err != nil {
		return nil, err
	}
	return &reassemble.Proposal{Op: hdiffpatch.ID, Params: hdiffpatch.Params{}, Inputs: []reassemble.InputSpec{in, patch}}, nil
}

// through ingests path with and without approx, and builds it again.
func through(path string) error {
	want, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	ctx := context.Background()
	fmt.Println(filepath.Base(path), len(want))
	for _, with := range []bool{false, true} {
		reg := builtin.Registry()
		if with {
			if err := reg.RegisterAnalyzer(approx{}, 119); err != nil { // after the exact one's 120
				return err
			}
		}
		st := memstore.New()
		a := reassemble.New(st, reg)
		d, err := a.Ingest(ctx, bytes.NewReader(want), reassemble.Hint{Path: filepath.Base(path)})
		if err != nil {
			return err
		}
		var got bytes.Buffer
		if err := a.Build(ctx, d.ID, &got); err != nil {
			return err
		}
		if !bytes.Equal(got.Bytes(), want) {
			return errors.New("not what went in")
		}
		s, err := a.Stats(ctx)
		if err != nil {
			return err
		}
		rs, err := st.Recipes(d.ID)
		if err != nil {
			return err
		}
		fmt.Printf("  approx %-5v rebuilt exact; %d blobs, %d bytes\n", with, s.Blobs, s.BlobBytes)
		for _, r := range rs {
			fmt.Println("   ", r.Op, r.Meta.Analyzer)
			for _, in := range r.Inputs {
				if in.Ref == nil {
					continue
				}
				_, err := st.BlobSize(in.Ref.ID)
				sub, _ := st.Recipes(in.Ref.ID)
				ops := ""
				for _, s := range sub {
					ops += " " + s.Op
				}
				fmt.Printf("      input %9d bytes, blob %v, recipes%s\n", in.Ref.Size, err == nil, ops)
			}
		}
	}
	return nil
}

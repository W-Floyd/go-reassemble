// Package gpt decomposes images of disks partitioned by a GPT, as a splice@1 of the partitions,
// each decomposed in turn, and what is in none. An image that ends before its disk does has the
// partitions that start before its end.
package gpt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/W-Floyd/go-parttable/gpt"
	"github.com/W-Floyd/go-parttable/mbr"
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/disk"
)

var ID = reassemble.OpID{Name: "gpt", Version: 1}

// KindUnpartitioned marks a child that is of no partition.
const KindUnpartitioned = "gpt-unpartitioned"

// entries is how long a table's entries are on nearly all disks.
const entries = 16 << 10

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "partitions analyzed at once (ChildAsync)" }

// Sniff leaves to analyze/mbr a disk with partitions in its MBR: a GPT there is of an earlier use,
// or of the same ones. One whose MBR is for a GPT may have only the backup.
func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	t, err := mbr.Parse(head)
	if err == nil {
		if err = t.Check(); err == nil {
			return false
		}
	}
	if errors.Is(err, mbr.ErrGPT) {
		return true
	}
	for _, at := range []int{512, 4096} {
		if len(head) >= at+8 && string(head[at:at+8]) == "EFI PART" {
			return true
		}
	}
	return false
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	t, err := gpt.Read(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	var parts []disk.Part
	for _, p := range t.Partitions {
		if p.Len > 0 {
			parts = append(parts, disk.Part{Path: path(p), Off: p.Off, Len: p.Len})
		}
	}
	if len(parts) == 0 || parts[0].Off >= obj.Size() {
		return nil, nil // the table alone, as flashing tools have it
	}
	return disk.Split(ctx, obj, emit, parts, 2*t.SectorSize+entries, KindUnpartitioned)
}

// path has the number, as names may be alike, and no character of the name's that is not safe in
// a file's.
func path(p gpt.Partition) string {
	name := strings.Map(func(r rune) rune {
		if r != unicode.ReplacementChar && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" ._-+", r)) {
			return r
		}
		return '_'
	}, p.Name)
	if name != "" {
		name = "-" + name
	}
	return fmt.Sprintf("p%d%s.img", p.Number, name)
}

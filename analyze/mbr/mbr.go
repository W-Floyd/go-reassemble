// Package mbr decomposes images of disks partitioned by an MBR, as a splice@1 of the partitions,
// logical ones too, each decomposed in turn, and what is in none. Partitions are numbered as Linux
// does. An image that ends before its disk does has the partitions that start before its end.
package mbr

import (
	"context"
	"fmt"
	"slices"

	"github.com/W-Floyd/go-parttable/mbr"
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/disk"
)

var ID = reassemble.OpID{Name: "mbr", Version: 1}

// KindUnpartitioned marks a child that is of no partition: a boot loader, often.
const KindUnpartitioned = "mbr-unpartitioned"

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "partitions analyzed at once (ChildAsync)" }

// Sniff wants a table that makes sense: a FAT volume's first sector has the same signature.
func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	t, err := mbr.Parse(head)
	return err == nil && t.Check() == nil && slices.ContainsFunc(t[:], func(e mbr.Entry) bool {
		return e.Count > 0 && int64(e.Start)*mbr.SectorSize < size
	})
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	found, err := mbr.Partitions(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	var parts []disk.Part
	for _, p := range found {
		parts = append(parts, disk.Part{Path: fmt.Sprintf("p%d.img", p.Number), Off: p.Off, Len: p.Len})
	}
	return disk.Split(ctx, obj, emit, parts, mbr.SectorSize, KindUnpartitioned)
}

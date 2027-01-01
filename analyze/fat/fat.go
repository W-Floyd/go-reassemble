// Package fat decomposes FAT12, FAT16 and FAT32 images into their files, as a blockmap@1 of the files'
// clusters and the rest of the image: every other sector that is not zeros (the boot sectors,
// FATs and directories, and what free clusters still hold) goes into one metadata child. An
// image that ends before its volume does is read if every cluster it lacks is free.
package fat

import (
	"context"
	"encoding/binary"

	gofat "github.com/W-Floyd/go-fat"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/volume"
)

var ID = reassemble.OpID{Name: "fat", Version: 1}

// KindMetadata marks the child holding what of an image is no file's, as ext4's does.
const KindMetadata = "fat-metadata"

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files analyzed at once (ChildAsync)" }

// Sniff declines an image's own metadata child, which starts with its boot sector.
func (Analyzer) Sniff(head []byte, _ int64, hint reassemble.Hint) bool {
	if hint.Kind == KindMetadata || len(head) < 512 || head[510] != 0x55 || head[511] != 0xaa {
		return false
	}
	le := binary.LittleEndian
	sector, cluster := le.Uint16(head[11:]), head[13]
	return sector >= 512 && sector <= 4096 && sector&(sector-1) == 0 && cluster != 0 && cluster&(cluster-1) == 0 &&
		le.Uint16(head[14:]) != 0 && (head[16] == 1 || head[16] == 2) && (head[21] == 0xf0 || head[21] >= 0xf8)
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	fs, err := gofat.OpenTruncated(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	var files []volume.File
	err = fs.Walk(func(f *gofat.File) error {
		if err := ctx.Err(); err != nil || f.IsDir {
			return err
		}
		xs, err := f.Extents()
		if err != nil {
			return err
		}
		v := volume.File{Path: f.Path}
		for _, x := range xs {
			v.Pieces = append(v.Pieces, reassemble.Piece{Off: x.Off, Len: x.Len})
		}
		files = append(files, v)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return volume.Propose(ctx, obj, emit, fs.SectorSize(), KindMetadata, files)
}

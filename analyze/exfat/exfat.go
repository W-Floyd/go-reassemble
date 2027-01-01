// Package exfat decomposes exFAT images into their files, as a blockmap@1 of the files'
// clusters and the rest of the image: every other sector that is not zeros (the boot sectors,
// FATs and directories, and what free clusters still hold) goes into one metadata child. An
// image that ends before its volume does is read if every cluster it lacks is free.
package exfat

import (
	"context"

	goexfat "github.com/W-Floyd/go-exfat"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/volume"
)

var ID = reassemble.OpID{Name: "exfat", Version: 1}

// KindMetadata marks the child holding what of an image is no file's, as ext4's does.
const KindMetadata = "exfat-metadata"

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Parallel() string { return "files analyzed at once (ChildAsync)" }

// Sniff declines an image's own metadata child, which starts with its boot sector.
func (Analyzer) Sniff(head []byte, _ int64, hint reassemble.Hint) bool {
	return hint.Kind != KindMetadata && len(head) >= 512 && head[510] == 0x55 && head[511] == 0xaa &&
		string(head[:11]) == "\xeb\x76\x90EXFAT   "
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	fs, err := goexfat.OpenTruncated(obj, obj.Size())
	if err != nil {
		return nil, err
	}
	var files []volume.File
	err = fs.Walk(func(f *goexfat.File) error {
		if err := ctx.Err(); err != nil || f.IsDir {
			return err
		}
		// Not Open, which reads zeros past ValidSize: the image may hold something else there.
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

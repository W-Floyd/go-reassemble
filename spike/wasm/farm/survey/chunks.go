//go:build !js

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/W-Floyd/go-reassemble/internal/anchors"
	"github.com/W-Floyd/go-reassemble/internal/chunkwin"
	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

// chunks diffs TARGET against BASE in pack's chunks and windows, each on one thread, and leaves in OUT
// each one's inputs and patch for node.mjs: [window length, 4 bytes] window chunk, and NNN.patch.
func chunks(basePath, targetPath, out string) error {
	base, err := os.ReadFile(basePath)
	if err != nil {
		return err
	}
	target, err := os.ReadFile(targetPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	const chunk = 4 << 20 // deltaChunk, windowMargin and windowMax, as pack has them
	bo, bk := anchors.Points(base)
	to, tk := anchors.Points(target)
	wins, _ := chunkwin.Place(bo, bk, to, tk, len(base), len(target), chunk, 256<<10, 4*chunk)
	fast, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	var raw, packed, patches int
	var took time.Duration
	for i, win := range wins {
		t := target[i*chunk : min(len(target), (i+1)*chunk)]
		var w []byte
		for _, r := range win {
			w = append(w, base[r[0]:r[1]]...)
		}
		start := time.Now()
		p, err := hdiffpatch.Diff(w, t, 1)
		if err != nil {
			return err
		}
		took += time.Since(start)
		job := append(binary.LittleEndian.AppendUint32(nil, uint32(len(w))), w...)
		job = append(job, t...)
		raw, packed, patches = raw+len(job), packed+len(fast.EncodeAll(job, nil)), patches+len(p)
		name := filepath.Join(out, fmt.Sprintf("%03d", i))
		if err := os.WriteFile(name+".job", job, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(name+".patch", p, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("%d chunks: %.1f MB in (%.1f zstd -1), %.2f MB of patches, %.2f s native on one thread: %.3f s a MB, %.3f zstd\n",
		len(wins), mb(raw), mb(packed), mb(patches), took.Seconds(), took.Seconds()/mb(raw), took.Seconds()/mb(packed))
	return nil
}

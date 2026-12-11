// Command reassemble maps a filesystem image onto the files it holds and rebuilds it.
//
//	reassemble map IMAGE FILESDIR MAP.json    where the files' blocks sit in IMAGE
//	reassemble build MAP.json FILESDIR OUT    zeros overlaid with those blocks
//
// The rebuilt image differs from the original only where no file's data is (metadata);
// a delta against it (zstd --patch-from, xdelta3) makes it exact.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: reassemble map IMAGE FILESDIR MAP.json | build MAP.json FILESDIR OUT")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "map":
		err = doMap(os.Args[2], os.Args[3], os.Args[4])
	case "build":
		err = doBuild(os.Args[2], os.Args[3], os.Args[4])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "reassemble:", err)
		os.Exit(1)
	}
}

func doMap(image, dir, out string) error {
	start := time.Now()
	var sources []reassemble.Source
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		sources = append(sources, reassemble.Source{ID: rel, Open: func() (io.ReadCloser, error) { return os.Open(p) }})
		return nil
	})
	if err != nil {
		return err
	}
	img, err := os.Open(image)
	if err != nil {
		return err
	}
	defer img.Close()
	m, err := reassemble.Map(img, sources, reassemble.DefaultBlockSize)
	if err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var mapped int64
	for _, r := range m.Runs {
		mapped += r.Count
	}
	fmt.Fprintf(os.Stderr, "%d files, %d runs, %.1f%% of blocks from files, %d B map, %s\n",
		len(sources), len(m.Runs), 100*float64(mapped)/float64(m.Size/int64(m.BlockSize)), len(b), time.Since(start).Round(time.Millisecond))
	return os.WriteFile(out, b, 0o644)
}

func doBuild(mapPath, dir, out string) error {
	start := time.Now()
	b, err := os.ReadFile(mapPath)
	if err != nil {
		return err
	}
	var m reassemble.BlockMap
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 4<<20)
	err = m.Build(w, func(i int) (io.ReaderAt, error) { return os.Open(filepath.Join(dir, m.Sources[i])) })
	if err == nil {
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	fmt.Fprintf(os.Stderr, "built %d B in %s\n", m.Size, time.Since(start).Round(time.Millisecond))
	return err
}

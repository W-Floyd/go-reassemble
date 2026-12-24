// wasm runs what of this module builds for WebAssembly: files into one in-memory store and
// out again, each rebuild compared with the original. REPORT.md says how to run it.
//
//	wasm [-from BYTES] FILE...
//	wasm                        in a browser: serves reassembleRoundTrip (web.go)
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/bootimg"
	"github.com/W-Floyd/go-reassemble/analyze/cpio"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/ext4"
	"github.com/W-Floyd/go-reassemble/analyze/gzip"
	partcloneana "github.com/W-Floyd/go-reassemble/analyze/partclone"
	"github.com/W-Floyd/go-reassemble/analyze/tar"
	"github.com/W-Floyd/go-reassemble/analyze/zimage"
	"github.com/W-Floyd/go-reassemble/analyze/zip"
	zipcryptoana "github.com/W-Floyd/go-reassemble/analyze/zipcrypto"
	"github.com/W-Floyd/go-reassemble/analyze/zlibstream"
	"github.com/W-Floyd/go-reassemble/ops/aescbc"
	"github.com/W-Floyd/go-reassemble/ops/aesctr"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
	"github.com/W-Floyd/go-reassemble/ops/partclone"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// registry is builtin's less what needs cgo: preflate, zlib, hdiffpatch, zipvfs, sqliteblob.
func registry() *reassemble.Registry {
	r := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{splice.Op{}, blockmap.Op{}, inflate.Op{}, rankflate.Op{}, aescbc.Op{}, aesctr.Op{}, zipcrypto.Op{}, partclone.Op{}} {
		must(r.RegisterOp(op))
	}
	for _, a := range []struct {
		a reassemble.Analyzer
		p int
	}{{zip.Analyzer{}, 300}, {gzip.Analyzer{}, 250}, {tar.Analyzer{}, 200}, {ext4.Analyzer{}, 150}, {partcloneana.Analyzer{}, 145}, {bootimg.Analyzer{}, 140}, {zimage.Analyzer{}, 130}, {cpio.Analyzer{}, 100}, {zlibstream.Analyzer{}, 60}, {deflate.Analyzer{}, 50}, {zipcryptoana.New(r, nil), 40}} {
		must(r.RegisterAnalyzer(a.a, a.p))
	}
	return r
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

type result struct {
	hash          reassemble.Hash
	size          int64
	ingest, build time.Duration
}

// roundTrip ingests data under name, rebuilds it, and fails unless the bytes match.
func roundTrip(a *reassemble.Archive, name string, data []byte) (result, error) {
	ctx := context.Background()
	t := time.Now()
	d, err := a.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: name})
	if err != nil {
		return result{}, fmt.Errorf("ingest: %w", err)
	}
	r := result{hash: d.ID, size: d.Size, ingest: time.Since(t)}
	if err := a.Store().SetRef(name, d.ID); err != nil {
		return r, err
	}
	t = time.Now()
	out := &comparer{want: data}
	if err := a.Build(ctx, d.ID, out); err != nil {
		return r, fmt.Errorf("build: %w", err)
	}
	if len(out.want) != 0 {
		return r, fmt.Errorf("build: %d bytes short", len(out.want))
	}
	r.build = time.Since(t)
	return r, nil
}

type comparer struct{ want []byte }

func (c *comparer) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(c.want, p) {
		return 0, fmt.Errorf("rebuilt bytes differ, %d from the end", len(c.want))
	}
	c.want = c.want[len(p):]
	return len(p), nil
}

func summary(w io.Writer, a *reassemble.Archive) error {
	st, err := a.Stats(context.Background())
	if err != nil {
		return err
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	fmt.Fprintf(w, "refs %d bytes, blobs %d bytes (%d of %d objects), Go memory %d MiB\n", st.RefBytes, st.BlobBytes, st.Blobs, st.Objects, m.Sys>>20)
	for op, s := range st.Recipes {
		fmt.Fprintf(w, "  %s: %d recipes, %d bytes\n", op, s.Recipes, s.Bytes)
	}
	return nil
}

func main() {
	from := flag.Int64("from", 1<<20, "smallest deflate stream rankflate is offered; smaller ones stay whole")
	flag.Parse()
	deflate.SetRankflateFrom(*from)
	a := reassemble.New(memstore.New(), registry())
	if flag.NArg() == 0 {
		web(a)
		return
	}
	fmt.Printf("%s/%s, %d procs\n", runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0))
	failed := false
	for _, p := range flag.Args() {
		data, err := os.ReadFile(p)
		must(err)
		r, err := roundTrip(a, filepath.Base(p), data)
		if err != nil {
			failed = true
			fmt.Printf("FAIL %s: %v\n", p, err)
			continue
		}
		fmt.Printf("ok %s: %d bytes, ingest %.2fs, rebuild %.2fs\n", filepath.Base(p), r.size, r.ingest.Seconds(), r.build.Seconds())
	}
	must(summary(os.Stdout, a))
	must(a.Close())
	if failed {
		os.Exit(1)
	}
}

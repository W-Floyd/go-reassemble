// upload is the upload loop: have FILE OUT [KEYDIR] | send FILE HAVE OUT [KEYDIR] | recv OLD BUNDLE FILE [KEYDIR]
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/aes"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/ext4"
	"github.com/W-Floyd/go-reassemble/analyze/gzip"
	"github.com/W-Floyd/go-reassemble/analyze/tar"
	"github.com/W-Floyd/go-reassemble/analyze/zip"
	"github.com/W-Floyd/go-reassemble/ops/aescbc"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
	"os"
	"runtime"
	"strings"
	"time"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func arch(keys string) *reassemble.Archive {
	r := reassemble.NewRegistry()
	for _, o := range []reassemble.Op{splice.Op{}, blockmap.Op{}, inflate.Op{}, rankflate.Op{}, aescbc.Op{}} {
		must(r.RegisterOp(o))
	}
	for _, a := range []struct {
		a reassemble.Analyzer
		p int
	}{{zip.Analyzer{}, 300}, {gzip.Analyzer{}, 250}, {tar.Analyzer{}, 200}, {ext4.Analyzer{}, 150}, {deflate.Analyzer{}, 50}} {
		must(r.RegisterAnalyzer(a.a, a.p))
	}
	if keys != "" {
		s, e := aes.LoadSecrets(keys)
		must(e)
		must(r.RegisterAnalyzer(aes.New(r, s), 45))
	}
	deflate.SetRankflateFrom(1 << 10)
	return reassemble.New(memstore.New(), r)
}
func ingest(a *reassemble.Archive, p string) reassemble.Digests {
	b, e := os.ReadFile(p)
	must(e)
	d, e := a.Ingest(context.Background(), bytes.NewReader(b), reassemble.Hint{Path: p[strings.LastIndex(p, "/")+1:]})
	must(e)
	must(a.Store().SetRef("f/"+p[strings.LastIndex(p, "/")+1:], d.ID))
	return d
}
func objs(a *reassemble.Archive) map[reassemble.Hash]bool {
	m := map[reassemble.Hash]bool{}
	must(a.Store().Blobs(func(h reassemble.Hash, _ int64) error { m[h] = true; return nil }))
	must(a.Store().AllRecipes(func(r *reassemble.Recipe) error { m[r.Target.ID] = true; return nil }))
	return m
}
func opt(i int) string {
	if len(os.Args) > i {
		return os.Args[i]
	}
	return ""
}
func main() {
	ctx := context.Background()
	t := time.Now()
	switch os.Args[1] {
	case "have":
		a := arch(opt(4))
		ingest(a, os.Args[2])
		var b bytes.Buffer
		for h := range objs(a) {
			fmt.Fprintln(&b, h)
		}
		must(os.WriteFile(os.Args[3], b.Bytes(), 0644))
	case "send":
		a := arch(opt(5))
		d := ingest(a, os.Args[2])
		dt := time.Since(t)
		hb, e := os.ReadFile(os.Args[3])
		must(e)
		held := map[string]bool{}
		for _, l := range strings.Fields(string(hb)) {
			held[l] = true
		}
		mine := objs(a)
		var have []reassemble.BundleItem
		for h := range mine {
			if held[h.String()] {
				have = append(have, reassemble.BundleItem{Name: "h/" + h.String(), ID: h})
			}
		}
		t = time.Now()
		var out bytes.Buffer
		rep, e := a.Export(ctx, &out, []reassemble.BundleItem{{Name: "up", ID: d.ID}}, reassemble.ExportOptions{Have: have, Keys: true})
		must(e)
		must(os.WriteFile(os.Args[4], out.Bytes(), 0644))
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		fmt.Printf("%s send: file %.1f MB; decomposed %.1fs, %d objects, %d held; export %.1fs -> %.2f MB (%d blobs, %d recipes, locked %d); mem %d MB; id %s\n", runtime.GOARCH, float64(d.Size)/1e6, dt.Seconds(), len(mine), len(have), time.Since(t).Seconds(), float64(out.Len())/1e6, rep.Blobs, rep.Recipes, rep.Locked, m.Sys>>20, d.ID)
	case "recv":
		a := arch(opt(5))
		ingest(a, os.Args[2])
		bb, e := os.ReadFile(os.Args[3])
		must(e)
		t = time.Now()
		b, e := reassemble.OpenBundle(bytes.NewReader(bb))
		must(e)
		_, e = a.Import(ctx, b, false)
		must(e)
		h := sha256.New()
		must(a.Build(ctx, b.Targets[0].ID, h))
		w, e := os.ReadFile(os.Args[4])
		must(e)
		ws := sha256.Sum256(w)
		fmt.Printf("%s recv: proved %s in %.1fs, sha256 equal %v\n", runtime.GOARCH, b.Targets[0].ID, time.Since(t).Seconds(), bytes.Equal(h.Sum(nil), ws[:]))
	}
}

// Package builtin registers this module's ops and analyzers.
package builtin

import (
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/cpio"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/ext4"
	"github.com/W-Floyd/go-reassemble/analyze/gzip"
	"github.com/W-Floyd/go-reassemble/analyze/tar"
	"github.com/W-Floyd/go-reassemble/analyze/zip"
	"github.com/W-Floyd/go-reassemble/ops/aescbc"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/ops/zstdpatch"
)

// Ops are every built-in op version. A released version is never removed from this list.
func Ops() []reassemble.Op {
	return []reassemble.Op{splice.Op{}, blockmap.Op{}, zstdpatch.Op{}, inflate.Op{}, preflate.Op{}, aescbc.Op{}}
}

// Registry returns a registry with every built-in op and analyzer.
func Registry() *reassemble.Registry {
	r := reassemble.NewRegistry()
	for _, op := range Ops() {
		if err := r.RegisterOp(op); err != nil {
			panic(err)
		}
	}
	r.SetDiffer(zstdpatch.Differ{})
	for _, a := range []struct {
		a reassemble.Analyzer
		p int
	}{{zip.Analyzer{}, 300}, {gzip.Analyzer{}, 250}, {tar.Analyzer{}, 200}, {ext4.Analyzer{}, 150}, {cpio.Analyzer{}, 100}, {deflate.Analyzer{}, 50}} {
		if err := r.RegisterAnalyzer(a.a, a.p); err != nil {
			panic(err)
		}
	}
	return r
}

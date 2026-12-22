// Package puretest gives tests a registry of what builds without cgo, as a caller that cannot
// use builtin makes its own.
package puretest

import (
	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/gzip"
	"github.com/W-Floyd/go-reassemble/analyze/tar"
	"github.com/W-Floyd/go-reassemble/analyze/zip"
	"github.com/W-Floyd/go-reassemble/analyze/zlibstream"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

func Registry() *reassemble.Registry {
	r := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{splice.Op{}, rankflate.Op{}} {
		if err := r.RegisterOp(op); err != nil {
			panic(err)
		}
	}
	for i, a := range []reassemble.Analyzer{deflate.Analyzer{}, zlibstream.Analyzer{}, tar.Analyzer{}, gzip.Analyzer{}, zip.Analyzer{}} {
		if err := r.RegisterAnalyzer(a, 10*(i+1)); err != nil {
			panic(err)
		}
	}
	return r
}

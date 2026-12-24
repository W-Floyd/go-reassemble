//go:build !cgo

package gzip_test

import (
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/internal/puretest"
)

func init() { deflate.SetRankflateFrom(1) } // the tests' streams are small

var registry = puretest.Registry

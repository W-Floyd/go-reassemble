//go:build !js

package main

import (
	"flag"
	"os"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func web(*reassemble.Archive) {
	flag.Usage()
	os.Exit(2)
}

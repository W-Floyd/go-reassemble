// survey measures what a browser could be lent: seconds of one core for each MB that must be sent.
//
//	survey chunks BASE TARGET OUT   pack's deltas, and their inputs for node.mjs (native only)
//	survey xz FILE.xz               the search for an .xz file's encoder, and the check of what it found
//	survey zip                      the search for a zip member's password
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	golzma "github.com/W-Floyd/go-lzma/lzma"
	goxz "github.com/W-Floyd/go-lzma/xz"

	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
)

func mb(n int) float64 { return float64(n) / 1e6 }

func main() {
	err := fmt.Errorf("usage: survey chunks BASE TARGET OUT | xz FILE | zip")
	switch a := os.Args[1:]; {
	case len(a) == 4 && a[0] == "chunks":
		err = chunks(a[1], a[2], a[3])
	case len(a) == 2 && a[0] == "xz":
		err = xz(a[1])
	case len(a) == 1 && a[0] == "zip":
		zip()
		err = nil
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func xz(name string) error {
	file, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	start := time.Now()
	r, plain, err := goxz.Search{Search: golzma.Search{Workers: 1}, Limit: 512 << 20}.Find(context.Background(), file)
	if err != nil {
		return err
	}
	find := time.Since(start)
	start = time.Now()
	if _, err := r.Compress(context.Background(), nil, plain); err != nil {
		return err
	}
	check := time.Since(start)
	fmt.Printf("xz: %.1f MB of %.1f: find %.2f s, %.3f s a MB; check %.2f s\n", mb(len(file)), mb(len(plain)), find.Seconds(), find.Seconds()/mb(len(file)), check.Seconds())
	return nil
}

func zip() {
	const n = 20_000_000
	enc := []byte("twelve bytes")
	pw := []byte("00000000")
	left := 0
	start := time.Now()
	for i := range n {
		for j, v := 7, i; j >= 0; j, v = j-1, v/10 {
			pw[j] = '0' + byte(v%10)
		}
		k := zipcrypto.NewKeys(pw)
		hdr := [zipcrypto.HeaderLen]byte(enc)
		k.Decrypt(hdr[:])
		if hdr[zipcrypto.HeaderLen-1] == 7 {
			left++
		}
	}
	d := time.Since(start)
	fmt.Printf("zip: %.1f M passwords a second of 8 digits (1 in %d left): all 10^10 of 10 digits take %.0f core seconds\n", n/d.Seconds()/1e6, n/left, 1e10/(n/d.Seconds()))
}

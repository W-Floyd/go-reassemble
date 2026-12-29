//go:build !js

// unpack, built natively, writes the parcel a server would send: unpack STORE NAME OUT
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

func must[T any](v T, err error) T {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return v
}

func main() {
	st := must(fsstore.Open(os.Args[1]))
	a := reassemble.New(st, builtin.Registry())
	defer a.Close()
	h := must(st.Ref(os.Args[2]))
	t := time.Now()
	p := must(a.Parcel(context.Background(), h))
	defer p.Close()
	plan := time.Since(t)
	f := must(os.Create(os.Args[3]))
	t = time.Now()
	must(p.WriteTo(f))
	must(0, f.Close())
	fmt.Printf("%s: %d bytes, parcel %d; %d recipes, %d blobs (%d files); planned in %v, written in %v\n", os.Args[2], p.Head.Target.Size, p.Size,
		len(p.Head.Recipes), len(p.Head.Blobs), p.Files, plan.Round(time.Millisecond), time.Since(t).Round(time.Millisecond))
}

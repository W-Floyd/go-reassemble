// rfprobe runs go-rankflate over a raw deflate stream and prints its side information.
//
//	go run ./spike/rfprobe STREAM.deflate
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"time"

	rf "github.com/W-Floyd/go-rankflate"
)

func main() {
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var plain, side bytes.Buffer
	t := time.Now()
	r, err := rf.AnalyzeStream(context.Background(), bytes.NewReader(b), int64(len(b)), &plain, &side, &rf.Options{Verify: true})
	if err != nil {
		fmt.Println("rankflate:", err)
		return
	}
	fmt.Printf("stream %d -> text %d + side %d (%.2f%% of stream), %d chunks, %d adapted, model %v, K %d, %v\n",
		len(b), plain.Len(), side.Len(), 100*float64(side.Len())/float64(len(b)), len(r.Index.Chunks), r.Adapted, r.Params.Model, r.Params.K, time.Since(t).Round(time.Millisecond))
}

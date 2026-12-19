// pairdiff prints the hdiffpatch patch size of NEW against OLD, for measuring pairs of versions.
//
//	go run ./spike/pairdiff OLD NEW
package main

import (
	"fmt"
	"os"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

func main() {
	old, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	nw, err := os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}
	p, err := hdiffpatch.Diff(old, nw, 4)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(p))
}

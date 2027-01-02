// server is cmd/reassemble whose mount's pages can lend their browsers' cores to pack.
//
//	FARM_DIR=OUT FARM_LOCAL=CORES server --store STORE -j JOBS mount --http 127.0.0.1:8080 DIR
//
// OUT is what build.sh made, CORES how many diff here (all, if not given), JOBS that and the slots lent.
package main

import (
	"fmt"
	"os"
	"strconv"

	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/cli"
	_ "github.com/W-Floyd/go-reassemble/mimalloc"
	"github.com/W-Floyd/go-reassemble/spike/wasm/farm"
)

func main() {
	dir := os.Getenv("FARM_DIR")
	if dir == "" {
		fmt.Fprintln(os.Stderr, "FARM_DIR: want what spike/wasm/farm/build.sh made")
		os.Exit(2)
	}
	local, _ := strconv.Atoi(os.Getenv("FARM_LOCAL"))
	r := builtin.Registry()
	r.SetDiffer(farm.New(dir, local))
	cli.Main(r)
}

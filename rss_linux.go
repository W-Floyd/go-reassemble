package reassemble

import (
	"bytes"
	"os"
	"strconv"
)

// currentRSS is the process's resident memory now, in bytes: what peakRSS hides once memory
// goes back to the OS.
func currentRSS() int64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := bytes.Fields(b)
	if len(f) < 2 {
		return 0
	}
	pages, err := strconv.ParseInt(string(f[1]), 10, 64)
	if err != nil {
		return 0
	}
	return pages * int64(os.Getpagesize())
}

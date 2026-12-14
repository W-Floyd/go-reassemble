//go:build unix

package reassemble

import (
	"runtime"
	"syscall"
)

// peakRSS is the process's peak resident memory in bytes: Maxrss is bytes on macOS, KiB
// elsewhere.
func peakRSS() int64 {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	if runtime.GOOS == "darwin" {
		return int64(ru.Maxrss)
	}
	return int64(ru.Maxrss) << 10
}

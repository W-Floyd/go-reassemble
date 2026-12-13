//go:build unix

package reassemble

import (
	"syscall"
	"time"
)

// processCPU is the CPU time the process has used, its threads outside Go's included.
func processCPU() (time.Duration, bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, false
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), true
}

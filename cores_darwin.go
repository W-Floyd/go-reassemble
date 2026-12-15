package reassemble

import "golang.org/x/sys/unix"

// physicalCores is the number of physical cores, or 0 if unknown.
func physicalCores() int {
	n, err := unix.SysctlUint32("hw.physicalcpu")
	if err != nil {
		return 0
	}
	return int(n)
}

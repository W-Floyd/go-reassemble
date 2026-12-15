//go:build !linux && !darwin

package reassemble

// physicalCores is not known here.
func physicalCores() int { return 0 }

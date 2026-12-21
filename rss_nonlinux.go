//go:build !linux

package reassemble

func currentRSS() int64 { return 0 }

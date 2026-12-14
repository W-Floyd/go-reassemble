//go:build !unix

package reassemble

func peakRSS() int64 { return 0 }

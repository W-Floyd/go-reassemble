//go:build linux || darwin

package mount

import (
	"fmt"
	"strconv"
)

// sizeText is n as the page shows sizes, and exactly: "11.3 GB (11,267,472,330 bytes)".
func sizeText(n int64) string {
	exact := thousands(n) + " bytes"
	if n < 1000 {
		return exact
	}
	f, i := float64(n), -1
	for f >= 1000 && i < 3 {
		f /= 1000
		i++
	}
	return fmt.Sprintf("%.1f %s (%s)", f, [...]string{"KB", "MB", "GB", "TB"}[i], exact)
}

func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

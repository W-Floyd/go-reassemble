//go:build linux || darwin

package mount

import "testing"

func TestSizeText(t *testing.T) {
	for n, want := range map[int64]string{
		0:                "0 bytes",
		999:              "999 bytes",
		1000:             "1.0 KB (1,000 bytes)",
		401702783:        "401.7 MB (401,702,783 bytes)",
		11267472330:      "11.3 GB (11,267,472,330 bytes)",
		4000000000000000: "4000.0 TB (4,000,000,000,000,000 bytes)",
	} {
		if got := sizeText(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

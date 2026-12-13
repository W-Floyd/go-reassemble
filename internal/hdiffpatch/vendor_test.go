package hdiffpatch

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"testing"
)

// TestVendorSum keeps vendorSum the hash of HDiffPatch/ and libsais/. The up_*.c(pp) files
// include them, and Go's build cache does not hash what they include: an edit to them
// rebuilt nothing until vendorSum, a Go file's content, changed with it.
func TestVendorSum(t *testing.T) {
	h := sha256.New()
	for _, dir := range []string{"HDiffPatch", "libsais"} {
		err := fs.WalkDir(os.DirFS("."), dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path)
			h.Write([]byte(path + "\x00"))
			h.Write(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != vendorSum {
		t.Errorf("vendorSum is %s; set it to %s in vendorsum.go", vendorSum, got)
	}
}

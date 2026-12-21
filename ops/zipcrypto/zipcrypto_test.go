package zipcrypto

import (
	"bytes"
	"fmt"
	"testing"
)

// TestDecryptEach: each key's output and final state are Decrypt's, for groups of eight and
// the keys left over.
func TestDecryptEach(t *testing.T) {
	src := make([]byte, 1000)
	for i := range src {
		src[i] = byte(i * 7)
	}
	for _, n := range []int{1, 8, 11} {
		keys := make([]Keys, n)
		want := make([]Keys, n)
		dst := make([][]byte, n)
		for i := range keys {
			keys[i] = NewKeys([]byte(fmt.Sprint(i)))
			want[i] = keys[i]
			dst[i] = make([]byte, len(src))
		}
		DecryptEach(keys, src, dst)
		for i := range keys {
			b := bytes.Clone(src)
			want[i].Decrypt(b)
			if !bytes.Equal(dst[i], b) || keys[i] != want[i] {
				t.Errorf("%d keys: key %d differs from Decrypt", n, i)
			}
		}
	}
}

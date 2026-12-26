package efd

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// TestTable: the wants are tables as packages hold them.
func TestTable(t *testing.T) {
	for _, tt := range []struct {
		size int64
		want string
	}{
		{0x24a40, "00000000 404a0200 0000 00000000"},
		{32 << 20, "00000000 00000001 00000000 00000001 0000 0100 00000000"},
		{23853568, "00000000 00000001 00000000 00fa6b00 0000 0100 00000000"},
		{48 << 20, "00000000 00000001 00000000 00000001 00000000 00000001 0000 0100 0200 00000000"},
	} {
		want, err := hex.DecodeString(strings.ReplaceAll(tt.want, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		if got := table(tt.size); !bytes.Equal(got, want) || len(got) != tableLen(tt.size) {
			t.Errorf("%d: % x, want % x", tt.size, got, want)
		}
		for name, after := range map[string][]byte{"zeros": make([]byte, 100), "text": []byte(strings.Repeat("image", 20)), "nothing": nil, "ones": bytes.Repeat([]byte{0xff}, 100)} {
			if got, err := parseTable(append(bytes.Clone(want), after...)); err != nil || got != tt.size {
				t.Errorf("%d, then %s: read as %d (%v)", tt.size, name, got, err)
			}
		}
		for i := range want {
			bad := append(bytes.Clone(want), make([]byte, 100)...)
			bad[i] ^= 0x80
			if got, err := parseTable(bad); err == nil && got == tt.size {
				t.Errorf("%d: byte %d wrong, still read", tt.size, i)
			}
		}
	}
}

// TestSections finds headers across the edges of what is read at once.
func TestSections(t *testing.T) {
	const edge = headerLen + 4<<20
	for _, at := range []int64{headerLen, edge - 12, edge - 11, edge - 1, edge, edge + 5, 9<<20 - 12} {
		b := make([]byte, 9<<20)
		copy(b[at:], sectionMagic)
		got, err := sections(bytes.NewReader(b), int64(len(b)), func() error { return nil })
		if err != nil || len(got) != 1 || got[0] != at {
			t.Errorf("one at %d: found at %d (%v)", at, got, err)
		}
	}
}

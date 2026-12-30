package builtin

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/ext4"
)

func TestExt4Sniff(t *testing.T) {
	if mke2fs() == "" {
		t.Skip("no mke2fs")
	}
	const logBS, magic, rev = 1024 + 0x18, 1024 + 0x38, 1024 + 0x4C
	img := makeExt4(t, []file{{"a", []byte("a")}}, "4M", "-t", "ext4", "-b", "4096")
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second))) // its times are in seconds
	if again := makeExt4(t, []file{{"a", []byte("a")}}, "4M", "-t", "ext4", "-b", "4096"); !bytes.Equal(img, again) {
		t.Error("makeExt4 makes another image each time")
	}
	with := func(at int, v uint32) []byte {
		b := append([]byte{}, img...)
		binary.LittleEndian.PutUint32(b[at:], v)
		return b
	}
	noise := make([]byte, 4096)
	rnd := rand.New(rand.NewPCG(1, 2))
	for i := range noise {
		noise[i] = byte(rnd.Uint32())
	}
	binary.LittleEndian.PutUint16(noise[magic:], 0xEF53)
	tests := []struct {
		name string
		head []byte
		kind string
		want bool
	}{
		{"an image", img, "", true},
		{"revision 0", with(rev, 0), "", true},
		{"revision 2", with(rev, 2), "", false},
		{"64 KiB blocks", with(logBS, 6), "", true},
		{"128 KiB blocks", with(logBS, 7), "", false},
		{"a head just long enough", img[:rev+4], "", true},
		{"a head ending in the revision", img[:rev+3], "", false},
		{"a head ending before the revision", img[:rev], "", false},
		{"noise with the magic", noise, "", false},
		{"an image's metadata", img, ext4.KindMetadata, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (ext4.Analyzer{}).Sniff(tt.head, int64(len(img)), reassemble.Hint{Kind: tt.kind}); got != tt.want {
				t.Errorf("Sniff: %v, want %v", got, tt.want)
			}
		})
	}
}

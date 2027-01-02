package zstd

import (
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func TestSniff(t *testing.T) {
	const frame, skip = "\x28\xb5\x2f\xfd\x24\x00\x01\x00", "\x50\x2a\x4d\x18"
	for _, c := range []struct {
		name string
		head string
		want bool
	}{
		{"a frame", frame, true},
		{"after a skippable one", skip + "\x04\x00\x00\x00abcd" + frame, true},
		{"after two", skip + "\x00\x00\x00\x00\x5f\x2a\x4d\x18\x01\x00\x00\x00a" + frame, true},
		{"LZ4 after a skippable one", skip + "\x00\x00\x00\x00\x04\x22\x4d\x18\x64\x40\xa7\x00", false},
		{"only skippable", skip + "\x04\x00\x00\x00abcd", false},
		{"one that goes on", skip + "\xff\xff\xff\xff" + frame, false},
		{"a dictionary", "\x37\xa4\x30\xec\x00\x00\x00\x00", false},
		{"short", frame[:7], false},
		{"nothing", "", false},
		{"text", strings.Repeat("zstd", 9), false},
	} {
		if got := (Analyzer{}).Sniff([]byte(c.head), 1<<20, reassemble.Hint{}); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

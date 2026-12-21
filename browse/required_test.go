package browse

import (
	"regexp"
	"testing"
)

// TestRequired finds the longest text every match of a pattern holds: the search's lookup.
func TestRequired(t *testing.T) {
	for _, tt := range []struct{ re, want string }{
		{`file\.txt$`, "file.txt"},
		{`^dir/f.le`, "dir/f"},
		{`(?i)vr\.img`, "vr.img"},
		{`ab(cdef)+g`, "cdef"},
		{`ab(cd|ef)gh`, "ab"},
		{`x*yz?`, "y"},
		{`a{2,3}bbbb`, "bbbb"},
		{`(abc){0,2}`, ""},
		{`.*`, ""},
	} {
		if got := required(regexp.MustCompile(tt.re)); got != tt.want {
			t.Errorf("required(%q) = %q, want %q", tt.re, got, tt.want)
		}
	}
}

package cli

import (
	"runtime/debug"
	"strings"
)

// stamped is the version a release build names itself by, set by scripts/dist.sh with
// -ldflags -X (git describe, or $VERSION where there is no .git, as in the Dockerfile).
var stamped string

// library is the go-reassemble version a consumer's binary was built with, set as stamped is by
// a build from a checkout, which go.mod names no version of.
var library string

const modulePath = "github.com/W-Floyd/go-reassemble"

// version names this build: stamped if set; else the module version go install recorded;
// else the commit it was built from (+dirty with uncommitted changes) and that commit's
// time. The Go version follows, and in a consumer's binary, go-reassemble's.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return orUnknown(stamped)
	}
	v := stamped
	if v == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		v = bi.Main.Version
	}
	if v == "" {
		var rev, at string
		dirty := false
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.time":
				at = s.Value
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
		if rev != "" {
			v = rev[:min(12, len(rev))]
			if dirty {
				v += "+dirty"
			}
			if at != "" {
				v += " " + at
			}
		}
	}
	with := strings.TrimPrefix(bi.GoVersion, "go")
	if bi.Main.Path != modulePath {
		lib := library
		for _, d := range bi.Deps {
			if d.Path == modulePath && d.Replace == nil && lib == "" {
				lib = d.Version
			}
		}
		with += "; go-reassemble " + orUnknown(lib)
	}
	return orUnknown(v) + " (" + with + ")"
}

func orUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

// Package sqliteuri names database files to SQLite.
package sqliteuri

import "strings"

var escape = strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23")

// File is path as a URI, parameters to follow: unescaped, a path with "#" or "?" is cut
// there, and opens another file.
func File(path string) string { return "file:" + escape.Replace(path) }

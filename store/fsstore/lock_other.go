//go:build !unix

package fsstore

import "os"

func lockFile(*os.File) error { return nil }

// tryLock cannot tell here, so every file counts as held and none is removed.
func tryLock(*os.File) (bool, error) { return true, nil }

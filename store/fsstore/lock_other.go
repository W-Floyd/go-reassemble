//go:build !unix

package fsstore

import "os"

// locksTell is whether a lock not held says that its process is dead.
const locksTell = false

func lockFile(*os.File) error { return nil }
func waitLock(*os.File) error { return nil }

// tryLock cannot tell here, so every file counts as held and none is removed.
func tryLock(*os.File) (bool, error) { return true, nil }

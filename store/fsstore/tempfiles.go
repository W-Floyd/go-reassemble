package fsstore

import (
	"os"
	"path/filepath"
	"time"
)

// staleAfter is how long a temporary file must have gone unwritten before an open may take
// it for an orphan: one is created before its lock is taken.
const staleAfter = time.Minute

// createTemp creates a temporary file in dir, locked while this process holds it open, so
// a later open can tell an orphan, whose process died, from one still in use.
func createTemp(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}

// removeOrphans removes the temporary files in dir that no process holds: those of a
// process killed mid-write, which would otherwise stay for good.
func removeOrphans(dir string) error {
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		p := filepath.Join(dir, e.Name())
		if fi, err := e.Info(); err != nil || !fi.Mode().IsRegular() || time.Since(fi.ModTime()) < staleAfter {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		if held, err := tryLock(f); err == nil && !held {
			os.Remove(p)
		}
		f.Close()
	}
	return nil
}

package fsstore

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/killpoint"
)

// staleAfter is how long a temporary file directly in tmp/ must have gone unwritten before it
// is taken for an orphan. Versions before scratchDir put them there, each locked by itself:
// not yet once created, nor any more once closed to be renamed into place.
const staleAfter = time.Minute

const (
	scratchPrefix = "run-"
	scratchLock   = ".lock"
	gateName      = "tmp.lock"
)

// scratchDir is where one open of a store has its temporary files: tmp/run-N, whose lock, on
// tmp/run-N.lock, it holds until closed or dead. One lock covers every file there, whatever
// state it is in, and one check a dead process's all.
type scratchDir struct {
	path string
	lock *os.File // nil: path is tmp itself, as locks cannot tell
}

// gate locks the store's gateName, under which scratch directories are made and removed: so
// one not locked is not one about to be. It is beside tmp, where versions before this would
// remove it.
func gate(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, gateName), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if err := waitLock(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// openScratch removes what dead processes left in the store dir's tmp, and makes a scratchDir.
func openScratch(dir string) (*scratchDir, error) {
	tmp := filepath.Join(dir, "tmp")
	if !locksTell {
		return &scratchDir{path: tmp}, nil
	}
	g, err := gate(dir)
	if err != nil { // a filesystem without locks
		return &scratchDir{path: tmp}, removeOrphans(tmp, false)
	}
	defer g.Close()
	if err := removeOrphans(tmp, true); err != nil {
		return nil, err
	}
	lock, err := createTemp(tmp, scratchPrefix+"*"+scratchLock)
	if err != nil {
		return nil, err
	}
	killpoint.Here()
	d := &scratchDir{path: strings.TrimSuffix(lock.Name(), scratchLock), lock: lock}
	if err := os.Mkdir(d.path, 0o755); err != nil {
		return nil, errors.Join(err, d.close())
	}
	return d, nil
}

// left keeps locks from being closed as garbage.
var (
	leftMu sync.Mutex
	left   []*os.File
)

// close removes d. If files are left in it, this process may yet use them, and its lock is held
// until it ends.
func (d *scratchDir) close() error {
	if d.lock == nil {
		return nil
	}
	if err := os.Remove(d.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		if es, rerr := os.ReadDir(d.path); rerr == nil && len(es) > 0 {
			leftMu.Lock()
			defer leftMu.Unlock()
			left = append(left, d.lock)
			return nil
		}
		return errors.Join(err, d.lock.Close())
	}
	err := os.Remove(d.lock.Name())
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return errors.Join(err, d.lock.Close())
}

// RemoveOrphans removes the temporary files of processes that have died, however lately: as
// opening the store does, for one that has been open since.
func (s *Store) RemoveOrphans() error {
	if s.db.ro || s.scratch.lock == nil {
		return nil
	}
	g, err := gate(s.dir)
	if err != nil {
		return err
	}
	defer g.Close()
	return removeOrphans(filepath.Join(s.dir, "tmp"), true)
}

// createTemp creates a temporary file in dir, locked while this process holds it open.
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

// removeOrphans removes from tmp the files that no process holds: those of a process killed
// mid-write, which would otherwise stay for good. Scratch directories only if gated, the gate
// being held.
func removeOrphans(tmp string, gated bool) error {
	es, err := os.ReadDir(tmp)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, e := range es {
		p := filepath.Join(tmp, e.Name())
		if strings.HasPrefix(e.Name(), scratchPrefix) {
			if p = strings.TrimSuffix(p, scratchLock); gated && !seen[p] {
				seen[p] = true
				removeDead(p)
			}
			continue
		}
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

// removeDead removes the scratch directory p unless its lock is held, or cannot be tried. One
// without a lock file is dead: the lock is made first, and removed last. The gate is held.
func removeDead(p string) {
	f, err := os.Open(p + scratchLock)
	if err == nil {
		defer f.Close()
		if held, err := tryLock(f); err != nil || held {
			return
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if os.RemoveAll(p) == nil {
		killpoint.Here()
		os.Remove(p + scratchLock)
	}
}

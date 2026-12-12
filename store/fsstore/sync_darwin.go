package fsstore

import (
	"os"
	"syscall"
)

// syncer fsyncs each path, and F_FULLFSYNCs one per device at the end: fcntl(2) promises
// that persists what was fsync'd on the device before it. File.Sync is F_FULLFSYNC, which
// costs ~4 ms on a file just renamed into place, and ingesting 200 blobs spent 1.4 s, all
// serial after the work, syncing them one by one.
type syncer struct{ devs map[int32]string }

func (s *syncer) sync(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = syscall.Fsync(int(fd)) }); err != nil {
		return err
	}
	if serr != nil {
		return &os.PathError{Op: "fsync", Path: p, Err: serr}
	}
	if s.devs == nil {
		s.devs = map[int32]string{}
	}
	s.devs[fi.Sys().(*syscall.Stat_t).Dev] = p
	return nil
}

func (s *syncer) flush() error {
	for _, p := range s.devs {
		if err := syncPath(p); err != nil {
			return err
		}
	}
	return nil
}

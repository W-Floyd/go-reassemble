//go:build linux || darwin

package fsstore

import "golang.org/x/sys/unix"

// diskSpace is what the volume dir is on has left for this user, and in all.
func diskSpace(dir string) (free, total int64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), int64(st.Blocks) * int64(st.Bsize), nil
}

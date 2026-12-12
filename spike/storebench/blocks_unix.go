package main

import (
	"io/fs"
	"syscall"
)

// diskBlocks is the space a file occupies, which for small files is far more than its length.
func diskBlocks(fi fs.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return fi.Size()
}

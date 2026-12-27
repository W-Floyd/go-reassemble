//go:build !linux && !darwin

package fsstore

import "errors"

func diskSpace(string) (free, total int64, err error) {
	return 0, 0, errors.New("fsstore: free disk space is not known here")
}

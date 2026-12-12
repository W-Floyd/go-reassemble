//go:build !darwin

package fsstore

type syncer struct{}

func (syncer) sync(p string) error { return syncPath(p) }
func (syncer) flush() error        { return nil }

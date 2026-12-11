package fsstore

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// The index lives in index.db: one file, not one per entry, since a file per entry costs a
// filesystem block each (546 KB of entries took 25 MB on APFS as files). Buckets:
//
//	md5, sha1  digest bytes -> the SHA-256s of objects with it, 32 bytes each
//	path       path key     -> the objects found under it, 32 bytes each, oldest first
//
// It is derived data: every entry comes from a blob, a recipe or an ingest's paths.
var (
	bucketMD5  = []byte("md5")
	bucketSHA1 = []byte("sha1")
	bucketPath = []byte("path")
)

func openIndex(dir string) (*bolt.DB, error) {
	// The lock is per process: a second store open on the same directory waits, then fails.
	db, err := bolt.Open(filepath.Join(dir, "index.db"), 0o644, &bolt.Options{Timeout: 10 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("fsstore: index: %w", err)
	}
	// Ingest writes thousands of tiny entries, and an fsync each took ingest from 19 s to
	// 94 s. Writes still reach the OS at once, so a crashed process loses nothing; only a
	// power loss can damage the file, whose contents are all derived. Close syncs.
	db.NoSync = true
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketMD5, bucketSHA1, bucketPath} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// appendHash adds h to the list under key, unless it is there; it reports whether it was.
func appendHash(b *bolt.Bucket, key []byte, h reassemble.Hash) error {
	v := b.Get(key)
	for i := 0; i+32 <= len(v); i += 32 {
		if bytes.Equal(v[i:i+32], h[:]) {
			return nil
		}
	}
	return b.Put(key, append(bytes.Clone(v), h[:]...))
}

func hashes(v []byte) []reassemble.Hash {
	out := make([]reassemble.Hash, len(v)/32)
	for i := range out {
		copy(out[i][:], v[32*i:])
	}
	return out
}

// index records d's MD5 and SHA-1. It runs before the object becomes visible, so an object
// can always be found by every digest; a crash in between leaves a harmless dangling entry.
func (s *Store) index(d reassemble.Digests) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := appendHash(tx.Bucket(bucketMD5), d.MD5[:], d.SHA256); err != nil {
			return err
		}
		return appendHash(tx.Bucket(bucketSHA1), d.SHA1[:], d.SHA256)
	})
}

func (s *Store) lookupIndex(d reassemble.Digest) ([]reassemble.Hash, error) {
	key, err := hex.DecodeString(d.Hex)
	if err != nil {
		return nil, err
	}
	bucket := bucketMD5
	if d.Kind == reassemble.KindSHA1 {
		bucket = bucketSHA1
	}
	var out []reassemble.Hash
	err = s.db.View(func(tx *bolt.Tx) error {
		out = hashes(tx.Bucket(bucket).Get(key))
		return nil
	})
	return out, err
}

func (s *Store) AddPath(key string, h reassemble.Hash) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return appendHash(tx.Bucket(bucketPath), []byte(key), h)
	})
}

func (s *Store) Paths(key string) ([]reassemble.Hash, error) {
	var out []reassemble.Hash
	err := s.db.View(func(tx *bolt.Tx) error {
		out = hashes(tx.Bucket(bucketPath).Get([]byte(key)))
		return nil
	})
	return out, err
}

// PathGroups reads every group first, since fn may write to the index and a write
// transaction cannot start while this goroutine holds a read one.
func (s *Store) PathGroups(fn func([]reassemble.Hash) error) error {
	var groups [][]reassemble.Hash
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketPath).ForEach(func(_, v []byte) error {
			groups = append(groups, hashes(v))
			return nil
		})
	})
	if err != nil {
		return err
	}
	for _, g := range groups {
		if err := fn(g); err != nil {
			return err
		}
	}
	return nil
}

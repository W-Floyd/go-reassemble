// Package fsstore is a reassemble.Store in a directory:
//
//	reassemble.json                        {"format":1,"hash":"sha256"}
//	blobs/9f/9f2c…                         raw bytes
//	recipes/9f/9f2c…/<recipe-id>.json.zst  one file per recipe for that target
//	refs/<name>                            "sha256:9f2c…"
//	index/md5/7e/7e1a…                     sha256 of each object with that MD5, one per line
//	index/sha1/c3/c3d0…                    the same for SHA-1
//	tmp/                                   files on their way in
//
// Writes go to tmp/ and are renamed into place, so concurrent writers are safe and writing
// the same content twice is harmless.
package fsstore

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// Format is the store layout version this package writes. Like an op version it is frozen:
// readers support every format ever written.
const Format = 1

type manifest struct {
	Format int    `json:"format"`
	Hash   string `json:"hash"`
}

type Store struct{ dir string }

// Init creates a store in dir, which may exist but must not hold another store's layout.
func Init(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "reassemble.json")
	if _, err := os.Stat(p); err == nil {
		return Open(dir)
	}
	for _, d := range []string{"blobs", "recipes", "refs", "index/md5", "index/sha1", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return nil, err
		}
	}
	b, _ := json.Marshal(manifest{Format, "sha256"})
	if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	return &Store{dir}, nil
}

// Open opens an existing store.
func Open(dir string) (*Store, error) {
	b, err := os.ReadFile(filepath.Join(dir, "reassemble.json"))
	if err != nil {
		return nil, fmt.Errorf("fsstore: %s is not a store: %w", dir, err)
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("fsstore: %s: %w", dir, err)
	}
	if m.Format < 1 || m.Format > Format || m.Hash != "sha256" {
		return nil, fmt.Errorf("fsstore: %s: format %d (%s) is not supported", dir, m.Format, m.Hash)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tmp"), 0o755); err != nil {
		return nil, err
	}
	return &Store{dir}, nil
}

func (s *Store) Dir() string     { return s.dir }
func (s *Store) TempDir() string { return filepath.Join(s.dir, "tmp") }

func shard(root, hex string) string { return filepath.Join(root, hex[:2], hex) }

func (s *Store) blobPath(h reassemble.Hash) string {
	return shard(filepath.Join(s.dir, "blobs"), h.String())
}

func (s *Store) BlobSize(h reassemble.Hash) (int64, error) {
	fi, err := os.Stat(s.blobPath(h))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, reassemble.ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

type blob struct {
	*os.File
	size int64
}

func (b blob) Size() int64 { return b.size }

func (s *Store) OpenBlob(h reassemble.Hash) (reassemble.Blob, error) {
	f, err := os.Open(s.blobPath(h))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: blob %s", reassemble.ErrNotFound, h)
	}
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return blob{f, fi.Size()}, nil
}

type tempFile struct{ *os.File }

func (f tempFile) Discard() error {
	f.Close()
	if err := os.Remove(f.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) CreateTemp() (reassemble.TempFile, error) {
	f, err := os.CreateTemp(s.TempDir(), "temp-*")
	if err != nil {
		return nil, err
	}
	return tempFile{f}, nil
}

func (s *Store) AdoptBlob(tf reassemble.TempFile, d reassemble.Digests) error {
	f, ok := tf.(tempFile)
	if !ok {
		return fmt.Errorf("fsstore: %T is not this store's temporary file", tf)
	}
	defer f.Discard()
	path := f.Name()
	if err := f.Close(); err != nil {
		return err
	}
	dst := s.blobPath(d.SHA256)
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o444); err != nil {
		return err
	}
	if err := s.index(d); err != nil {
		return err
	}
	return os.Rename(path, dst)
}

// index records d's MD5 and SHA-1. It runs before the object becomes visible, so an object
// can always be found by every digest; a crash in between leaves a harmless dangling line.
func (s *Store) index(d reassemble.Digests) error {
	for _, e := range []struct{ kind, hex string }{{"md5", d.MD5.String()}, {"sha1", d.SHA1.String()}} {
		p := shard(filepath.Join(s.dir, "index", e.kind), e.hex)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
		if err != nil {
			return err
		}
		_, err = f.WriteString(d.SHA256.String() + "\n") // one short append: atomic on local filesystems
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) recipeDir(h reassemble.Hash) string {
	return shard(filepath.Join(s.dir, "recipes"), h.String())
}

var (
	zenc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBetterCompression), zstd.WithEncoderConcurrency(1))
	zdec, _ = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
)

func (s *Store) Recipes(h reassemble.Hash) ([]*reassemble.Recipe, error) {
	dir := s.recipeDir(h)
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*reassemble.Recipe
	for _, e := range ents { // ReadDir sorts by name, which is the recipe ID
		if !strings.HasSuffix(e.Name(), ".json.zst") {
			continue
		}
		z, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		b, err := zdec.DecodeAll(z, nil)
		if err != nil {
			return nil, fmt.Errorf("fsstore: recipe %s: %w", e.Name(), err)
		}
		r, err := reassemble.DecodeRecipe(b)
		if err != nil {
			return nil, fmt.Errorf("fsstore: recipe %s: %w", e.Name(), err)
		}
		if r.Target.SHA256 != h {
			return nil, fmt.Errorf("fsstore: recipe %s builds %s, not %s", e.Name(), r.Target.SHA256, h)
		}
		// The name is the ID it was written under; a mismatch means the canonical encoding,
		// which is as frozen as any op, has changed.
		if id, err := r.ID(); err != nil || id.String()+".json.zst" != e.Name() {
			return nil, fmt.Errorf("fsstore: recipe %s now has ID %s (%v)", e.Name(), id, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) PutRecipe(r *reassemble.Recipe) (reassemble.Hash, error) {
	id, err := r.ID()
	if err != nil {
		return id, err
	}
	b, err := r.Encode()
	if err != nil {
		return id, err
	}
	dir := s.recipeDir(r.Target.SHA256)
	dst := filepath.Join(dir, id.String()+".json.zst")
	if _, err := os.Stat(dst); err == nil {
		return id, nil // the first one stored keeps its meta
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return id, err
	}
	if err := s.index(r.Target.Digests()); err != nil {
		return id, err
	}
	return id, s.writeAtomic(dst, zenc.EncodeAll(b, nil))
}

func (s *Store) writeAtomic(dst string, b []byte) error {
	f, err := os.CreateTemp(s.TempDir(), "write-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), dst)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

func (s *Store) Lookup(d reassemble.Digest) ([]reassemble.Hash, error) {
	if d.Kind == reassemble.KindSHA256 {
		h, err := reassemble.ParseHash(d.Hex)
		if err != nil {
			return nil, err
		}
		if _, err := s.BlobSize(h); err == nil {
			return []reassemble.Hash{h}, nil
		}
		if ents, _ := os.ReadDir(s.recipeDir(h)); len(ents) > 0 {
			return []reassemble.Hash{h}, nil
		}
		return nil, nil
	}
	b, err := os.ReadFile(shard(filepath.Join(s.dir, "index", string(d.Kind)), d.Hex))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []reassemble.Hash
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		h, err := reassemble.ParseHash(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("fsstore: index %s: %w", d, err)
		}
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out, nil
}

var refName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]*(/[A-Za-z0-9_][A-Za-z0-9._+-]*)*$`)

func (s *Store) refPath(name string) (string, error) {
	if !refName.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("fsstore: bad ref name %q", name)
	}
	return filepath.Join(s.dir, "refs", filepath.FromSlash(name)), nil
}

func (s *Store) SetRef(name string, h reassemble.Hash) error {
	p, err := s.refPath(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return s.writeAtomic(p, []byte("sha256:"+h.String()+"\n"))
}

func (s *Store) Ref(name string) (reassemble.Hash, error) {
	p, err := s.refPath(name)
	if err != nil {
		return reassemble.Hash{}, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return reassemble.Hash{}, fmt.Errorf("%w: ref %s", reassemble.ErrNotFound, name)
	}
	if err != nil {
		return reassemble.Hash{}, err
	}
	hex, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "sha256:")
	if !ok {
		return reassemble.Hash{}, fmt.Errorf("fsstore: ref %s: bad content", name)
	}
	return reassemble.ParseHash(hex)
}

func (s *Store) Refs() (map[string]reassemble.Hash, error) {
	root := filepath.Join(s.dir, "refs")
	out := map[string]reassemble.Hash{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		h, err := s.Ref(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = h
		return nil
	})
	return out, err
}

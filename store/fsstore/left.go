package fsstore

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/purge"
)

// LeftFiles is reassemble.LeftFinder's. It takes no lock: a file being adopted as it looks
// may be among them, which DestroyLeft tells apart.
func (s *Store) LeftFiles(ctx context.Context, fn func(reassemble.LeftFile) error) error {
	root := filepath.Join(s.dir, "blobs")
	shards, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	left := make([][]reassemble.LeftFile, len(shards))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(statReaders)
	for i, d := range shards {
		prefix, err := hex.DecodeString(d.Name())
		if err != nil || len(prefix) != 1 || !d.IsDir() {
			continue
		}
		g.Go(func() (err error) {
			left[i], err = s.leftIn(gctx, filepath.Join(root, d.Name()), prefix)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	for _, l := range slices.Concat(left...) {
		if err := fn(l); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// leftIn is LeftFiles of dir, the files of the blobs whose IDs begin with prefix.
func (s *Store) leftIn(ctx context.Context, dir string, prefix []byte) (left []reassemble.LeftFile, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	es, err := os.ReadDir(dir)
	if err != nil || len(es) == 0 {
		return nil, err
	}
	// After the files: a row committed since is of one of them.
	known := map[form]bool{}
	if err := s.db.read(nil, func(on querier) error {
		q, args := `SELECT id, zstd FROM blobs WHERE data IS NULL AND id >= ?1 AND id < ?2
UNION ALL SELECT object, zstd FROM trash WHERE moved = 0`, []any{prefix, []byte{prefix[0] + 1}}
		if prefix[0] == 0xff {
			q, args = strings.Replace(q, " AND id < ?2", "", 1), args[:1]
		}
		return scanRowsCtx(ctx, on, q, args, func(rows *sql.Rows) error {
			var b []byte
			var f form
			err := rows.Scan(&b, &f.zstd)
			if err == nil {
				f.h, err = hashOf(b)
			}
			known[f] = true
			return err
		})
	}); err != nil {
		return nil, err
	}
	for _, e := range es {
		f, ok := parseBlobName(e.Name())
		if !ok || known[f] {
			continue
		}
		fi, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		left = append(left, reassemble.LeftFile{ID: f.h, Compressed: f.zstd, Stored: fi.Size()})
	}
	return left, nil
}

// parseBlobName is the file filePath names name.
func parseBlobName(name string) (f form, ok bool) {
	name, f.zstd = strings.CutSuffix(name, zstSuffix)
	b, err := hex.DecodeString(name)
	if err != nil || len(b) != len(f.h) || name != strings.ToLower(name) {
		return f, false
	}
	copy(f.h[:], b)
	return f, true
}

// StillLeft is reassemble.LeftFinder's. An adoption holds the write lock from its rename to
// its commit (place), so to a caller holding it a file with no row has none coming.
func (s *Store) StillLeft(l reassemble.LeftFile) (bool, error) {
	f, left := form{l.ID, l.Compressed}, false
	err := s.db.writeAll(nil, func(on querier, _ *batch) (int64, error) {
		live, err := liveFile(on, f)
		if err != nil || live != nil {
			return 0, err
		}
		var n int
		if err := on.QueryRowContext(ctx, `SELECT count(*) FROM trash WHERE moved = 0 AND object = ? AND zstd = ?`, f.h[:], f.zstd).Scan(&n); err != nil || n > 0 {
			return 0, err
		}
		if _, err := os.Lstat(s.filePath(f.h, f.zstd)); errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		} else if err != nil {
			return 0, err
		}
		left = true
		return 0, nil
	})
	return left, err
}

// DestroyLeft is reassemble.LeftFinder's: the file goes as DestroyProven's do.
func (s *Store) DestroyLeft(p purge.Permit, l reassemble.LeftFile) error {
	p.Check()
	return s.db.writeAll(nil, func(on querier, b *batch) (int64, error) {
		if b != nil {
			b.deferFiles()
		}
		return 0, destroyLater(on, form{l.ID, l.Compressed})
	})
}

package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// decoders are ops whose first input is the object's content decoded, which is what
// browsing wants under the object's name.
var decoders = map[string]bool{"preflate": true, "zipcrypto": true, "aes-cbc": true}

type treeWalk struct {
	c                                *command
	st                               *fsstore.Store
	a                                *reassemble.Archive
	fs                               treeFS
	linked, copied, rebuilt, clashes int
	copiedBytes, rebuiltBytes        int64
	written                          map[reassemble.Hash]string // an object the tree holds the only copy of: where
}

func (c *command) tree(args []string) error {
	fl := flag.NewFlagSet("tree", flag.ContinueOnError)
	fl.SetOutput(c.stderr)
	dry := fl.Bool("n", false, "")
	if err := fl.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fl.NArg() < 1 {
		return usageError{"tree takes a directory, then refs (all by default)"}
	}
	dir, names := fl.Arg(0), fl.Args()[1:]
	st, a, err := c.open()
	if err != nil {
		return err
	}
	refs, err := st.Refs()
	if err != nil {
		return err
	}
	if len(names) == 0 {
		names = slices.Sorted(func(yield func(string) bool) {
			for n := range refs {
				if !yield(n) {
					return
				}
			}
		})
	}
	w := &treeWalk{c: c, st: st, a: a, fs: diskFS{}, written: map[reassemble.Hash]string{}}
	if *dry {
		w.fs = dryFS{}
	}
	for _, name := range names {
		h, ok := refs[name]
		if !ok {
			return fmt.Errorf("%w: ref %s", reassemble.ErrNotFound, name)
		}
		files := w.linked + w.copied + w.rebuilt
		if err := w.place(h, filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		fmt.Fprintf(c.stdout, "%s  %d files\n", name, w.linked+w.copied+w.rebuilt-files)
	}
	fmt.Fprintf(c.stdout, "%d linked, %d copied (%d bytes), %d rebuilt from deltas (%d bytes), %d name clashes\n",
		w.linked, w.copied, w.copiedBytes, w.rebuilt, w.rebuiltBytes, w.clashes)
	return nil
}

// place puts object h at path: a container as a directory of its members, a blob as a hard
// link to its file (".zst" appended when compressed), and anything else, a small blob in
// store.db or a delta, as a file written once that its repeats link to.
func (w *treeWalk) place(h reassemble.Hash, path string) error {
	if err := w.c.ctx.Err(); err != nil {
		return err
	}
	rs, err := w.st.Recipes(h)
	if err != nil {
		return err
	}
	var container *reassemble.Recipe
	for _, r := range rs {
		id, err := r.OpID()
		if err != nil {
			return err
		}
		if decoders[id.Name] && r.Inputs[0].Ref != nil {
			return w.place(r.Inputs[0].Ref.ID, path)
		}
		if container == nil && r.Meta != nil && len(r.Meta.Entries) > 0 {
			container = r
		}
	}
	if container != nil {
		if err := w.fs.mkdirAll(path); err != nil {
			return w.clash(err)
		}
		for _, e := range container.Meta.Entries {
			in := container.Inputs[e.Input].Ref
			if strings.HasSuffix(e.Path, "/") { // a zip's directory entry
				if err := w.fs.mkdirAll(filepath.Join(path, memberName(e.Path))); err != nil {
					if err := w.clash(err); err != nil {
						return err
					}
				}
				continue
			}
			if in == nil {
				continue
			}
			if err := w.place(in.ID, filepath.Join(path, memberName(e.Path))); err != nil {
				return err
			}
		}
		return nil
	}
	if err := w.fs.mkdirAll(filepath.Dir(path)); err != nil {
		return w.clash(err)
	}
	if first, ok := w.written[h]; ok {
		if err = w.fs.link(first, path); err == nil {
			w.linked++
		}
		return w.clash(err)
	}
	file, zst, err := w.st.BlobFile(h)
	switch {
	case err == nil && file != "":
		if zst {
			path += ".zst"
		}
		if err = w.fs.link(file, path); err == nil {
			w.linked++
		}
	case err == nil:
		var size int64
		size, err = w.fs.write(path, func(f io.Writer) (int64, error) {
			b, err := w.st.OpenBlob(h)
			if err != nil {
				return 0, err
			}
			defer b.Close()
			return io.Copy(f, b)
		})
		if err == nil {
			w.copied++
			w.copiedBytes += size
			w.written[h] = path
		}
	case errors.Is(err, reassemble.ErrNotFound):
		// A delta, or another recipe with no blob: built, and verified, here.
		var size int64
		size, err = w.fs.write(path, func(f io.Writer) (int64, error) {
			cw := &countWriter{w: f}
			bw := bufio.NewWriterSize(cw, 1<<20)
			err := w.a.Build(w.c.ctx, h, bw)
			return cw.n, errors.Join(err, bw.Flush())
		})
		if err == nil {
			w.rebuilt++
			w.rebuiltBytes += size
			w.written[h] = path
		}
	}
	return w.clash(err)
}

// clash counts err, and drops it, when it is two members wanting one name: a file where
// another needs a directory, or a second file of the same name.
func (w *treeWalk) clash(err error) error {
	if errors.Is(err, os.ErrExist) || errors.Is(err, syscall.ENOTDIR) {
		w.clashes++
		fmt.Fprintf(w.c.stderr, "clash: %v\n", err)
		return nil
	}
	return err
}

// memberName is an entry's path made safe to join below its container's directory. A
// part named after its container ("image#ext4-metadata") keeps only the part's own name.
func memberName(p string) string {
	if i := strings.LastIndexByte(p, '#'); i >= 0 {
		p = p[i:]
	}
	p = strings.TrimPrefix(filepath.Clean("/"+filepath.FromSlash(p)), string(filepath.Separator))
	if p == "" {
		return "_"
	}
	return p
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type treeFS interface {
	mkdirAll(path string) error
	link(src, dst string) error
	// write creates dst, read-only, from fill; a failed fill leaves nothing at dst.
	// dryFS does not fill, so as not to build what it would not keep.
	write(dst string, fill func(io.Writer) (int64, error)) (int64, error)
}

type diskFS struct{}

func (diskFS) mkdirAll(path string) error { return os.MkdirAll(path, 0o755) }

func (diskFS) link(src, dst string) error { return os.Link(src, dst) }

func (diskFS) write(dst string, fill func(io.Writer) (int64, error)) (int64, error) {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return 0, err
	}
	n, err := fill(f)
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(dst)
	}
	return n, err
}

// dryFS only records names, true for a directory, to report what a tree would hold.
type dryFS map[string]bool

func (d dryFS) mkdirAll(path string) error {
	if dir, ok := d[path]; ok {
		if !dir {
			return &os.PathError{Op: "mkdir", Path: path, Err: syscall.ENOTDIR}
		}
		return nil
	}
	if parent := filepath.Dir(path); parent != path {
		if err := d.mkdirAll(parent); err != nil {
			return err
		}
	}
	d[path] = true
	return nil
}

func (d dryFS) create(path string) error {
	if _, ok := d[path]; ok {
		return &os.PathError{Op: "create", Path: path, Err: os.ErrExist}
	}
	d[path] = false
	return nil
}

func (d dryFS) link(_, dst string) error { return d.create(dst) }

func (d dryFS) write(dst string, _ func(io.Writer) (int64, error)) (int64, error) {
	return 0, d.create(dst)
}

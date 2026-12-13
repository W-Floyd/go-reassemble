package cli

import (
	"errors"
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

type treeCounts struct {
	linked, copied, unbuilt, clashes int
	copiedBytes                      int64
	copies                           map[reassemble.Hash]string // a blob from store.db: its first copy, which later ones link to
}

func (c *command) tree(args []string) error {
	if len(args) < 1 {
		return usageError{"tree takes a directory, then refs (all by default)"}
	}
	dir, names := args[0], args[1:]
	st, _, err := c.open()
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
	n := treeCounts{copies: map[reassemble.Hash]string{}}
	for _, name := range names {
		h, ok := refs[name]
		if !ok {
			return fmt.Errorf("%w: ref %s", reassemble.ErrNotFound, name)
		}
		before := n
		if err := c.place(st, h, filepath.Join(dir, filepath.FromSlash(name)), &n); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		fmt.Fprintf(c.stdout, "%s  %d files\n", name, n.linked+n.copied-before.linked-before.copied)
	}
	fmt.Fprintf(c.stdout, "%d linked, %d copied (%d bytes), %d without a file (deltas), %d name clashes\n",
		n.linked, n.copied, n.copiedBytes, n.unbuilt, n.clashes)
	return nil
}

// place puts object h at path: a container as a directory of its members, a blob as a hard
// link to its file (".zst" appended when compressed) or, held in store.db, a copy.
func (c *command) place(st *fsstore.Store, h reassemble.Hash, path string, n *treeCounts) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	rs, err := st.Recipes(h)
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
			return c.place(st, r.Inputs[0].Ref.ID, path, n)
		}
		if container == nil && r.Meta != nil && len(r.Meta.Entries) > 0 {
			container = r
		}
	}
	if container != nil {
		if err := os.MkdirAll(path, 0o755); err != nil {
			return n.clash(err)
		}
		for _, e := range container.Meta.Entries {
			in := container.Inputs[e.Input].Ref
			if in == nil {
				continue
			}
			if err := c.place(st, in.ID, filepath.Join(path, memberName(e.Path)), n); err != nil {
				return err
			}
		}
		return nil
	}
	file, zst, err := st.BlobFile(h)
	switch {
	case errors.Is(err, reassemble.ErrNotFound):
		n.unbuilt++
		return nil
	case err != nil:
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return n.clash(err)
	}
	if first, ok := n.copies[h]; ok {
		file, zst = first, false
	}
	switch {
	case file != "":
		if zst {
			path += ".zst"
		}
		err = os.Link(file, path)
		if err == nil {
			n.linked++
		}
	default:
		var size int64
		size, err = copyBlob(st, h, path)
		if err == nil {
			n.copied++
			n.copiedBytes += size
			n.copies[h] = path
		}
	}
	return n.clash(err)
}

// clash counts err, and drops it, when it is two members wanting one name: a file where
// another needs a directory, or a second file of the same name.
func (n *treeCounts) clash(err error) error {
	if errors.Is(err, os.ErrExist) || errors.Is(err, syscall.ENOTDIR) {
		n.clashes++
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

func copyBlob(st *fsstore.Store, h reassemble.Hash, path string) (int64, error) {
	b, err := st.OpenBlob(h)
	if err != nil {
		return 0, err
	}
	defer b.Close()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return 0, err
	}
	size, err := io.Copy(f, b)
	return size, errors.Join(err, f.Close())
}

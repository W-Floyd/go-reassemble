package reassemble

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/chunktree"
)

// RefFS is a read-only fs.FS over the refs under a prefix: each ref a regular file, named
// by the rest of its name, split on "/" into directories. It is a snapshot: the refs are
// listed once, by RefFS, and later SetRef or deletion by anyone does not show. A file's
// bytes are read when asked, so an object whose ref was removed and collected since fails
// its reads with ErrNotFound.
//
// Where a ref's name is a directory's too ("a" beside "a/b"), the directory wins and the
// file ref is left out, listed by Shadowed: nothing under it is lost.
//
// Files are fs.File, io.ReaderAt and io.Seeker; ReadAt reads through Archive.OpenRange, so
// what it returns is checked and pinned as there, and any number of goroutines may call it
// at once. It reads and keeps 256 KiB blocks (the last one per file), so small reads in order are cheap and random ones cost a block each.
// FileInfo.Sys of a file is its object's Hash, as HashOf gives it.
//
// Members of containers are not listed. Doing so, as the tree package lays them out, would
// be small: the members of a ref's object are a lookup of its recipe, and a directory node
// could resolve them on its first ReadDir or Open.
type RefFS struct {
	a        *Archive
	ctx      context.Context
	nodes    map[string]*refNode
	shadowed []string
}

// refBlock is the unit ReadAt reads and caches: chunktree's group, which a range is built out
// to in any case.
const refBlock = chunktree.GroupSize

type refNode struct {
	name     string
	hash     Hash
	dir      bool
	children []string // sorted base names, of a directory
}

// RefFS returns the refs named under prefix (prefix + "/", or all of them if prefix is
// empty) as a file system. ctx is used by every read through it.
func (a *Archive) RefFS(ctx context.Context, prefix string) (*RefFS, error) {
	prefix = strings.Trim(prefix, "/")
	pre := prefix
	if pre != "" {
		pre += "/"
	}
	refs, err := a.store.RefsWithPrefix(pre)
	if err != nil {
		return nil, err
	}
	f := &RefFS{a: a, ctx: ctx, nodes: map[string]*refNode{".": {name: ".", dir: true}}}
	names := make([]string, 0, len(refs))
	for n := range refs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		f.add(pre, n, refs[n])
	}
	for _, nd := range f.nodes {
		if nd.dir {
			slices.Sort(nd.children)
		}
	}
	slices.Sort(f.shadowed)
	return f, nil
}

func (f *RefFS) add(pre, ref string, h Hash) {
	rel := strings.TrimPrefix(ref, pre)
	if !fs.ValidPath(rel) || rel == "." {
		f.shadowed = append(f.shadowed, ref)
		return
	}
	parent := f.nodes["."]
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		cur := path.Join(parent.name, p)
		nd := f.nodes[cur]
		last := i == len(parts)-1
		switch {
		case nd == nil:
			nd = &refNode{name: cur, dir: !last}
			if last {
				nd.hash = h
			}
			f.nodes[cur] = nd
			parent.children = append(parent.children, p)
		case last:
			f.shadowed = append(f.shadowed, ref)
		case !nd.dir:
			f.shadowed = append(f.shadowed, pre+cur)
			nd.dir, nd.hash = true, Hash{}
		}
		parent = nd
	}
}

// Shadowed returns the refs the file system leaves out for a directory of the same name,
// sorted.
func (f *RefFS) Shadowed() []string { return slices.Clone(f.shadowed) }

// HashOf returns the identity hash of the object at name, a regular file.
func (f *RefFS) HashOf(name string) (Hash, error) {
	nd, err := f.node("hashof", name)
	if err != nil {
		return Hash{}, err
	}
	if nd.dir {
		return Hash{}, &fs.PathError{Op: "hashof", Path: name, Err: errors.New("is a directory")}
	}
	return nd.hash, nil
}

func (f *RefFS) node(op, name string) (*refNode, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	nd := f.nodes[name]
	if nd == nil {
		return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
	}
	return nd, nil
}

func (f *RefFS) Open(name string) (fs.File, error) {
	nd, err := f.node("open", name)
	if err != nil {
		return nil, err
	}
	if nd.dir {
		return &refDir{f: f, nd: nd}, nil
	}
	size, err := f.a.Size(nd.hash)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &refFile{f: f, nd: nd, size: size}, nil
}

func (f *RefFS) Stat(name string) (fs.FileInfo, error) {
	nd, err := f.node("stat", name)
	if err != nil {
		return nil, err
	}
	return f.info("stat", nd)
}

func (f *RefFS) ReadDir(name string) ([]fs.DirEntry, error) {
	nd, err := f.node("readdir", name)
	if err != nil {
		return nil, err
	}
	if !nd.dir {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errors.New("not a directory")}
	}
	out := make([]fs.DirEntry, len(nd.children))
	for i, c := range nd.children {
		out[i] = refEntry{f, f.nodes[path.Join(name, c)]}
	}
	return out, nil
}

func (f *RefFS) info(op string, nd *refNode) (fs.FileInfo, error) {
	fi := refInfo{nd: nd}
	if !nd.dir {
		size, err := f.a.Size(nd.hash)
		if err != nil {
			return nil, &fs.PathError{Op: op, Path: nd.name, Err: err}
		}
		fi.size = size
	}
	return fi, nil
}

type refInfo struct {
	nd   *refNode
	size int64
}

func (i refInfo) Name() string { return path.Base(i.nd.name) }
func (i refInfo) Size() int64  { return i.size }
func (i refInfo) Mode() fs.FileMode {
	if i.nd.dir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (i refInfo) ModTime() time.Time { return time.Time{} }
func (i refInfo) IsDir() bool        { return i.nd.dir }
func (i refInfo) Sys() any {
	if i.nd.dir {
		return nil
	}
	return i.nd.hash
}

type refEntry struct {
	f  *RefFS
	nd *refNode
}

func (e refEntry) Name() string { return path.Base(e.nd.name) }
func (e refEntry) IsDir() bool  { return e.nd.dir }
func (e refEntry) Type() fs.FileMode {
	if e.nd.dir {
		return fs.ModeDir
	}
	return 0
}
func (e refEntry) Info() (fs.FileInfo, error) { return e.f.info("info", e.nd) }

type refDir struct {
	f    *RefFS
	nd   *refNode
	next int
}

func (d *refDir) Stat() (fs.FileInfo, error) { return refInfo{nd: d.nd}, nil }
func (d *refDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.nd.name, Err: errors.New("is a directory")}
}
func (d *refDir) Close() error { return nil }

func (d *refDir) ReadDir(n int) ([]fs.DirEntry, error) {
	all, _ := d.f.ReadDir(d.nd.name)
	rest := all[d.next:]
	if n > 0 {
		if len(rest) == 0 {
			return nil, io.EOF
		}
		rest = rest[:min(n, len(rest))]
	}
	d.next += len(rest)
	return slices.Clone(rest), nil
}

type refFile struct {
	f    *RefFS
	nd   *refNode
	size int64

	mu     sync.Mutex // guards pos and closed
	pos    int64
	closed bool

	cmu    sync.Mutex // guards the block last read
	cblock int64
	cdata  []byte
}

// block returns block i of the file, of refBlock bytes, the last one shorter. Reads in
// small pieces would otherwise each build and check a whole group.
func (r *refFile) block(i int64) ([]byte, error) {
	r.cmu.Lock()
	if r.cdata != nil && r.cblock == i {
		d := r.cdata
		r.cmu.Unlock()
		return d, nil
	}
	r.cmu.Unlock()
	off := i * refBlock
	n := min(refBlock, r.size-off)
	rc, err := r.f.a.OpenRange(r.f.ctx, r.nd.hash, off, n)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	d := make([]byte, n)
	if _, err := io.ReadFull(rc, d); err != nil {
		return nil, fmt.Errorf("short read at %d: %w", off, err)
	}
	r.cmu.Lock()
	r.cblock, r.cdata = i, d
	r.cmu.Unlock()
	return d, nil
}

func (r *refFile) Stat() (fs.FileInfo, error) { return refInfo{nd: r.nd, size: r.size}, nil }

func (r *refFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, &fs.PathError{Op: "readat", Path: r.nd.name, Err: errors.New("negative offset")}
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= r.size {
		return 0, io.EOF
	}
	want := min(int64(len(p)), r.size-off)
	var n int64
	for n < want {
		d, err := r.block((off + n) / refBlock)
		if err != nil {
			return int(n), &fs.PathError{Op: "readat", Path: r.nd.name, Err: err}
		}
		n += int64(copy(p[n:want], d[(off+n)%refBlock:]))
	}
	if want < int64(len(p)) {
		return int(n), io.EOF
	}
	return int(n), nil
}

func (r *refFile) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, fs.ErrClosed
	}
	n, err := r.ReadAt(p, r.pos)
	r.pos += int64(n)
	if n > 0 && err == io.EOF {
		err = nil
	}
	return n, err
}

func (r *refFile) Seek(off int64, whence int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, fs.ErrClosed
	}
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		off += r.pos
	case io.SeekEnd:
		off += r.size
	default:
		return 0, &fs.PathError{Op: "seek", Path: r.nd.name, Err: errors.New("bad whence")}
	}
	if off < 0 {
		return 0, &fs.PathError{Op: "seek", Path: r.nd.name, Err: errors.New("negative position")}
	}
	r.pos = off
	return off, nil
}

func (r *refFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return fs.ErrClosed
	}
	r.closed = true
	return nil
}

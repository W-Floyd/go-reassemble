//go:build linux || darwin

// Package mount serves a store's refs as a directory, by FUSE, whose files are decomposed in the
// background once written. See docs/mount.md.
package mount

import (
	"context"
	"errors"
	"fmt"
	iofs "io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// Options are how Serve mounts a store.
type Options struct {
	Prefix  string        // mount only the refs under Prefix + "/"
	Settle  time.Duration // how long a file must go unwritten before it is ingested
	Ingests int           // how many files are worked on at once, at most: another is begun only while cores are idle
	// SkipVerify deletes a file's copy, the only one, without first checking that it rebuilds from the store.
	SkipVerify bool
	Pack       time.Duration // how long nothing must happen before what was stored is packed; 0: never
	// Ignore are path.Match patterns of names, without their directories, of files left alone: kept as they
	// are and never ingested unless asked for by name, nor is writing one a reason to put off or stop anything.
	Ignore []string
	// Rescan has the store rescanned at the start, as the admin page can ask, if it is owed one
	// (Archive.RescanOwed): the analyzers or their secrets changed.
	Rescan     bool
	AllowOther bool // let other users in
	// Where to serve the pages, HOST:PORT; "": nowhere. Neither asks for a password.
	HTTP         string // admin
	HTTPReadOnly string
	Logf         func(format string, args ...any) // may be nil; called from several goroutines

	spare func() (bool, time.Duration) // set in tests: drops.spare
}

// DefaultIgnore are what downloads under way are named, and what is kept beside them.
var DefaultIgnore = []string{"*.aria2", "*.aria2__temp", "*.part", "*.crdownload"}

// checkIgnore is why ps are no Options.Ignore.
func checkIgnore(ps []string) error {
	for _, p := range ps {
		if _, err := path.Match(p, ""); err != nil || p == "" || strings.Contains(p, "/") {
			return fmt.Errorf("mount: %q is not a pattern of a file's name", p)
		}
	}
	return nil
}

// Serve mounts st, which a is of, at dir, an empty directory, until ctx is done or it is
// unmounted. What it had not stored by then, the next Serve of st does. One at a time may
// serve a store.
func Serve(ctx context.Context, st *fsstore.Store, a *reassemble.Archive, dir string, o Options) error {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	o.Ingests = max(o.Ingests, 1)
	o.Prefix = strings.Trim(o.Prefix, "/")
	if o.Prefix != "" {
		if err := reassemble.ValidRefName(o.Prefix); err != nil {
			return err
		}
	}
	if err := checkIgnore(o.Ignore); err != nil {
		return err
	}
	if err := mountable(st.Dir(), dir); err != nil {
		return err
	}
	d, err := openDrops(st, a, o)
	if err != nil {
		return err
	}
	defer d.lock.Close()
	owed := false
	if o.Rescan {
		if owed, err = a.RescanOwed(); err != nil {
			return err
		}
		d.rescan = owed
	}
	for _, p := range []struct {
		addr, what, risk string
		handler          func() http.Handler
	}{
		{o.HTTP, "admin page", "read the store and change its refs", func() http.Handler { return d.admin(ctx, dir) }},
		{o.HTTPReadOnly, "read-only page", "read the store", func() http.Handler { return d.readOnly(ctx) }},
	} {
		if p.addr == "" {
			continue
		}
		stopWeb, err := d.serveWeb(p.addr, p.what, p.risk, guard(p.addr, p.handler()))
		if err != nil {
			return err
		}
		defer stopWeb()
	}
	ttl := time.Second // another process may move refs
	srv, err := fs.Mount(dir, &node{d: d}, &fs.Options{
		EntryTimeout: &ttl,
		AttrTimeout:  &ttl,
		UID:          uint32(os.Getuid()),
		GID:          uint32(os.Getgid()),
		MountOptions: fuse.MountOptions{
			FsName:     "reassemble",
			Name:       "reassemble",
			AllowOther: o.AllowOther,
			// One read of a file at a time, in order, is a stream; ones out of order each build
			// a range.
			SyncRead:     true,
			MaxReadAhead: 1 << 20,
			MaxWrite:     1 << 20,
			Options:      []string{"default_permissions"},
			DirectMount:  true,
		},
	})
	if err != nil {
		return err
	}
	o.Logf("%s mounted at %s, %d files waiting (Ctrl-C stops)", st.Dir(), dir, d.coming())
	if owed {
		d.logf("the analyzers or their secrets are not those of the last rescan: rescanning")
	}
	wctx, stop := context.WithCancel(ctx)
	worked := make(chan struct{})
	go func() { d.work(wctx); close(worked) }()
	gone := make(chan struct{})
	go func() { srv.Wait(); close(gone) }()
	defer func() { stop(); <-worked }()
	select {
	case <-gone:
		return nil
	case <-ctx.Done():
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if err = srv.Unmount(); err == nil {
			<-gone
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s is in use: unmount it by hand (nothing written is lost): %w", dir, err)
		}
	}
}

// mountable reports why dir cannot be mounted on: it would hide files, or the store would be
// inside it, its own reads waiting on themselves.
func mountable(store, dir string) error {
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(es) > 0 {
		return fmt.Errorf("%s is not empty", dir)
	}
	real := func(p string) string {
		if p, err = filepath.Abs(p); err == nil {
			p, err = filepath.EvalSymlinks(p)
		}
		return p + string(filepath.Separator)
	}
	s, m := real(store), real(dir)
	if err != nil {
		return err
	}
	if strings.HasPrefix(s, m) || strings.HasPrefix(m, s) {
		return fmt.Errorf("%s and the store, %s, are one inside the other", dir, store)
	}
	return nil
}

// errno is err as the kernel takes it, logged if it has no number of its own.
func (d *drops) errno(err error) syscall.Errno {
	var n syscall.Errno
	switch {
	case err == nil:
		return 0
	case errors.As(err, &n):
		return n
	case errors.Is(err, iofs.ErrNotExist):
		return syscall.ENOENT
	case errors.Is(err, context.Canceled):
		return syscall.EINTR
	}
	d.logf("%v", err)
	return syscall.EIO
}

// node is a file or directory, by where it is in the tree now.
type node struct {
	fs.Inode
	d *drops
}

var _ = (interface {
	fs.NodeLookuper
	fs.NodeGetattrer
	fs.NodeSetattrer
	fs.NodeReaddirer
	fs.NodeCreater
	fs.NodeOpener
	fs.NodeMkdirer
	fs.NodeRmdirer
	fs.NodeUnlinker
	fs.NodeRenamer
	fs.NodeStatfser
	fs.NodeGetxattrer
	fs.NodeSetxattrer
})((*node)(nil))

func (n *node) name() string { return path.Join(n.d.o.Prefix, n.Path(n.Root())) }

func (n *node) fill(s stat, a *fuse.Attr) {
	a.Mode, a.Nlink = syscall.S_IFREG|s.mode, 1
	if s.dir {
		a.Mode, a.Nlink = syscall.S_IFDIR|s.mode, 2
	}
	a.Size, a.Blocks = uint64(s.size), uint64(s.size+511)/512
	if !s.mtime.IsZero() {
		a.SetTimes(&s.mtime, &s.mtime, &s.mtime)
	}
	a.Uid, a.Gid = uint32(os.Getuid()), uint32(os.Getgid())
}

// child is the inode of name in n, the one there is if it is of the same kind.
func (n *node) child(ctx context.Context, name string, s stat, out *fuse.EntryOut) *fs.Inode {
	n.fill(s, &out.Attr)
	mode := uint32(syscall.S_IFREG)
	if s.dir {
		mode = syscall.S_IFDIR
	}
	if c := n.GetChild(name); c != nil && c.Mode() == mode {
		return c
	}
	return n.NewInode(ctx, &node{d: n.d}, fs.StableAttr{Mode: mode})
}

func (n *node) stat(name string) (stat, error) {
	n.d.mu.RLock()
	defer n.d.mu.RUnlock()
	return n.d.stat(name)
}

func (n *node) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	s, err := n.stat(path.Join(n.name(), name))
	if err != nil {
		return nil, n.d.errno(err)
	}
	return n.child(ctx, name, s, out), 0
}

func (n *node) Getattr(_ context.Context, f fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	if h, ok := f.(*handle); ok && h.f != nil { // which may have been deleted
		fi, err := h.f.Stat()
		if err != nil {
			return n.d.errno(err)
		}
		n.fill(stat{size: fi.Size(), mode: uint32(fi.Mode().Perm()), mtime: fi.ModTime()}, &out.Attr)
		return 0
	}
	s, err := n.stat(n.name())
	if h, ok := f.(*handle); ok && err == syscall.ENOENT { // deleted, but open
		var fi iofs.FileInfo
		if fi, err = h.stored.Stat(); err == nil {
			s = stat{size: fi.Size(), mode: 0o644}
		}
	}
	if err != nil {
		return n.d.errno(err)
	}
	n.fill(s, &out.Attr)
	return 0
}

func (n *node) Setattr(ctx context.Context, f fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	if uid, ok := in.GetUID(); ok && uid != uint32(os.Getuid()) {
		return syscall.EPERM
	}
	if gid, ok := in.GetGID(); ok && gid != uint32(os.Getgid()) {
		return syscall.EPERM
	}
	var size *int64
	var mode *uint32
	var mtime *time.Time
	if v, ok := in.GetSize(); ok {
		s := int64(v)
		size = &s
	}
	if v, ok := in.GetMode(); ok {
		v &= 0o777
		mode = &v
	}
	if v, ok := in.GetMTime(); ok {
		mtime = &v
	}
	if h, ok := f.(*handle); ok && h.w != nil { // which may have been deleted
		var err error
		if size != nil {
			err = h.f.Truncate(*size)
		}
		if mode != nil {
			err = errors.Join(err, h.f.Chmod(iofs.FileMode(*mode)))
		}
		if err != nil {
			return n.d.errno(err)
		}
		size, mode = nil, nil
	}
	if size != nil || mode != nil || mtime != nil {
		if err := n.d.setattr(ctx, n.name(), size, mode, mtime); err != nil {
			return n.d.errno(err)
		}
	}
	return n.Getattr(ctx, f, out)
}

func (n *node) Readdir(context.Context) (fs.DirStream, syscall.Errno) {
	es, err := n.d.list(n.name())
	if err != nil {
		return nil, n.d.errno(err)
	}
	out := make([]fuse.DirEntry, len(es))
	for i, e := range es {
		out[i] = fuse.DirEntry{Name: e.name, Mode: syscall.S_IFREG}
		if e.dir {
			out[i].Mode = syscall.S_IFDIR
		}
	}
	return fs.NewListDirStream(out), 0
}

func (n *node) Create(ctx context.Context, name string, flags, mode uint32, out *fuse.EntryOut) (*fs.Inode, fs.FileHandle, uint32, syscall.Errno) {
	full := path.Join(n.name(), name)
	h, err := n.d.create(full, flags&syscall.O_EXCL != 0, mode)
	if err != nil {
		return nil, nil, 0, n.d.errno(err)
	}
	s, err := n.stat(full)
	if err != nil {
		h.close()
		return nil, nil, 0, n.d.errno(err)
	}
	return n.child(ctx, name, s, out), h, 0, 0
}

func (n *node) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	h, err := n.d.open(ctx, n.name(), flags&syscall.O_ACCMODE != syscall.O_RDONLY, flags&syscall.O_TRUNC != 0)
	if err != nil {
		return nil, 0, n.d.errno(err)
	}
	return h, 0, 0
}

func (n *node) Mkdir(ctx context.Context, name string, mode uint32, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	full := path.Join(n.name(), name)
	if err := n.d.mkdir(full, mode); err != nil {
		return nil, n.d.errno(err)
	}
	return n.Lookup(ctx, name, out)
}

func (n *node) Rmdir(_ context.Context, name string) syscall.Errno {
	return n.d.errno(n.d.rmdir(path.Join(n.name(), name)))
}

func (n *node) Unlink(_ context.Context, name string) syscall.Errno {
	return n.d.errno(n.d.unlink(path.Join(n.name(), name)))
}

const renameNoReplace = 1 // RENAME_NOREPLACE

func (n *node) Rename(_ context.Context, name string, parent fs.InodeEmbedder, to string, flags uint32) syscall.Errno {
	p, ok := parent.(*node)
	if !ok {
		return syscall.EXDEV
	}
	if flags&^renameNoReplace != 0 {
		return syscall.EINVAL
	}
	return n.d.errno(n.d.rename(path.Join(n.name(), name), path.Join(p.name(), to), flags != 0))
}

func (n *node) Statfs(_ context.Context, out *fuse.StatfsOut) syscall.Errno {
	var s syscall.Statfs_t
	if err := syscall.Statfs(n.d.spool, &s); err != nil {
		return n.d.errno(err)
	}
	out.FromStatfsT(&s)
	return 0
}

// idAttr is the identity hash of a file that has been stored; one still waiting has none.
const idAttr = "user.reassemble.id"

func (n *node) Getxattr(_ context.Context, name string, dest []byte) (uint32, syscall.Errno) {
	if strings.HasPrefix(name, "system.") { // ACLs
		return 0, syscall.ENOTSUP
	} else if name != idAttr {
		return 0, fs.ENOATTR
	}
	s, err := n.stat(n.name())
	if err != nil {
		return 0, n.d.errno(err)
	}
	if s.id == nil {
		return 0, fs.ENOATTR
	}
	v := s.id.String()
	if len(dest) < len(v) {
		return uint32(len(v)), syscall.ERANGE
	}
	return uint32(copy(dest, v)), 0
}

// Setxattr is go-fuse's but for the error: its ENODATA fails tools that copy ACLs (sed -i).
func (n *node) Setxattr(context.Context, string, []byte, uint32) syscall.Errno {
	return syscall.ENOTSUP
}

var _ = (interface {
	fs.FileReader
	fs.FileWriter
	fs.FileFlusher
	fs.FileFsyncer
	fs.FileReleaser
})((*handle)(nil))

func (h *handle) Read(_ context.Context, p []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	n, err := h.readAt(p, off)
	return fuse.ReadResultData(p[:n]), h.d.errno(err)
}

func (h *handle) Write(_ context.Context, p []byte, off int64) (uint32, syscall.Errno) {
	if h.w == nil {
		return 0, syscall.EBADF
	}
	n, err := h.f.WriteAt(p, off)
	return uint32(n), h.d.errno(err)
}

func (h *handle) Flush(context.Context) syscall.Errno { return 0 }

func (h *handle) Fsync(context.Context, uint32) syscall.Errno {
	if h.f == nil {
		return 0
	}
	return h.d.errno(h.f.Sync())
}

func (h *handle) Release(context.Context) syscall.Errno { return h.d.errno(h.close()) }

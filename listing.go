package reassemble

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrNotContainer is a listing asked of an object none of whose recipes names files.
var ErrNotContainer = errors.New("reassemble: not a container")

// MemberLister is a Store that lists a container a directory at a time, without decoding its
// recipe. Its directories are those of its members' paths; a path or the rest of one that
// starts with a slash is a name, not split.
type MemberLister interface {
	// MembersIn lists what is directly in directory dir ("" for the top) of container c, by
	// name: its files, a path repeated as often as c has it, in c's order, and each directory
	// once. It fails with ErrNotContainer, or ErrNotFound if c has no directory dir.
	MembersIn(ctx context.Context, c Hash, dir string) (Listing, error)
	// MemberAt finds one path in container c: its last file of that path, else the directory,
	// else the file furthest along it, with the rest of the path to look for in that. Name is
	// the path found. It fails as MembersIn does.
	MemberAt(ctx context.Context, c Hash, path string) (m ListedMember, rest string, err error)
	// ObjectInfos returns the size and listing of each of hs the store has.
	ObjectInfos(ctx context.Context, hs []Hash) (map[Hash]ObjectInfo, error)
}

// Listing is one directory of a container.
type Listing struct {
	Analyzer string // of the recipe the members come from, e.g. "ext4@4"
	Entries  []ListedMember
}

// ListedMember is a file or directory of a container.
type ListedMember struct {
	// Name is one path element: "" for a directory's own entry, which a zip has, or for a
	// file its container does not name. An Apart member's is its path.
	Name string
	Dir  bool
	// Member is zero for a directory, an empty file no input is, or bytes kept in the recipe.
	Member Hash
	Size   int64  // Member's, or of the bytes kept: as stored, so compressed if Kind says so
	Kind   string // Entry.Kind
	Empty  bool   // Entry.Empty, or one of Meta.Empty
	Inline bool   // bytes kept in the recipe: no object holds them
}

// Apart reports whether m is what a container has beside its files, an ext4 image's
// metadata: listed at the top whatever its path, which is made of the container's own.
func (m ListedMember) Apart() bool { return strings.HasSuffix(m.Kind, "-metadata") }

// ObjectInfo is what a listing shows of an object.
type ObjectInfo struct {
	Size     int64
	Lists    bool   // it is a container: MembersIn lists it
	Analyzer string // of the recipe that lists it, "" if none does
}

// MemberList is all a container lists, for a MemberLister: each Name is a whole path.
type MemberList struct {
	Analyzer string
	Members  []ListedMember
}

// ListMembers is what a MemberLister lists of recipes rs's target, in its order: of the
// recipe FirstMembers lists, or if it lists none, the first whose files are all kept inline.
// It is nil if none names files.
func ListMembers(rs []*Recipe) *MemberList {
	r := listed(rs)
	if r == nil {
		return nil
	}
	l := &MemberList{Analyzer: r.Meta.Analyzer, Members: make([]ListedMember, 0, len(r.Meta.Entries)+len(r.Meta.Empty))}
	for _, e := range r.Meta.Entries {
		if e.Input < 0 || e.Input >= len(r.Inputs) {
			continue
		}
		in := r.Inputs[e.Input]
		m := ListedMember{Name: e.Path, Size: in.Size(), Kind: e.Kind, Empty: e.Empty, Inline: in.Ref == nil}
		if in.Ref != nil {
			m.Member = in.Ref.ID
		}
		l.Members = append(l.Members, m)
	}
	for _, e := range r.Meta.Empty {
		l.Members = append(l.Members, ListedMember{Name: e.Path, Empty: true})
	}
	return l
}

// listed is the recipe of rs its target's members are listed from.
func listed(rs []*Recipe) *Recipe {
	var inline *Recipe
	for _, r := range rs {
		if r.Meta == nil {
			continue
		}
		if len(r.Meta.Empty) > 0 {
			return r
		}
		for _, e := range r.Meta.Entries {
			if e.Input < 0 || e.Input >= len(r.Inputs) {
				continue
			}
			if r.Inputs[e.Input].Ref != nil {
				return r
			}
			if inline == nil {
				inline = r
			}
		}
	}
	return inline
}

// In is MembersIn of l, which need hold only one member of each directory in dir.
func (l *MemberList) In(dir string) (Listing, error) {
	out := Listing{Analyzer: l.Analyzer}
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	dirs := map[string]bool{}
	for _, m := range l.Members {
		if m.Apart() {
			if dir == "" {
				out.Entries = append(out.Entries, m)
			}
			continue
		}
		rest, ok := strings.CutPrefix(m.Name, prefix)
		if !ok {
			continue
		}
		if seg, _, nested := strings.Cut(rest, "/"); nested && seg != "" {
			if !dirs[seg] {
				dirs[seg] = true
				out.Entries = append(out.Entries, ListedMember{Name: seg, Dir: true})
			}
			continue
		}
		m.Name = rest
		out.Entries = append(out.Entries, m)
	}
	if dir != "" && (len(out.Entries) == 0 || !isDirPath(dir)) {
		return Listing{}, fmt.Errorf("%w: directory %q", ErrNotFound, dir)
	}
	slices.SortStableFunc(out.Entries, func(a, b ListedMember) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// isDirPath reports whether a directory can be called dir: names starting with a slash are
// not split.
func isDirPath(dir string) bool {
	return !strings.HasPrefix(dir, "/") && !strings.HasSuffix(dir, "/") && !strings.Contains(dir, "//")
}

// At is MemberAt of l, which need hold only the members of path and what it is under, and
// one under it.
func (l *MemberList) At(path string) (ListedMember, string, error) {
	var file, on *ListedMember
	dir := path == ""
	for i := range l.Members {
		m := &l.Members[i]
		switch {
		case m.Name == path:
			file = m
		case m.Apart():
		case strings.HasPrefix(m.Name, path+"/"):
			dir = dir || isDirPath(path)
		case m.Name != "" && strings.HasPrefix(path, m.Name+"/") && (on == nil || len(m.Name) >= len(on.Name)):
			on = m
		}
	}
	switch {
	case file != nil:
		return *file, "", nil
	case dir:
		return ListedMember{Name: path, Dir: true}, "", nil
	case on != nil:
		return *on, path[len(on.Name)+1:], nil
	}
	return ListedMember{}, "", fmt.Errorf("%w: %q", ErrNotFound, path)
}

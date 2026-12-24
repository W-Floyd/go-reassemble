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
	// AliasesOf returns the aliases of kinds of each of hs the store has.
	AliasesOf(ctx context.Context, hs []Hash, kinds ...DigestKind) (map[Hash]KnownAliases, error)
	// MemberFiles returns the file each of ms, as a listing has it, is: what one compressed or
	// encrypted decodes to, by the recipes there are now.
	MemberFiles(ctx context.Context, ms []ListedMember) ([]MemberFile, error)

	// The rest look up many objects from below, for a climb to what holds them. What finds
	// nothing for an object leaves it out.

	// RefsOfAll returns the names of the refs to each of hs, sorted.
	RefsOfAll(ctx context.Context, hs []Hash) (map[Hash][]string, error)
	// MembershipsOfAll returns where each of hs is a member, by container, then path, then
	// container's order, as the containers' recipes list them now: MembershipsOf may be behind
	// while MembersComplete is false, as this may for the empty file. As with any file, one
	// stored compressed is found by EncodingsOf first.
	MembershipsOfAll(ctx context.Context, hs []Hash) (map[Hash][]HeldMember, error)
	// EncodingsOf returns the objects that decode to each of hs, by ID, of those Parents
	// has: MemberFiles the other way, a layer at a time. One that is a container too is
	// among them.
	EncodingsOf(ctx context.Context, hs []Hash) (map[Hash][]EncodedAs, error)
}

// HeldMember is a member and what lists it: Name is the whole path.
type HeldMember struct {
	Container Hash
	ListedMember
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
	// Member is zero for a directory and an empty file no input is, and for a file an older
	// build kept in the recipe, which has no hash: an analyzer may list only objects now.
	Member Hash
	Size   int64  // Member's, or of the bytes kept: as stored, so compressed if Kind says so
	Kind   string // Entry.Kind
	Empty  bool   // Entry.Empty, or one of Meta.Empty
	// File is the empty file's identity hash if Empty, else zero: a store sets it, not ListMembers.
	File Hash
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

// ListMembers is what a MemberLister lists of recipes rs's target, in the order of its
// ListedRecipe: nil if there is none.
func ListMembers(rs []*Recipe) *MemberList {
	r := ListedRecipe(rs)
	if r == nil {
		return nil
	}
	l := &MemberList{Analyzer: r.Meta.Analyzer, Members: make([]ListedMember, 0, len(r.Meta.Entries)+len(r.Meta.Empty))}
	for _, e := range r.Meta.Entries {
		if e.Input < 0 || e.Input >= len(r.Inputs) {
			continue
		}
		in := r.Inputs[e.Input]
		m := ListedMember{Name: e.Path, Size: in.Size(), Kind: e.Kind, Empty: e.Empty}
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

// Identify sets File in l, of a store of identity hash id, and returns l, which may be nil.
func (l *MemberList) Identify(id HashAlgo) *MemberList {
	if l == nil {
		return nil
	}
	empty := id.Sum(nil)
	for i := range l.Members {
		if l.Members[i].Empty {
			l.Members[i].File = empty
		}
	}
	return l
}

// ListedRecipe is the recipe of rs its target's members are listed from, nil if none names
// files: the first that names an object or an empty file, else the first that names any; but
// for it the first by the highest version of its analyzer that names any. Rescan adds a
// newer version's recipe beside the old, whose members may be wrong.
func ListedRecipe(rs []*Recipe) *Recipe {
	var first, inline *Recipe
	for _, r := range rs {
		switch names, objects := namesFiles(r); {
		case objects:
			first = r
		case names && inline == nil:
			inline = r
		}
		if first != nil {
			break
		}
	}
	best := cmp.Or(first, inline)
	if best == nil {
		return nil
	}
	for _, r := range rs {
		if names, _ := namesFiles(r); names && supersedes(r, best) {
			best = r
		}
	}
	return best
}

// namesFiles reports whether r names any files, and whether one is an object or empty.
func namesFiles(r *Recipe) (names, objects bool) {
	if r.Meta == nil {
		return false, false
	}
	if len(r.Meta.Empty) > 0 {
		return true, true
	}
	for _, e := range r.Meta.Entries {
		if e.Input < 0 || e.Input >= len(r.Inputs) {
			continue
		}
		if names = true; r.Inputs[e.Input].Ref != nil {
			return true, true
		}
	}
	return names, false
}

// fileInline is an error if r keeps a file inline, listed or decoded, where it would have no
// hash and nothing could find it.
func fileInline(r *Recipe) error {
	if r.Meta != nil {
		for _, e := range r.Meta.Entries {
			if e.Input >= 0 && e.Input < len(r.Inputs) && r.Inputs[e.Input].Ref == nil {
				return fmt.Errorf("reassemble: file %q is inline: give it with Emitter.Child", e.Path)
			}
		}
	}
	if id, err := r.OpID(); err == nil && slices.Contains(decodedBy, id.Name) && len(r.Inputs) > 0 && r.Inputs[0].Ref == nil {
		return fmt.Errorf("reassemble: what %s decodes to is inline: give it with Emitter.Child", id)
	}
	return nil
}

// supersedes reports whether r is by a later version of the analyzer that o is by.
func supersedes(r, o *Recipe) bool {
	if r.Meta == nil || o.Meta == nil {
		return false
	}
	now, err := ParseOpID(r.Meta.Analyzer)
	was, werr := ParseOpID(o.Meta.Analyzer)
	return err == nil && werr == nil && now.Name == was.Name && now.Version > was.Version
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

// EachName calls fn with each name a member's path has: its directories', the first dir bytes
// of path, then the file's, for which dir is 0. A path ending in a slash is of no file.
func EachName(path string, fn func(name string, dir int)) {
	at := 0
	for {
		seg, _, nested := strings.Cut(path[at:], "/")
		if !nested || seg == "" {
			break
		}
		fn(seg, at+len(seg))
		at += len(seg) + 1
	}
	if !strings.HasSuffix(path, "/") {
		fn(path[at:], 0)
	}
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

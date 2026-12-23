// Package listtest checks a store's listings against its recipes.
package listtest

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// Store is a store that lists containers.
type Store interface {
	reassemble.Store
	reassemble.MemberLister
}

// Check walks every container of st from its top, and looks up each of its paths, against
// what its recipes list. It returns how many containers and members there are.
func Check(t testing.TB, st Store) (containers, members int) {
	t.Helper()
	ctx := t.Context()
	sizes := map[reassemble.Hash]int64{}
	if err := st.AllRecipes(func(r *reassemble.Recipe) error { sizes[r.Target.ID] = r.Target.Size; return nil }); err != nil {
		t.Fatal(err)
	}
	var all []reassemble.Hash
	for h := range sizes {
		all = append(all, h)
	}
	infos, err := st.ObjectInfos(ctx, append(all, reassemble.Hash{0xee}))
	if err != nil || len(infos) != len(all) {
		t.Fatalf("infos of %d of %d objects: %v", len(infos), len(all), err)
	}
	for _, h := range all {
		rs, err := st.Recipes(h)
		if err != nil {
			t.Fatal(err)
		}
		l := reassemble.ListMembers(rs)
		want := reassemble.ObjectInfo{Size: sizes[h]}
		if l != nil {
			want.Lists, want.Analyzer = true, l.Analyzer
		}
		if infos[h] != want {
			t.Errorf("%s: info %+v, want %+v", h, infos[h], want)
		}
		if l == nil {
			if _, err := st.MembersIn(ctx, h, ""); !errors.Is(err, reassemble.ErrNotContainer) {
				t.Errorf("%s: no container, listed: %v", h, err)
			}
			if _, _, err := st.MemberAt(ctx, h, "x"); !errors.Is(err, reassemble.ErrNotContainer) {
				t.Errorf("%s: no container, looked in: %v", h, err)
			}
			continue
		}
		containers++
		members += len(l.Members)
		check(ctx, t, st, h, l)
	}
	return containers, members
}

func check(ctx context.Context, t testing.TB, st Store, h reassemble.Hash, l *reassemble.MemberList) {
	t.Helper()
	var got []reassemble.ListedMember
	var walk func(dir string)
	walk = func(dir string) {
		ls, err := st.MembersIn(ctx, h, dir)
		if err != nil || ls.Analyzer != l.Analyzer {
			t.Fatalf("%s: listing %q: by %q, %v", h, dir, ls.Analyzer, err)
		}
		prefix, seen := "", map[string]bool{}
		if dir != "" {
			prefix = dir + "/"
		}
		for _, m := range ls.Entries {
			name := m.Name
			m.Name = prefix + name
			if !m.Dir {
				got = append(got, m)
				continue
			}
			if m != (reassemble.ListedMember{Name: m.Name, Dir: true}) || seen[name] {
				t.Errorf("%s: directory %+v, seen %v", h, m, seen[name])
			}
			seen[name] = true
			if at, rest, err := st.MemberAt(ctx, h, m.Name); err != nil || rest != "" || !at.Dir && at.Name != m.Name {
				t.Errorf("%s: directory %q found as %+v, %q, %v", h, m.Name, at, rest, err)
			}
			walk(m.Name)
		}
	}
	walk("")
	byPath := func(a, b reassemble.ListedMember) int { return cmp.Compare(a.Name, b.Name) }
	want := slices.Clone(l.Members)
	slices.SortStableFunc(want, byPath)
	slices.SortStableFunc(got, byPath)
	if !slices.Equal(got, want) {
		t.Errorf("%s: walked\n%+v, want\n%+v", h, got, want)
	}
	for i, m := range want {
		if i+1 < len(want) && want[i+1].Name == m.Name {
			continue // the last of a path is found
		}
		if at, rest, err := st.MemberAt(ctx, h, m.Name); err != nil || rest != "" || at != m {
			t.Errorf("%s: %q found as %+v, %q, %v, want %+v", h, m.Name, at, rest, err, m)
		}
		if m.Apart() || m.Name == "" || m.Name[len(m.Name)-1] == '/' {
			continue
		}
		if at, rest, err := st.MemberAt(ctx, h, m.Name+"/in/it"); err != nil || rest != "in/it" || at != m {
			t.Errorf("%s: %q/in/it found as %+v, %q, %v", h, m.Name, at, rest, err)
		}
	}
	for _, dir := range []string{"no such directory", "/no", "no//such"} {
		if _, err := st.MembersIn(ctx, h, dir); !errors.Is(err, reassemble.ErrNotFound) {
			t.Errorf("%s: directory %q: %v", h, dir, err)
		}
		if m, _, err := st.MemberAt(ctx, h, dir); !errors.Is(err, reassemble.ErrNotFound) {
			t.Errorf("%s: path %q: %+v, %v", h, dir, m, err)
		}
	}
}

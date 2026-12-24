// Package listtest checks a store's listings against its recipes.
package listtest

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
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
		l := reassemble.ListMembers(rs).Identify(st.Identity())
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
		checkFiles(ctx, t, st, h, l)
	}
	checkAliases(ctx, t, st, append(all, reassemble.Hash{0xee}))
	checkAbove(ctx, t, st, all)
	checkNames(ctx, t, st, all)
	return containers, members
}

func same(a, b reassemble.ListedMember) bool { return reflect.DeepEqual(a, b) }

// checkFiles is MemberFiles against each member's recipes, looked up one at a time.
func checkFiles(ctx context.Context, t testing.TB, st Store, h reassemble.Hash, l *reassemble.MemberList) {
	t.Helper()
	got, err := st.MemberFiles(ctx, append(slices.Clone(l.Members), reassemble.ListedMember{Name: "d", Dir: true}))
	if err != nil || len(got) != len(l.Members)+1 || !reflect.DeepEqual(got[len(l.Members)], reassemble.MemberFile{}) {
		t.Errorf("%s: %d files of %d members and a directory: %v", h, len(got), len(l.Members), err)
		return
	}
	for i, m := range l.Members {
		want := reassemble.MemberFile{Member: m.Member, Size: m.Size}
		if m.Empty {
			want = reassemble.MemberFile{Data: []byte{}}
		} else {
			peel := func(stops reassemble.Layer, ops ...string) {
				if want.Stopped != reassemble.NoLayer {
					return
				}
				want.Stopped = stops
				if want.Member == (reassemble.Hash{}) {
					return
				}
				rs, err := st.Recipes(want.Member)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range rs {
					if id, _ := r.OpID(); slices.Contains(ops, id.Name) {
						in := r.Inputs[0]
						want = reassemble.MemberFile{Size: in.Size(), Data: in.Data}
						if in.Ref != nil {
							want.Member = in.Ref.ID
						}
						return
					}
				}
			}
			if strings.HasPrefix(m.Kind, "zipcrypto-") {
				peel(reassemble.Encrypted, "zipcrypto")
			}
			if m.Kind == "deflate" || strings.HasPrefix(m.Kind, "zipcrypto-8-") {
				peel(reassemble.Compressed, "preflate", "rankflate", "zlib")
			}
		}
		if !reflect.DeepEqual(got[i], want) {
			t.Errorf("%s: %q (%s) is file %+v, want %+v", h, m.Name, m.Kind, got[i], want)
		}
	}
}

// checkNames is NamesMatching and MembersNamed against a walk of what the recipes list.
func checkNames(ctx context.Context, t testing.TB, st Store, targets []reassemble.Hash) {
	t.Helper()
	ix, ok := st.(reassemble.MemberIndex)
	if !ok {
		return
	}
	if done, err := ix.NamesComplete(); err != nil || !done {
		if err != nil {
			t.Error(err)
		}
		return
	}
	want := map[string][]string{} // the places of each name
	place := func(m reassemble.HeldMember) string { return fmt.Sprintf("%+v", m) }
	for _, h := range targets {
		rs, err := st.Recipes(h)
		if err != nil {
			t.Fatal(err)
		}
		l := reassemble.ListMembers(rs).Identify(st.Identity())
		if l == nil {
			continue
		}
		var walk func(dir string)
		walk = func(dir string) {
			ls, err := l.In(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range ls.Entries {
				name := m.Name
				if dir != "" {
					m.Name = dir + "/" + name
				}
				if m.Apart() || !m.Dir && strings.HasSuffix(m.Name, "/") {
					continue
				}
				want[name] = append(want[name], place(reassemble.HeldMember{Container: h, ListedMember: m}))
				if m.Dir {
					walk(m.Name)
				}
			}
		}
		walk("")
	}
	names := slices.Sorted(maps.Keys(want))
	subs := []string{"", "a", "Z", "ü", "no such name", `"`}
	for i, n := range names {
		if r := []rune(n); i%(len(names)/20+1) == 0 && len(r) >= 3 {
			subs = append(subs, strings.ToUpper(string(r[len(r)-3:])), n)
		}
	}
	for _, sub := range subs {
		var got, holding []string
		if err := ix.NamesMatching(ctx, sub, func(n string) bool { got = append(got, n); return true }); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if strings.Contains(strings.ToLower(n), strings.ToLower(sub)) {
				holding = append(holding, n)
			}
		}
		if slices.Sort(got); !slices.Equal(got, holding) {
			t.Errorf("names with %q: %q, want %q", sub, got, holding)
		}
	}
	for _, some := range [][]string{names, append([]string{"no such name", "TWICE", "F"}, subs...), append(slices.Clone(names), names...), nil} {
		var got, places []string
		if err := ix.MembersNamed(ctx, some, func(m reassemble.HeldMember) bool { got = append(got, place(m)); return true }); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if slices.Contains(some, n) {
				places = append(places, want[n]...)
			}
		}
		slices.Sort(got)
		if slices.Sort(places); !slices.Equal(got, places) {
			t.Errorf("named %q:\n%s\nwant\n%s", some, strings.Join(got, "\n"), strings.Join(places, "\n"))
		}
	}
}

// checkAbove is RefsOfAll, MembershipsOfAll and EncodingsOf of every object a recipe of
// targets names, against RefsOf, what the recipes list, and MemberFiles.
func checkAbove(ctx context.Context, t testing.TB, st Store, targets []reassemble.Hash) {
	t.Helper()
	refs, held, encoded := map[reassemble.Hash][]string{}, map[reassemble.Hash][]reassemble.HeldMember{}, map[reassemble.Hash][]reassemble.EncodedAs{}
	empty := st.Identity().Sum(nil)
	objects := map[reassemble.Hash]bool{{}: true, {0xee}: true, empty: true}
	targets = slices.SortedFunc(slices.Values(targets), func(a, b reassemble.Hash) int { return bytes.Compare(a[:], b[:]) })
	for _, h := range targets {
		objects[h] = true
		rs, err := st.Recipes(h)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			for _, in := range r.Inputs {
				if in.Ref != nil {
					objects[in.Ref.ID] = true
				}
			}
		}
		if l := reassemble.ListMembers(rs).Identify(st.Identity()); l != nil {
			ms := slices.Clone(l.Members)
			slices.SortStableFunc(ms, func(a, b reassemble.ListedMember) int { return cmp.Compare(a.Name, b.Name) })
			for _, m := range ms {
				of := m.Member
				if of == (reassemble.Hash{}) {
					of = m.File
				}
				if of != (reassemble.Hash{}) {
					held[of] = append(held[of], reassemble.HeldMember{Container: h, ListedMember: m})
				}
			}
		}
		fs, err := st.MemberFiles(ctx, []reassemble.ListedMember{{Member: h, Kind: "deflate"}, {Member: h, Kind: "zipcrypto-0-0badcafe-1-1234"}})
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range []reassemble.Layer{reassemble.Compressed, reassemble.Encrypted} {
			if f := fs[i]; f.Stopped == reassemble.NoLayer && f.Data == nil {
				// An old store has recipes it knows no parents by.
				if ps, err := st.Parents(f.Member); err != nil {
					t.Fatal(err)
				} else if !slices.Contains(ps, h) {
					continue
				}
				encoded[f.Member] = append(encoded[f.Member], reassemble.EncodedAs{ID: h, Layer: l})
			}
		}
	}
	hs := slices.Collect(maps.Keys(objects))
	for _, h := range hs {
		names, err := st.RefsOf(h)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) > 0 {
			refs[h] = slices.Sorted(slices.Values(names))
		}
	}
	hs = append(hs, hs...) // one asked for twice is answered once
	if got, err := st.RefsOfAll(ctx, hs); err != nil || !reflect.DeepEqual(got, refs) {
		t.Errorf("refs %q, %v, want %q", got, err, refs)
	}
	ix, ok := st.(reassemble.MemberIndex)
	complete := !ok
	if ok {
		var err error
		if complete, err = ix.MembersComplete(); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.MembershipsOfAll(ctx, hs)
	if !complete { // the empty file's may be behind
		delete(got, empty)
		delete(held, empty)
	}
	if err != nil || !reflect.DeepEqual(got, held) {
		t.Errorf("memberships\n%+v, %v, want\n%+v", got, err, held)
	}
	if got, err := st.MembershipsOfAll(ctx, slices.DeleteFunc(slices.Clone(hs), func(h reassemble.Hash) bool { return h == empty })); err != nil || got[empty] != nil {
		t.Errorf("the empty file's memberships, not asked for: %+v, %v", got[empty], err)
	}
	if got, err := st.EncodingsOf(ctx, hs); err != nil || !reflect.DeepEqual(got, encoded) {
		t.Errorf("encodings %+v, %v, want %+v", got, err, encoded)
	}
	if !ok || !complete {
		return
	}
	for h := range objects {
		each, err := ix.MembershipsOf(h)
		if err != nil {
			t.Fatal(err)
		}
		all := make([]reassemble.Membership, 0, len(each))
		for _, m := range got[h] {
			all = append(all, reassemble.Membership{Container: m.Container, Path: m.Name, Member: m.Member, Size: m.Size, File: m.File})
		}
		slices.SortStableFunc(each, func(a, b reassemble.Membership) int {
			return cmp.Or(bytes.Compare(a.Container[:], b.Container[:]), cmp.Compare(a.Path, b.Path))
		})
		if !slices.Equal(all, each) {
			t.Errorf("%s: memberships %+v, one at a time %+v", h, all, each)
		}
	}
}

// checkAliases is AliasesOf against Aliases, and what is pending against the notes.
func checkAliases(ctx context.Context, t testing.TB, st Store, hs []reassemble.Hash) {
	t.Helper()
	kinds := []reassemble.DigestKind{reassemble.KindSHA256, reassemble.KindMD5, reassemble.KindSHA1}
	got, err := st.AliasesOf(ctx, hs, kinds...)
	if err != nil || len(got) != len(hs)-1 { // the last is of no object
		t.Errorf("aliases of %d of %d objects: %v", len(got), len(hs)-1, err)
	}
	must := func(vs []string, err error) []string {
		if err != nil {
			t.Fatal(err)
		}
		return vs
	}
	made, real := must(st.Note(reassemble.SyntheticNote)), must(st.Note(reassemble.RealNote))
	taken, err := st.AliasKinds()
	opt, oerr := st.OptionalAliasKinds()
	if err != nil || oerr != nil {
		t.Fatal(err, oerr)
	}
	files := map[reassemble.Hash]bool{}
	for _, h := range hs {
		rs, err := st.Recipes(h)
		if err != nil {
			t.Fatal(err)
		}
		if l := reassemble.ListMembers(rs); l != nil {
			for _, m := range l.Members {
				if m.Kind == "" && !strings.HasPrefix(l.Analyzer, "zimage@") {
					files[m.Member] = true
				}
			}
		}
	}
	for _, h := range hs[:len(hs)-1] {
		as, err := st.Aliases(h)
		if err != nil {
			t.Fatal(err)
		}
		syn := slices.Contains(made, h.String()) && !slices.Contains(real, h.String()) && !files[h] && len(must(st.RefsOf(h))) == 0
		want := map[reassemble.DigestKind]string{}
		for _, k := range kinds {
			i := slices.IndexFunc(as, func(a reassemble.Alias) bool { return a.Kind == k })
			switch {
			case i >= 0:
				want[k] = string(as[i].Digest)
			case !syn && string(k) != string(st.Identity()) && (slices.Contains(taken, k) || slices.Contains(opt, k)):
				want[k] = "pending"
			}
		}
		is := map[reassemble.DigestKind]string{}
		for _, a := range got[h].Aliases {
			is[a.Kind] = string(a.Digest)
		}
		for _, k := range got[h].Pending {
			is[k] = "pending"
		}
		if !maps.Equal(is, want) || len(got[h].Aliases)+len(got[h].Pending) != len(want) {
			t.Errorf("%s: aliases %q, want %q", h, is, want)
		}
	}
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
			if !same(m, reassemble.ListedMember{Name: m.Name, Dir: true}) || seen[name] {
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
	if !slices.EqualFunc(got, want, same) {
		t.Errorf("%s: walked\n%+v, want\n%+v", h, got, want)
	}
	for i, m := range want {
		if i+1 < len(want) && want[i+1].Name == m.Name {
			continue // the last of a path is found
		}
		if at, rest, err := st.MemberAt(ctx, h, m.Name); err != nil || rest != "" || !same(at, m) {
			t.Errorf("%s: %q found as %+v, %q, %v, want %+v", h, m.Name, at, rest, err, m)
		}
		if m.Apart() || m.Name == "" || m.Name[len(m.Name)-1] == '/' {
			continue
		}
		if at, rest, err := st.MemberAt(ctx, h, m.Name+"/in/it"); err != nil || rest != "in/it" || !same(at, m) {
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

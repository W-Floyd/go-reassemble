package reassemble_test

import (
	"cmp"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// TestMembersMatching searches a container's members with and without those kept inline, of
// one recipe, then of another in its place.
func TestMembersMatching(t *testing.T) {
	eachPlanStore(t, func(t *testing.T, st reassemble.Store) {
		mi := st.(reassemble.MemberIndex)
		target := reassemble.Target{ID: reassemble.Hash{1}, Size: 100}
		big := reassemble.RefTo(reassemble.Hash{2}, 50)
		old := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: target, Op: "splice@1", Params: []byte(`{"a":1}`),
			Inputs: []reassemble.InputSpec{big, {Data: []byte("seven b")}, {Data: []byte("ten  bytes")}},
			Meta: &reassemble.Meta{Analyzer: "ext4@4",
				Entries: []reassemble.Entry{{Input: 0, Path: "etc/Smaller/big"}, {Input: 1, Path: "etc/small"}, {Input: 2, Path: "Été"}},
				Empty:   []reassemble.EmptyFile{{Path: "etc/small.lock"}}}}
		without := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: target, Op: "splice@1", Params: []byte(`{"b":1}`),
			Inputs: []reassemble.InputSpec{big},
			Meta:   &reassemble.Meta{Analyzer: "ext4@4", Entries: []reassemble.Entry{{Input: 0, Path: "etc/Smaller/big"}}}}
		type found struct {
			path string
			size int64
		}
		object, lock := found{"etc/Smaller/big", 50}, found{"etc/small.lock", 0}
		small, fr := found{"etc/small", 7}, found{"Été", 10}
		tests := []struct {
			name             string
			sub              string
			min, max         int64
			objects, inlined []found // without Inline, and what it adds
		}{
			{"three characters or more", "SMALL", 0, -1, []found{object, lock}, []found{small}},
			{"inline alone", "tc/small", 1, -1, []found{object}, []found{small}},
			{"fewer", "sm", 0, -1, []found{object, lock}, []found{small}},
			{"not ASCII", "é", 0, -1, nil, []found{fr}},
			{"not ASCII, three", "éTé", 0, -1, nil, []found{fr}},
			{"any, by size", "", 0, -1, []found{object, lock}, []found{fr, small}},
			{"any, of the size kept", "", 7, 7, nil, []found{small}},
			{"any, under it", "", 1, 6, nil, nil},
			{"any, over it", "", 8, 49, nil, []found{fr}},
			{"by name, of the size kept", "small", 7, 7, nil, []found{small}},
			{"by name, over it", "small", 8, 49, nil, nil},
			{"no such", "smallest", 0, -1, nil, nil},
		}
		check := func(when string, has func(found) bool) {
			t.Helper()
			for _, tt := range tests {
				for _, inline := range []bool{false, true} {
					want := slices.Clone(tt.objects)
					if inline {
						want = append(want, tt.inlined...)
					}
					want = slices.DeleteFunc(want, func(f found) bool { return !has(f) })
					var got []found
					if err := mi.MembersMatching(reassemble.MemberQuery{Sub: tt.sub, MinSize: tt.min, MaxSize: tt.max, Inline: inline}, func(m reassemble.Membership) bool {
						if m.Container != target.ID || (m.Member == big.Ref.ID) != (m.Path == object.path) || m.Path != object.path && m.Member != (reassemble.Hash{}) {
							t.Errorf("%s, %s: %+v", when, tt.name, m)
						}
						got = append(got, found{m.Path, m.Size})
						return true
					}); err != nil {
						t.Fatal(err)
					}
					bySize := func(a, b found) int { return cmp.Compare(b.size, a.size) } // no two alike
					if slices.SortFunc(want, bySize); tt.sub != "" {
						slices.SortFunc(got, bySize)
					}
					if !slices.Equal(got, want) {
						t.Errorf("%s, %s, inline %v: found %v, want %v", when, tt.name, inline, got, want)
					}
				}
			}
			if ok, err := mi.MembersComplete(); !ok || err != nil {
				t.Errorf("%s: complete: %v, %v", when, ok, err)
			}
			if ms, err := mi.MembershipsOf(reassemble.Hash{}); len(ms) != 0 || err != nil {
				t.Errorf("%s: memberships of none: %v, %v", when, ms, err)
			}
		}
		id, err := st.PutRecipe(old)
		if err != nil {
			t.Fatal(err)
		}
		check("put", func(found) bool { return true })
		if _, err := st.PutRecipe(without); err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteRecipe(target.ID, id); err != nil {
			t.Fatal(err)
		}
		check("replaced", func(f found) bool { return f == object })
	})
}

package reassemble

import (
	"fmt"
	"reflect"
	"testing"
)

func TestFilesOf(t *testing.T) {
	h := func(b byte) Hash { return Hash{b} }
	recipes := map[Hash][]*Recipe{}
	rebuilt := func(target byte, op string, by int, in InputSpec) {
		recipes[h(target)] = append(recipes[h(target)], &Recipe{Target: Target{ID: h(target), Size: 9}, Op: op, Inputs: []InputSpec{in}, Meta: &Meta{Analyzer: fmt.Sprint("a@", by)}})
	}
	rebuilt(1, "zipcrypto@1", 1, RefTo(h(2), 20))
	rebuilt(2, "splice@1", 1, RefTo(h(9), 90)) // how it is stored, not what it is of
	rebuilt(2, "rankflate@2", 1, RefTo(h(3), 30))
	rebuilt(4, "zlib@1", 1, InputSpec{Data: []byte("kept")})
	rebuilt(5, "zipcrypto@1", 1, RefTo(h(6), 60))
	rebuilt(7, "preflate@1", 2, RefTo(h(3), 30))
	rebuilt(7, "preflate@1", 3, RefTo(h(8), 80))
	rebuilt(7, "preflate@1", 1, RefTo(h(9), 90))
	rebuilt(10, "adpcm5@1", 1, RefTo(h(11), 110))
	const locked = "zipcrypto-%d-0badcafe-100-1234"
	for _, tt := range []struct {
		name string
		m    ListedMember
		want MemberFile
	}{
		{"file", ListedMember{Member: h(2), Size: 9}, MemberFile{Member: h(2), Size: 9}},
		{"directory", ListedMember{Dir: true}, MemberFile{}},
		{"empty", ListedMember{Empty: true}, MemberFile{Data: []byte{}}},
		{"empty, deflated", ListedMember{Member: h(2), Size: 2, Kind: "deflate", Empty: true}, MemberFile{Data: []byte{}}},
		{"inline, an older build's", ListedMember{Size: 1}, MemberFile{Size: 1}},
		{"deflate", ListedMember{Member: h(2), Size: 9, Kind: "deflate"}, MemberFile{Member: h(3), Size: 30}},
		{"of bytes in the recipe", ListedMember{Member: h(4), Size: 9, Kind: "deflate"}, MemberFile{Size: 4, Data: []byte("kept")}},
		{"by the latest version", ListedMember{Member: h(7), Size: 9, Kind: "deflate"}, MemberFile{Member: h(8), Size: 80}},
		{"speech", ListedMember{Member: h(10), Size: 9, Kind: "adpcm5/22050"}, MemberFile{Member: h(11), Size: 110}},
		{"speech kept", ListedMember{Member: h(2), Size: 9, Kind: "adpcm5/22050"}, MemberFile{Member: h(2), Size: 9, Stopped: Compressed}},
		{"stream kept", ListedMember{Member: h(3), Size: 9, Kind: "deflate"}, MemberFile{Member: h(3), Size: 9, Stopped: Compressed}},
		{"other method", ListedMember{Member: h(2), Size: 9, Kind: "zip-method-12"}, MemberFile{Member: h(2), Size: 9, Stopped: Compressed}},
		{"both layers", ListedMember{Member: h(1), Size: 9, Kind: fmt.Sprintf(locked, 8)}, MemberFile{Member: h(3), Size: 30}},
		{"encrypted only", ListedMember{Member: h(1), Size: 9, Kind: fmt.Sprintf(locked, 0)}, MemberFile{Member: h(2), Size: 20}},
		{"decrypted, stream kept", ListedMember{Member: h(5), Size: 9, Kind: fmt.Sprintf(locked, 8)}, MemberFile{Member: h(6), Size: 60, Stopped: Compressed}},
		{"decrypted, other method", ListedMember{Member: h(5), Size: 9, Kind: fmt.Sprintf(locked, 12)}, MemberFile{Member: h(6), Size: 60, Stopped: Compressed}},
		{"locked", ListedMember{Member: h(2), Size: 9, Kind: fmt.Sprintf(locked, 8)}, MemberFile{Member: h(2), Size: 9, Stopped: Encrypted}},
		{"AES", ListedMember{Member: h(2), Size: 9, Kind: "zip-encrypted"}, MemberFile{Member: h(2), Size: 9, Stopped: Encrypted}},
		{"kind of no layer", ListedMember{Member: h(2), Size: 9, Kind: "sqlite-blobs"}, MemberFile{Member: h(2), Size: 9}},
	} {
		// Twice, as one object may be two members.
		got, err := FilesOf([]ListedMember{tt.m, {Member: h(1), Size: 9, Kind: fmt.Sprintf(locked, 8)}, tt.m}, func(hs []Hash, fn func(Hash, []*Recipe)) error {
			for _, h := range hs {
				if rs := recipes[h]; rs != nil {
					fn(h, rs)
				}
			}
			return nil
		})
		if want := []MemberFile{tt.want, {Member: h(3), Size: 30}, tt.want}; err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v, want %+v", tt.name, got, err, want)
		}
	}
}

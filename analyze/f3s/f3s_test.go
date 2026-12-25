package f3s_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	. "github.com/W-Floyd/go-reassemble/internal/f3stest"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

func TestF3S(t *testing.T) {
	const unit = 4096
	a, b, c := noise(1, 3*unit), noise(2, 501), noise(3, unit)
	type want map[string]string // mode and content
	is := func(mode string, b []byte) string { return mode + " " + string(b) }
	three := func(m *Image) { m.File("a", a); m.File("b", b); m.File("c", c) }
	abc := want{"a": is("644", a), "b": is("644", b), "c": is("644", c)}
	mounted := func(at string) func(*Image) { return func(m *Image) { three(m); m.Mount = at } }
	under := func(at string) want {
		w := want{}
		for p, s := range abc {
			w[at+p] = s
		}
		return w
	}

	// In three's first unit, extents 0 and 1 are its headers, 2 the boot record, 3 the root,
	// 4 to 6 the entries of a, b and c, and 7, the last, the start of a.
	be := binary.BigEndian
	const boot, root = 0x28, 0x40
	header := func(i int) int { return unit - 32*(i+1) }
	data := func(b []byte, i int) int { return 4 * int(be.Uint16(b[header(i)+20:])) }
	set := func(at int, v string) func([]byte) []byte {
		return func(b []byte) []byte { copy(b[at:], v); return b }
	}
	inExtent := func(i, at int, v string) func([]byte) []byte {
		return func(b []byte) []byte { copy(b[data(b, i)+at:], v); return b }
	}
	// status sets the three of extent i.
	status := func(i int, v uint32) func([]byte) []byte {
		return func(b []byte) []byte {
			for k := range 3 {
				be.PutUint32(b[header(i)+4*k:], v)
			}
			return b
		}
	}
	const next = 24
	for _, tt := range []struct {
		name string
		make func(*Image)
		edit func([]byte) []byte
		want want
		err  string // logged, if it is refused
	}{
		{name: "files", make: three, want: abc},
		{name: "larger units", make: func(m *Image) { three(m); m.Log = 18 }, want: abc},
		{name: "an extent of nearly 64 KiB", make: func(m *Image) { m.File("a", noise(4, 200_000)); m.Log = 18 }, want: want{"a": is("644", noise(4, 200_000))}},
		{name: "tree", make: func(m *Image) {
			m.File("d/e/f/b", b)
			m.File("d/none", nil)
			m.Dir("d/void")
			m.Symlink("d/link", "e/f/b")
			m.File("top", c)
		}, want: want{"d/e/f/b": is("644", b), "d/none": "644 ", "top": is("644", c)}},
		{name: "padded names", make: func(m *Image) { three(m); m.File("four", b); m.File("fives", c); m.Pad = 0x5a },
			want: want{"a": is("644", a), "b": is("644", b), "c": is("644", c), "four": is("644", b), "fives": is("644", c)}},
		{name: "mounted at a name", make: mounted("/name"), want: under("name/")},
		{name: "mounted at a path", make: mounted("/name/sub"), want: under("name/sub/")},
		{name: "units out of order", make: func(m *Image) { three(m); m.Order = []int{3, 0, 4, 1, 2} }, want: abc},
		{name: "a spare that is first", make: three, edit: func(b []byte) []byte { return slices.Concat(b[len(b)-unit:], b[:len(b)-unit]) }, want: abc},
		{name: "files of one content", make: func(m *Image) { m.File("a", a); m.File("a2", a) }, want: want{"a": is("644", a), "a2": is("644", a)}},
		{name: "a directory of several units", make: func(m *Image) {
			for i := range 200 {
				m.File(fmt.Sprintf("%03d", i), noise(byte(i), 20))
			}
		}, want: func() want {
			w := want{}
			for i := range 200 {
				w[fmt.Sprintf("%03d", i)] = is("644", noise(byte(i), 20))
			}
			return w
		}()},
		// An unreachable extent, of a's file: a's entry is then a placeholder.
		{name: "an extent nothing reaches", make: three, edit: set(header(4)+22, "\x00\x00"), want: want{"b": abc["b"], "c": abc["c"]}},

		{name: "no files", make: func(m *Image) { m.Dir("d"); m.Symlink("l", "d") }, err: "no regular files"},
		{name: "empty files only", make: func(m *Image) { m.File("a", nil) }, err: "no regular files"},
		{name: "little-endian", make: three, edit: set(0, "\x10\x00L"), err: "little-endian"},
		{name: "units of 2 bytes", make: three, edit: set(4, "\x00\x01"), err: "units of 1<<1 bytes"},
		{name: "units of 1<<65535 bytes", make: three, edit: set(4, "\xff\xff"), err: "units of 1<<65535 bytes"},
		{name: "a unit of another size", make: three, edit: set(unit+4, "\x00\x0d"), err: "unit 1 has the header 001042ff000d"},
		{name: "a unit of another boot record", make: three, edit: set(unit+15, "\x03"), err: "unit 1 has the header 001042ff000c"},
		{name: "another version", make: three, edit: set(boot+2, "\x02"), err: "version 2.0"},
		{name: "another minor version", make: three, edit: set(boot+3, "\x01"), err: "version 3.1"},
		{name: "another magic", make: three, edit: set(boot+4, "X"), err: "no boot record"},
		{name: "two spares said", make: three, edit: set(boot+16, "\x00\x02"), err: "2 spare units"},
		{name: "another alignment", make: three, edit: set(boot+18, "\x00\x03"), err: "aligned to 1<<3 bytes"},
		{name: "part of an image", make: three, edit: set(boot+13, "\x01"), err: "units from 1 on"},
		{name: "a unit too many", make: three, edit: func(b []byte) []byte { return append(b, b[len(b)-unit:]...) }, err: "is a second spare"},
		{name: "a unit too many said", make: three, edit: set(boot+14, "\x00\x07"), err: "7 units from 0 on, in an image of 6"},
		{name: "cut by a unit", make: three, edit: func(b []byte) []byte { return b[:len(b)-unit] }, err: "is logical unit 5, there twice or not of 4"},
		{name: "cut in a unit", make: three, edit: func(b []byte) []byte { return b[:len(b)-1] }, err: "24575 bytes, in units of 4096"},
		{name: "bytes after it", make: three, edit: func(b []byte) []byte { return append(b, 0xff) }, err: "24577 bytes, in units of 4096"},
		{name: "a logical unit twice", make: three, edit: set(unit+0x12, "\x00\x03"), err: "unit 2 is logical unit 3, there twice"},
		{name: "a logical unit missing", make: three, edit: set(unit+0x12, "\x00\x09"), err: "unit 1 is logical unit 9"},
		{name: "logical unit 0", make: three, edit: set(unit+0x12, "\x00\x00"), err: "unit 1 is logical unit 0"},
		{name: "no spare", make: three, edit: func(b []byte) []byte {
			b = b[:len(b)-unit]
			copy(b[3*unit+0x10:], strings.Repeat("\xff", 0x18))
			return b
		}, err: "unit 3 is a second spare, or one of"},

		{name: "statuses that differ", make: three, edit: set(header(5)+4+3, "\x3e"), err: "extent 5 has the statuses"},
		{name: "an unknown status", make: three, edit: status(5, 0xfe2c), err: "extent 5 has the status 0xfe2c"},
		{name: "a status over 16 bits", make: three, edit: status(5, 0x1fe3c), err: "extent 5 has the status 0x1fe3c"},
		{name: "a status of no type", make: three, edit: status(5, 0xfc3c), err: "extent 5 has the status 0xfc3c"},
		{name: "a status of no next, and one", make: three, edit: status(5, 0xfe3e), err: "extent 5 has the status 0xfe3e, and 1:6 next"},
		{name: "a status of a next, and none", make: three, edit: status(6, 0xfe3c), err: "extent 6 has the status 0xfe3c, and 65535:65535 next"},
		{name: "a superseded extent", make: three, edit: set(header(5)+28, "\x00\x01\x00\x06"), err: "extent 5 is superseded"},
		{name: "a reserved byte set", make: three, edit: set(header(5)+12, "\x00"), err: "extent 5 has 00ffffffffffff00 before its offset"},
		{name: "an offset past 16 bits", make: three, edit: set(header(5)+19, "\x01"), err: "extent 5 has ffffffffffffff01 before its offset"},
		{name: "no last extent", make: three, edit: status(7, 0xff3c), err: "extent 8 has the status"},
		{name: "headers down to the start", make: three, edit: func(b []byte) []byte {
			for i := 7; i < unit/32; i++ {
				copy(b[header(i):], b[header(5):header(4)])
			}
			copy(b, "\x00\x10B\xff\x00\x0c\xff\xff\x00\x00\x00\x00\x00\x01\x00\x02")
			return b
		}, err: "no last extent"},

		{name: "a next out of its unit", make: three, edit: set(header(5)+next, "\x00\x01\x00\x08"), err: "no extent 1:8"},
		{name: "a next in no unit", make: three, edit: set(header(5)+next, "\x00\x06\x00\x02"), err: "no extent 6:2"},
		{name: "a next in unit 0", make: three, edit: set(header(5)+next, "\x00\x00\x00\x02"), err: "no extent 0:2"},
		{name: "a chain that loops", make: three, edit: set(header(5)+next, "\x00\x01\x00\x04"), err: "extent 1:4 is reached twice"},
		{name: "an extent of itself", make: three, edit: set(header(5)+next, "\x00\x01\x00\x05"), err: "extent 1:5 is reached twice"},
		{name: "two files of one extent", make: three, edit: inExtent(5, 4, "\x00\x01\x00\x07"), err: "b: extent 1:7 is reached twice"},
		{name: "a directory in itself", make: func(m *Image) { three(m); m.Dir("d") }, edit: func(b []byte) []byte {
			copy(b[data(b, 7)+4:], "\x00\x01\x00\x04")
			return b
		}, err: "d: extent 1:4 is reached twice"},
		{name: "a file of a directory's extents", make: three, edit: inExtent(4, 4, "\x00\x01\x00\x05"), err: "a: extent 1:5 is of type 2, not 3"},
		{name: "a directory of data", make: three, edit: set(header(5)+next, "\x00\x01\x00\x07"), err: "extent 1:7 is of type 3, not 2"},
		{name: "a boot record that is an entry", make: three, edit: func(b []byte) []byte {
			for u := range len(b) / unit {
				b[u*unit+15] = 3
			}
			return b
		}, err: "the boot record: extent 1:3 is of type 2, not 1"},
		{name: "a root that is a system extent", make: three, edit: set(boot+20, "\x00\x01\x00\x01"), err: "the root: extent 1:1 is of type 1, not 2"},

		{name: "extents that overlap", make: three, edit: func(b []byte) []byte {
			be.PutUint16(b[header(5)+20:], uint16(data(b, 4)/4+1))
			return b
		}, err: "unit 0: extents overlap at"},
		{name: "an extent into the headers", make: three, edit: func(b []byte) []byte {
			be.PutUint16(b[header(7)+22:], be.Uint16(b[header(7)+22:])+1)
			return b
		}, err: "unit 0: extent 7 runs into the headers"},
		{name: "an extent past its unit", make: three, edit: set(header(7)+20, "\xff\xff"), err: "unit 0: extent 7 runs into the headers"},
		{name: "an extent in the unit's header", make: three, edit: set(header(5)+20, "\x00\x04"), err: "extent 5 is in the unit's header"},

		{name: "a name up", make: func(m *Image) { three(m); m.File("@@", b) }, edit: rename("@@\x00", "..\x00"), err: `a file named ".."`},
		{name: "a name of its directory", make: func(m *Image) { three(m); m.File("@", b) }, edit: rename("@\x00", ".\x00"), err: `a file named "."`},
		{name: "a name that is a path", make: func(m *Image) { three(m); m.File("x@@y", b) }, edit: rename("x@@y", "x/.y"), err: `a file named "x/.y"`},
		{name: "a name with a NUL", make: func(m *Image) { three(m); m.File("x@@y", b) }, edit: rename("x@@y", "x@\x00y"), err: `the name "x@\x00y\x00"`},
		{name: "a name with no NUL", make: func(m *Image) { three(m); m.File("x@@", b) }, edit: rename("x@@\x00", "x@@@"), err: `the name "x@@@"`},
		{name: "an empty name", make: three, edit: inExtent(5, 2, "\x00\x01\x00\x00\x00\x00\x00"), err: `a file named ""`},
		{name: "a name of no length", make: three, edit: inExtent(5, 2, "\x00\x00"), err: "has a name of 0"},
		{name: "a name longer than its entry", make: three, edit: inExtent(5, 2, "\xff\xff"), err: "has a name of 65535"},
		{name: "another entry's size", make: three, edit: inExtent(5, 0, "\x00\x09"), err: "no directory entry"},
		{name: "another stat's size", make: three, edit: inExtent(5, 12, "\x00\x15"), err: "the directory entry at"},
		{name: "a device", make: three, edit: inExtent(5, 14, "\x21\xa4"), err: "b: a file of type 2"},
		{name: "a root of no slash", make: mounted("name"), err: `a root named "name"`},
		{name: "a root up", make: mounted("/name/.."), err: `a root named "/name/.."`},
		{name: "a root of two slashes", make: mounted("//name"), err: `a root named "//name"`},
		{name: "a root that is a file", make: three, edit: set(root+8+4+2, "\x81\xa4"), err: "the root is no directory"},
		{name: "directories 600 deep", make: func(m *Image) { m.File(strings.Repeat("d/", 600)+"a", a) }, err: "directories 513 deep"},
		{name: "long paths", make: func(m *Image) {
			at := strings.Repeat(strings.Repeat("d", 255)+"/", 500)
			for i := range 600 {
				m.File(at+fmt.Sprint(i), b[:1])
			}
			m.Log = 16
		}, err: "too many names"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var m Image
			tt.make(&m)
			img := m.Bytes()
			if tt.edit != nil {
				img = tt.edit(img)
			}
			var mu sync.Mutex
			var logged []string
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(func(f string, args ...any) {
				mu.Lock()
				defer mu.Unlock()
				logged = append(logged, fmt.Sprintf(f, args...))
			}))
			defer ar.Close()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(img), reassemble.Hint{Path: "x.img"})
			if err != nil {
				t.Fatal(err)
			}
			build := func(h reassemble.Hash) []byte {
				var got bytes.Buffer
				if err := ar.Build(ctx, h, &got); err != nil {
					t.Error(err)
				}
				return got.Bytes()
			}
			if !bytes.Equal(build(d.ID), img) {
				t.Error("rebuilt otherwise")
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == nil {
				if len(rs) != 0 {
					t.Errorf("recipe %+v", rs[0])
				}
				if tt.err == "" || !slices.ContainsFunc(logged, func(s string) bool { return strings.Contains(s, tt.err) }) {
					t.Errorf("logged %.600q, want %q", logged, tt.err)
				}
				return
			}
			if len(rs) != 1 || rs[0].Op != "splice@1" || rs[0].Meta.Analyzer != "f3s@1" {
				t.Fatalf("recipes %+v, logged %q", rs, logged)
			}
			optest.RandomRanges(t, ar, d.ID, img, 1, 32)
			got, metadata := want{}, 0
			for _, e := range rs[0].Meta.Entries {
				if e.Kind == "" {
					got[e.Path] = is(e.Mode, build(rs[0].Inputs[e.Input].Ref.ID))
				} else if metadata++; e.Path != "x.img#f3s-metadata" || e.Kind != "f3s-metadata" {
					t.Errorf("lists %+v", e)
				}
			}
			for _, e := range rs[0].Meta.Empty {
				got[e.Path] = is(e.Mode, nil)
			}
			if !maps.Equal(got, tt.want) || metadata != 1 || len(rs[0].Meta.Entries)+len(rs[0].Meta.Empty) != len(tt.want)+1 {
				t.Errorf("files %q, want %q, or not as they hold", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(tt.want)))
			}
		})
	}
}

// rename changes a name in b.
func rename(from, to string) func([]byte) []byte {
	return func(b []byte) []byte {
		copy(b[bytes.Index(b, []byte(from)):], to)
		return b
	}
}

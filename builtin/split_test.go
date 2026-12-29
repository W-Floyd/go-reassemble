package builtin

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	izlib "github.com/W-Floyd/go-reassemble/internal/zlib"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// splitOpts are how splitZip writes one: Info-ZIP cuts only at its part size, and never in a
// header.
type splitOpts struct {
	stored    bool
	zip64     bool // every value that may be is in the zip64 fields and records
	described bool // sizes and CRC after the data
	method    uint16
	flags     uint16
	comment   string
	parts     int // said to be, if not as many as there are
	// record edits a directory entry before it is written.
	record func(i int, h []byte)
}

// splitMarks are where splitZip's records start.
type splitMarks struct {
	header, data, next []int
	dir, dirEntry2     int
	end64, end         int
}

// splitZip is fs as a zip made in parts, cut where cuts says.
func splitZip(fs []file, o splitOpts, cuts func(m splitMarks, size int) []int) [][]byte {
	le := binary.LittleEndian
	type rec struct {
		crc          uint32
		csize, usize int
	}
	var m splitMarks
	b := []byte("PK\x07\x08")
	recs := make([]rec, len(fs))
	method := o.method
	if !o.stored && method == 0 {
		method = 8
	}
	flags := o.flags
	if o.described {
		flags |= 8
	}
	for i, f := range fs {
		data := f.data
		if method == 8 {
			z, err := izlib.Deflate(nil, data, izlib.Default)
			if err != nil {
				panic(err)
			}
			data = z[2 : len(z)-4]
		}
		r := rec{crc32.ChecksumIEEE(f.data), len(data), len(f.data)}
		recs[i] = r
		m.header = append(m.header, len(b))
		h := make([]byte, 30)
		copy(h, "PK\x03\x04")
		le.PutUint16(h[4:], 45)
		le.PutUint16(h[6:], flags)
		le.PutUint16(h[8:], method)
		le.PutUint32(h[10:], 0x5c9d8ad7)
		var extra []byte
		if !o.described {
			le.PutUint32(h[14:], r.crc)
		}
		if o.zip64 {
			le.PutUint64(h[18:], 1<<64-1)
			extra = []byte{1, 0, 16, 0}
			u, c := r.usize, r.csize
			if o.described {
				u, c = 0, 0
			}
			extra = le.AppendUint64(le.AppendUint64(extra, uint64(u)), uint64(c))
		} else if !o.described {
			le.PutUint32(h[18:], uint32(r.csize))
			le.PutUint32(h[22:], uint32(r.usize))
		}
		le.PutUint16(h[26:], uint16(len(f.name)))
		le.PutUint16(h[28:], uint16(len(extra)))
		b = append(append(append(b, h...), f.name...), extra...)
		m.data = append(m.data, len(b))
		b = append(b, data...)
		if o.described {
			b = le.AppendUint32(append(b, "PK\x07\x08"...), r.crc)
			if o.zip64 {
				b = le.AppendUint64(le.AppendUint64(b, uint64(r.csize)), uint64(r.usize))
			} else {
				b = le.AppendUint32(le.AppendUint32(b, uint32(r.csize)), uint32(r.usize))
			}
		}
		m.next = append(m.next, len(b))
	}
	m.dir = len(b)
	each := func(f file) int {
		if o.zip64 {
			return 46 + len(f.name) + 32
		}
		return 46 + len(f.name)
	}
	m.end64 = m.dir
	for i, f := range fs {
		if i == 1 {
			m.dirEntry2 = m.end64
		}
		m.end64 += each(f)
	}
	m.end = m.end64
	if o.zip64 {
		m.end += 56 + 20
	}
	size := m.end + 22 + len(o.comment)
	at := append(append([]int{0}, cuts(m, size)...), size)
	parts := len(at) - 1
	place := func(pos int) (disk, off int) { // the part pos is in
		disk = max(0, sortedIndex(at, pos))
		return disk, pos - at[disk]
	}
	said := parts
	if o.parts != 0 {
		said = o.parts
	}
	for i, f := range fs {
		r := recs[i]
		disk, off := place(m.header[i])
		h := make([]byte, 46)
		copy(h, "PK\x01\x02")
		le.PutUint16(h[4:], 45)
		le.PutUint16(h[6:], 45)
		le.PutUint16(h[8:], flags)
		le.PutUint16(h[10:], method)
		le.PutUint32(h[12:], 0x5c9d8ad7)
		le.PutUint32(h[16:], r.crc)
		le.PutUint16(h[28:], uint16(len(f.name)))
		var extra []byte
		if o.zip64 {
			le.PutUint64(h[20:], 1<<64-1)
			le.PutUint32(h[42:], 1<<32-1)
			le.PutUint16(h[34:], 1<<16-1)
			extra = []byte{1, 0, 28, 0}
			for _, v := range []int{r.usize, r.csize, off} {
				extra = le.AppendUint64(extra, uint64(v))
			}
			extra = le.AppendUint32(extra, uint32(disk))
		} else {
			le.PutUint32(h[20:], uint32(r.csize))
			le.PutUint32(h[24:], uint32(r.usize))
			le.PutUint16(h[34:], uint16(disk))
			le.PutUint32(h[42:], uint32(off))
		}
		le.PutUint16(h[30:], uint16(len(extra)))
		if o.record != nil {
			o.record(i, h)
		}
		b = append(append(append(b, h...), f.name...), extra...)
	}
	dirDisk, dirOff := place(m.dir)
	end := append([]byte("PK\x05\x06"), make([]byte, 18)...)
	if o.zip64 {
		e := append([]byte("PK\x06\x06"), make([]byte, 52)...)
		le.PutUint64(e[4:], 44)
		le.PutUint32(e[16:], uint32(said-1))
		le.PutUint32(e[20:], uint32(dirDisk))
		le.PutUint64(e[24:], uint64(len(fs)))
		le.PutUint64(e[32:], uint64(len(fs)))
		le.PutUint64(e[40:], uint64(m.end64-m.dir))
		le.PutUint64(e[48:], uint64(dirOff))
		l := append([]byte("PK\x06\x07"), make([]byte, 16)...)
		disk, off := place(m.end64)
		le.PutUint32(l[4:], uint32(disk))
		le.PutUint64(l[8:], uint64(off))
		le.PutUint32(l[16:], uint32(said))
		b = append(append(b, e...), l...)
		for i := 4; i < 20; i++ {
			end[i] = 0xff
		}
	} else {
		le.PutUint16(end[4:], uint16(said-1))
		le.PutUint16(end[6:], uint16(dirDisk))
		le.PutUint16(end[8:], uint16(len(fs)))
		le.PutUint16(end[10:], uint16(len(fs)))
		le.PutUint32(end[12:], uint32(m.end64-m.dir))
		le.PutUint32(end[16:], uint32(dirOff))
	}
	le.PutUint16(end[20:], uint16(len(o.comment)))
	b = append(append(b, end...), o.comment...)
	if len(b) != size {
		panic("splitZip: laid out otherwise")
	}
	var out [][]byte
	for i := range parts {
		out = append(out, b[at[i]:at[i+1]:at[i+1]])
	}
	return out
}

// sortedIndex is the last of at, ascending, that is not past pos.
func sortedIndex(at []int, pos int) int {
	i, found := slices.BinarySearch(at, pos)
	if found {
		return min(i, len(at)-2)
	}
	return i - 1
}

func every(n int) func(splitMarks, int) []int {
	return func(_ splitMarks, size int) (at []int) {
		for i := n; i < size; i += n {
			at = append(at, i)
		}
		return at
	}
}

// splitNames names parts as Info-ZIP does.
func splitNames(stem string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s.z%02d", stem, i+1)
	}
	out[n-1] = stem + ".zip"
	return out
}

// infoZipSplit is fs in parts of 64 KiB, the least it makes, by Info-ZIP: zip -s 64k x.zip FILES.
func infoZipSplit(t *testing.T, fs []file, flags ...string) [][]byte {
	t.Helper()
	dir := t.TempDir()
	args := append(append([]string{"-q", "-X", "-s", "64k"}, flags...), "x.zip")
	for _, f := range fs {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, 0o644); err != nil {
			t.Fatal(err)
		}
		args = append(args, f.name)
	}
	cmd := exec.Command("zip", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("zip: %v: %s", err, out)
	}
	zs, _ := filepath.Glob(filepath.Join(dir, "x.z[0-9]*"))
	var out [][]byte
	for _, name := range splitNames(filepath.Join(dir, "x"), len(zs)+1) {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// TestJoinSplit: a split zip's parts are joined, by Join as given or by a rescan of their
// names, only if they are all of one zip, in order; and then stored once, as what it holds.
func TestJoinSplit(t *testing.T) {
	inner := makeTar([]file{{"bin/tool", rnd(300, 90_000)}, {"notes", text(301, 200_000)}})
	one := []file{{"x.tar", inner}}
	some := []file{{"a.txt", text(302, 150_000)}, {"b.bin", rnd(303, 40_000)}, {"c.txt", text(304, 90_000)}}
	other := []file{{"a.txt", text(305, 150_000)}, {"b.bin", rnd(306, 40_000)}, {"c.txt", text(307, 90_000)}}
	stored := splitOpts{stored: true}
	good := splitZip(some, stored, every(30_000)) // ten parts, those in the middle of content alone
	alien := splitZip(other, stored, every(30_000))
	def, defAlien := splitZip(one, splitOpts{}, every(30_000)), splitZip([]file{{"x.tar", makeTar([]file{{"bin/tool", rnd(309, 90_000)}, {"notes", text(301, 200_000)}})}}, splitOpts{}, every(30_000))
	swap := func(ps [][]byte, i, j int) [][]byte {
		ps = slices.Clone(ps)
		ps[i], ps[j] = ps[j], ps[i]
		return ps
	}
	with := func(ps [][]byte, i int, b []byte) [][]byte {
		ps = slices.Clone(ps)
		ps[i] = b
		return ps
	}
	at := func(pos func(m splitMarks) []int) func(splitMarks, int) []int {
		return func(m splitMarks, _ int) []int { return pos(m) }
	}
	last := len(good) - 1
	plain := bytes.Join(splitZip(some, splitOpts{stored: true, parts: 1}, func(splitMarks, int) []int { return nil }), nil)

	type test struct {
		name  string
		parts [][]byte
		want  []file
		no    string // of Join's refusal
	}
	tests := []test{
		{name: "one entry", parts: def, want: one},
		{name: "one entry, stored", parts: splitZip(one, stored, every(100_000)), want: one},
		{name: "one entry, zip64", parts: splitZip(one, splitOpts{zip64: true}, every(30_000)), want: one},
		{name: "several entries", parts: good, want: some},
		{name: "several entries, deflated, zip64", parts: splitZip(some, splitOpts{zip64: true}, every(30_000)), want: some},
		{name: "descriptors", parts: splitZip(some, splitOpts{described: true}, every(30_000)), want: some},
		{name: "descriptors, zip64", parts: splitZip(some, splitOpts{described: true, zip64: true}, every(30_000)), want: some},
		{name: "a comment", parts: splitZip(some, splitOpts{comment: "PK\x05\x06 a comment"}, every(30_000)), want: some},
		{name: "over a thousand parts", parts: splitZip(some, stored, every(200)), want: some},
		{name: "two parts alike", parts: splitZip([]file{{"zeros", make([]byte, 90_000)}, some[0]}, stored, every(20_000)), want: []file{{"zeros", make([]byte, 90_000)}, some[0]}},
		{name: "cut in the marker", parts: splitZip(some, stored, at(func(m splitMarks) []int { return []int{2} })), want: some},
		{name: "cut after the marker", parts: splitZip(some, stored, at(func(m splitMarks) []int { return []int{4} })), want: some},
		{name: "cut in headers", parts: splitZip(some, stored, at(func(m splitMarks) []int { return []int{m.header[0] + 7, m.header[1] + 29, m.header[2] + 32} })), want: some},
		{name: "cut at headers", parts: splitZip(some, stored, at(func(m splitMarks) []int { return []int{m.header[1], m.header[2]} })), want: some},
		{name: "cut in descriptors", parts: splitZip(some, splitOpts{described: true}, at(func(m splitMarks) []int { return []int{m.next[0] - 9, m.next[1] - 16, m.next[2]} })), want: some},
		{name: "cut in the directory", parts: splitZip(some, stored, at(func(m splitMarks) []int { return []int{m.dir + 20, m.dirEntry2, m.dirEntry2 + 50} })), want: some},
		{name: "cut in the directory, zip64", parts: splitZip(some, splitOpts{zip64: true}, at(func(m splitMarks) []int { return []int{m.data[1], m.dir + 60, m.end64} })), want: some},
		{name: "cut in the zip64 end record", parts: splitZip(some, splitOpts{zip64: true}, at(func(m splitMarks) []int { return []int{m.end64 + 10} })), want: some},
		{name: "the last part the end record alone", parts: splitZip(some, stored, at(func(m splitMarks) []int { return []int{m.dir, m.end} })), want: some},
		{name: "parts of any sizes", parts: splitZip(some, splitOpts{}, func(m splitMarks, size int) []int { return []int{1000, 1001, 60_000, 60_500, size - 3000} }), want: some},

		{name: "a middle part missing", parts: slices.Delete(slices.Clone(good), 4, 5), no: "one of 10 parts, not 9"},
		{name: "the first missing", parts: good[1:], no: "no format that is split into parts"},
		{name: "the last missing", parts: good[:last], no: "no end record"},
		{name: "a part twice", parts: slices.Insert(slices.Clone(good), 4, good[4]), no: "one of 10 parts, not 11"},
		{name: "a part in another's place", parts: with(good, 3, good[2]), no: "another size or CRC"},
		{name: "two swapped", parts: swap(good, 1, 2), no: "another size or CRC"},
		{name: "two swapped, deflated", parts: swap(def, 1, 2), no: "x.tar: "},
		{name: "the first swapped", parts: swap(good, 0, 1), no: "no format that is split into parts"},
		{name: "the last swapped", parts: swap(good, last-1, last), no: "no end record"},
		{name: "a part cut short", parts: with(good, 3, good[3][:29_999]), no: "a.txt: its content has another size or CRC"},
		{name: "the last cut short", parts: with(good, last, good[last][:len(good[last])-1]), no: "no end record"},
		{name: "a part a byte longer", parts: with(good, 3, append(bytes.Clone(good[3]), 0)), no: "a.txt: its content has another size or CRC"},
		{name: "a bit wrong", parts: with(good, 2, append([]byte{good[2][0] ^ 1}, good[2][1:]...)), no: "another size or CRC"},
		{name: "another zip's part", parts: with(good, 2, alien[2]), no: "another size or CRC"},
		{name: "another zip's part, deflated", parts: with(def, 1, defAlien[1]), no: "x.tar: "},
		{name: "another zip's first part", parts: with(good, 0, alien[0]), no: "a.txt: "},
		{name: "another zip's last part", parts: with(good, last, alien[last]), no: "a.txt: "},
		{name: "a shorter zip's last part", parts: with(good, last, splitZip(other[:1], stored, every(30_000))[5]), no: "one of 6 parts, not 10"},
		{name: "a zip after a part", parts: [][]byte{good[0], makeZip(corpus(1), 8)}, no: "one of 1 parts, not 2"},
		{name: "said to be of more parts", parts: splitZip(some, splitOpts{stored: true, parts: 11}, every(30_000)), no: "one of 11 parts, not 10"},
		{name: "said to be of more parts, zip64", parts: splitZip(some, splitOpts{stored: true, zip64: true, parts: 11}, every(30_000)), no: "one of 11 parts, not 10"},
		{name: "an entry in a part there is not", parts: splitZip(some, splitOpts{stored: true, record: func(i int, h []byte) { h[34] += 10 }}, every(30_000)), no: "a record in part 11 of 10"},
		{name: "an entry in the part after", parts: splitZip(some, splitOpts{stored: true, record: func(i int, h []byte) { h[34] += byte(i % 2) }}, every(30_000)), no: "a.txt: 30000 bytes after it"},
		{name: "cut up after it was made", parts: cut(plain, 30_000), no: "one of 1 parts, not 10"},
		{name: "an ordinary zip cut up", parts: cut(makeZip(corpus(1), 8), 40_000), no: "one of 1 parts, not"},
		{name: "encrypted", parts: splitZip(some, splitOpts{stored: true, flags: 1}, every(30_000)), no: "is encrypted"},
		{name: "a method not known", parts: splitZip(some, splitOpts{stored: true, method: 12}, every(30_000)), no: "method 12"},
		{name: "one part", parts: [][]byte{plain}, no: "1 parts: want 2 to 4096"},
		{name: "an ordinary zip", parts: [][]byte{makeZip(corpus(1), 8)}, no: "1 parts: want 2 to 4096"},
		{name: "no zip", parts: cut(text(308, 90_000), 30_000), no: "no format that is split into parts"},
	}
	if _, err := exec.LookPath("zip"); err == nil {
		tests = append(tests,
			test{name: "Info-ZIP, one entry", parts: infoZipSplit(t, one), want: one},
			test{name: "Info-ZIP, several", parts: infoZipSplit(t, some), want: some},
			test{name: "Info-ZIP, stored", parts: infoZipSplit(t, some, "-0"), want: some},
			test{name: "Info-ZIP, zip64", parts: infoZipSplit(t, some, "-fz"), want: some},
			test{name: "Info-ZIP, two swapped", parts: swap(infoZipSplit(t, some, "-0"), 1, 2), no: "another size or CRC"})
	}
	id := func(b []byte) reassemble.Hash { return reassemble.DefaultHash.Sum(b) }
	for _, tt := range tests {
		for _, how := range []string{"join", "rescan"} {
			t.Run(tt.name+"/"+how, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				fs, err := fsstore.Init(filepath.Join(t.TempDir(), "s"))
				if err != nil {
					t.Fatal(err)
				}
				defer fs.Close()
				whole := bytes.Join(tt.parts, nil)
				names := splitNames("d/x", len(tt.parts))
				for _, st := range []reassemble.Store{memstore.New(), fs} {
					a := newArchive(t, st, Registry())
					var hs []reassemble.Hash
					for i, p := range tt.parts {
						hint := reassemble.Hint{Path: names[i]}
						if how == "join" {
							hint.Path = "" // nothing goes by it
						}
						d, err := a.Ingest(ctx, bytes.NewReader(p), hint)
						if err != nil {
							t.Fatal(err)
						}
						if err := st.SetRef(fmt.Sprintf("parts/%04d", i), d.ID); err != nil {
							t.Fatal(err)
						}
						hs = append(hs, d.ID)
					}
					if how == "join" {
						j, err := a.Join(ctx, hs, reassemble.Hint{Path: "d/x.zip"}, reassemble.JoinOptions{})
						var no *reassemble.UnjoinableError
						if tt.want == nil {
							if !errors.As(err, &no) || !strings.Contains(err.Error(), tt.no) {
								t.Fatalf("join: %+v, %v; want %q", j, err, tt.no)
							}
						} else if err != nil || j.ID != id(whole) || j.Size != int64(len(whole)) || j.Analyzer != "zip@2" || j.Trashed == 0 || j.Destroyed != 0 {
							t.Fatalf("join: %+v, %v", j, err)
						} else if again, err := newArchive(t, st, Registry()).Join(ctx, hs, reassemble.Hint{Path: "d/x.zip"}, reassemble.JoinOptions{}); err != nil || again.Digests != j.Digests || again.Analyzer != "zip@2" || again.Trashed != 0 {
							t.Errorf("join again: %+v, %v", again, err)
						}
					} else if rep, err := a.Rescan(ctx); err != nil || (rep.Joined == 1) != (tt.want != nil) {
						t.Fatalf("rescan: %+v, %v", rep, err)
					}
					if rep, err := newArchive(t, st, Registry()).Rescan(ctx); err != nil || rep.Joined+rep.Tried+rep.Revised != 0 {
						t.Errorf("rescan again: %+v, %v; want nothing done", rep, err)
					}
					builds := func(h reassemble.Hash, want []byte) {
						t.Helper()
						var got bytes.Buffer
						if err := newArchive(t, st, Registry()).Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
							t.Errorf("%s of %d bytes does not build: %v", h, len(want), err)
						}
					}
					if tt.want == nil {
						for i, p := range tt.parts {
							builds(hs[i], p)
						}
						if vs, err := st.Views(hs[0]); err != nil || slices.ContainsFunc(vs, func(v reassemble.View) bool { return v.By == "join@1" }) {
							t.Errorf("views %v, %v", vs, err)
						}
						continue
					}

					// A ref to the joined file keeps the parts too.
					if err := st.SetRef("whole", id(whole)); err != nil {
						t.Fatal(err)
					}
					for i := range hs {
						if err := st.DeleteRef(fmt.Sprintf("parts/%04d", i)); err != nil {
							t.Fatal(err)
						}
					}
					if err := errors.Join(a.ReleasePins(), st.SetRetention(0)); err != nil {
						t.Fatal(err)
					}
					if _, err := a.GC(ctx, reassemble.GCOptions{PruneRecipes: true, PruneSuperseded: true}); err != nil {
						t.Fatal(err)
					}
					if _, err := a.Purge(ctx, reassemble.PurgeOptions{}); err != nil {
						t.Fatal(err)
					}
					for i, p := range tt.parts {
						if len(tt.parts) > 100 && i%97 != 0 && i != len(tt.parts)-1 {
							continue
						}
						if _, err := st.BlobSize(hs[i]); !errors.Is(err, reassemble.ErrNotFound) {
							t.Errorf("part %d is still a blob: %v", i+1, err)
						}
						builds(hs[i], p)
					}
					if _, err := st.BlobSize(id(whole)); !errors.Is(err, reassemble.ErrNotFound) {
						t.Errorf("the joined file is a blob: %v", err)
					}
					builds(id(whole), whole)
					if vs, err := st.Views(hs[0]); err != nil || !slices.Contains(vs, reassemble.View{Of: hs[0], ID: id(whole), Name: "x.zip", By: "join@1"}) {
						t.Errorf("views %v, %v", vs, err)
					}
					l, err := st.(reassemble.MemberLister).MembersIn(ctx, id(whole), "")
					if err != nil || len(l.Entries) != len(tt.want) {
						t.Fatalf("lists %+v, %v", l, err)
					}
					for _, f := range tt.want {
						i := slices.IndexFunc(l.Entries, func(m reassemble.ListedMember) bool { return m.Name == f.name })
						if i < 0 {
							t.Errorf("%s is not listed", f.name)
							continue
						}
						builds(id(f.data), f.data)
						if m := l.Entries[i]; m.Kind == "" && m.Member != id(f.data) {
							t.Errorf("%s is listed as %s", f.name, m.Member)
						}
					}
				}
			})
		}
	}
}

// TestSplitNames: a rescan joins by names only what is named as a split zip, and leaves what
// two of could be.
func TestSplitNames(t *testing.T) {
	some := []file{{"a", rnd(310, 50_000)}}
	z := splitZip(some, splitOpts{stored: true}, every(9_000)) // six parts
	z2 := splitZip([]file{{"a", rnd(311, 50_000)}}, splitOpts{stored: true}, every(9_000))
	named := func(stem string, ps [][]byte) (fs []file) {
		for i, n := range splitNames(stem, len(ps)) {
			fs = append(fs, file{n, ps[i]})
		}
		return fs
	}
	upper := named("X", z)
	for i := range upper {
		upper[i].name = strings.ToUpper(upper[i].name)
	}
	for _, tt := range []struct {
		name string
		tars [][]file
		want int
	}{
		{"in one directory", [][]file{named("m/x", z)}, 1},
		{"across containers", [][]file{named("x", z)[:3], named("x", z)[3:]}, 1},
		{"in capitals", [][]file{upper}, 1},
		{"beside an ordinary zip", [][]file{append(named("x", z), file{"y.zip", makeZip(corpus(1), 8)})}, 1},
		{"a part more, of no zip", [][]file{append(named("x", z), file{"x.z06", rnd(312, 100)})}, 1},
		{"two of other names", [][]file{append(named("x", z), named("y", z2)...)}, 2},
		{"two releases, the middle parts of either", [][]file{named("x", z), {{"x.z03", z2[2]}}}, 0},
		{"another directory's part", [][]file{append(named("a/x", z)[:5], file{"b/x.zip", z[5]})}, 0},
		{"no first part", [][]file{named("x", z)[1:]}, 0},
		{"an ordinary zip and a part", [][]file{{{"x.z01", z[0]}, {"x.zip", makeZip(corpus(1), 8)}}}, 0},
		{"an ordinary zip", [][]file{{{"x.zip", makeZip(corpus(1), 8)}}}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			a := newArchive(t, st, Registry(), reassemble.WithLog(t.Logf))
			for _, fs := range tt.tars {
				if _, err := a.Ingest(ctx, bytes.NewReader(makeTar(fs)), reassemble.Hint{Path: "p.tar"}); err != nil {
					t.Fatal(err)
				}
			}
			if rep, err := a.Rescan(ctx); err != nil || rep.Joined != tt.want {
				t.Fatalf("rescan: %+v, %v; want %d joined", rep, err, tt.want)
			}
			for _, fs := range tt.tars {
				for _, f := range append(fs, file{"", makeTar(fs)}) {
					var got bytes.Buffer
					if err := a.Build(ctx, reassemble.DefaultHash.Sum(f.data), &got); err != nil || !bytes.Equal(got.Bytes(), f.data) {
						t.Errorf("%s does not build: %v", f.name, err)
					}
				}
			}
		})
	}
}

// TestJoinAfterWhole: the parts end to end, stored first as one file, could not be read.
func TestJoinAfterWhole(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	a := newArchive(t, st, Registry())
	fs := []file{{"a", rnd(313, 50_000)}}
	parts := splitZip(fs, splitOpts{stored: true}, every(9_000))
	whole := bytes.Join(parts, nil)
	d, err := a.Ingest(ctx, bytes.NewReader(whole), reassemble.Hint{Path: "x.zip"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.BlobSize(d.ID); err != nil {
		t.Fatalf("decomposed without its parts: %v", err)
	}
	var hs []reassemble.Hash
	for _, p := range parts {
		d, err := a.Ingest(ctx, bytes.NewReader(p), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		hs = append(hs, d.ID)
	}
	j, err := a.Join(ctx, hs, reassemble.Hint{Path: "x.zip"}, reassemble.JoinOptions{})
	if err != nil || j.ID != d.ID {
		t.Fatalf("join: %+v, %v", j, err)
	}
	for i, h := range append(hs, d.ID) {
		if _, err := st.BlobSize(h); !errors.Is(err, reassemble.ErrNotFound) {
			t.Errorf("%d is still a blob: %v", i, err)
		}
		if _, err := a.Verify(ctx, h, false); err != nil {
			t.Error(err)
		}
	}
	if _, err := a.Join(ctx, append(hs[:1:1], reassemble.Hash{1}), reassemble.Hint{}, reassemble.JoinOptions{}); !errors.Is(err, reassemble.ErrNotFound) {
		t.Errorf("a part not stored: %v", err)
	}
}

func putBlob(st reassemble.Store, b []byte) error {
	f, err := st.CreateBlobTemp()
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		return err
	}
	return st.AdoptBlob(f, reassemble.Digests{ID: reassemble.DefaultHash.Sum(b), Size: int64(len(b))})
}

// TestJoinBeside: what others commit while Join checks that its file builds without the parts,
// which it does without holding them up, neither loses the parts nor needlessly keeps them.
func TestJoinBeside(t *testing.T) {
	member := rnd(314, 60_000)
	parts := splitZip([]file{{"a", member}}, splitOpts{stored: true}, every(9_000))
	h := reassemble.DefaultHash.Sum(member)
	lose := func(st *fsstore.Store) error { return st.TrashBlob(h, reassemble.ReasonDecomposed) }
	// rebuild has member built from what holds it, whole or in halves.
	rebuild := func(st *fsstore.Store, from ...[]byte) error {
		r := &reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: h, Size: int64(len(member))}, Op: splice.ID.String()}
		segs, at := []string{}, 0
		for i, f := range from {
			off := bytes.Index(f, member[at:at+1000])
			n := min(len(f)-off, len(member)-at)
			segs = append(segs, fmt.Sprintf("[%d,%d,%d]", i, off, n))
			at += n
			r.Inputs = append(r.Inputs, reassemble.RefTo(reassemble.DefaultHash.Sum(f), int64(len(f))))
		}
		r.Params = json.RawMessage(`{"segments":[` + strings.Join(segs, ",") + `]}`)
		if _, err := st.PutRecipe(r); err != nil {
			return err
		}
		return lose(st)
	}
	whole := bytes.Join(parts, nil)
	for _, tt := range []struct {
		name   string
		beside func(st, other *fsstore.Store) error // other: another process, to st
		every  bool                                 // at each check, not the first alone
		checks int
		kept   bool // the parts' bytes
	}{
		{name: "nothing", beside: func(_, _ *fsstore.Store) error { return nil }, checks: 1},
		{name: "another object stored", checks: 1, beside: func(st, _ *fsstore.Store) error {
			return putBlob(st, []byte("another"))
		}},
		{name: "its member lost", checks: 2, kept: true, beside: func(st, _ *fsstore.Store) error { return lose(st) }},
		{name: "its member lost, by another process", checks: 2, kept: true, beside: func(_, other *fsstore.Store) error { return lose(other) }},
		{name: "its member built from the file itself", checks: 2, kept: true, beside: func(st, _ *fsstore.Store) error { return rebuild(st, whole) }},
		{name: "its member stored in halves", checks: 2, beside: func(st, _ *fsstore.Store) error {
			for _, b := range [][]byte{member[:30_000], member[30_000:]} {
				if err := putBlob(st, b); err != nil {
					return err
				}
			}
			return rebuild(st, member[:30_000], member[30_000:])
		}},
		{name: "another process storing", checks: 2, beside: func(_, other *fsstore.Store) error {
			return putBlob(other, []byte("another"))
		}},
		{name: "another process always storing", checks: 4, every: true, beside: func(_, other *fsstore.Store) error {
			return putBlob(other, []byte(time.Now().String()))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			dir := filepath.Join(t.TempDir(), "s")
			st, err := fsstore.Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			other, err := fsstore.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			checks := 0
			a := newArchive(t, st, Registry(), reassemble.WithObserver(func(e reassemble.Event) {
				x, ok := e.(reassemble.TaskEnded)
				if !ok || x.Status.Kind != "freeing" {
					return
				}
				if checks++; checks > 3 || checks > 1 && !tt.every {
					return
				}
				done := make(chan error, 1)
				go func() { done <- tt.beside(st, other) }()
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(10 * time.Second):
					t.Error("the check holds up others' writes")
				}
			}))
			var hs []reassemble.Hash
			for _, p := range parts {
				d, err := a.Ingest(ctx, bytes.NewReader(p), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				hs = append(hs, d.ID)
			}
			if _, err := a.Join(ctx, hs, reassemble.Hint{Path: "x.zip"}, reassemble.JoinOptions{}); err != nil {
				t.Fatal(err)
			}
			if checks != tt.checks {
				t.Errorf("checked %d times, want %d", checks, tt.checks)
			}
			for i, h := range hs {
				if _, err := st.BlobSize(h); (err == nil) != tt.kept {
					t.Errorf("part %d: blob: %v, want kept %v", i, err, tt.kept)
				}
				if _, err := a.Verify(ctx, h, false); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// TestJoinEffort: an archive that runs no analyzer to join parts says so, not that they are bad.
func TestJoinEffort(t *testing.T) {
	bare := reassemble.NewRegistry()
	if err := bare.RegisterOp(splice.Op{}); err != nil {
		t.Fatal(err)
	}
	good := splitZip([]file{{"a", rnd(314, 50_000)}}, splitOpts{stored: true}, every(9_000))
	bad := slices.Delete(slices.Clone(good), 2, 3)
	const (
		none   = "reassemble: join: no analyzer of a format that is split into parts runs at effort "
		refuse = "not joined: zip@2: "
	)
	for _, tt := range []struct {
		name   string
		reg    *reassemble.Registry
		effort reassemble.Effort
		parts  [][]byte
		no     string // how the error starts
	}{
		{"full", Registry(), reassemble.EffortFull, good, ""},
		{"expose", Registry(), reassemble.EffortExpose, good, ""},
		{"store", Registry(), reassemble.EffortStore, good, none + "store"},
		{"no analyzer registered", bare, reassemble.EffortFull, good, none + "full"},
		{"full, a part missing", Registry(), reassemble.EffortFull, bad, refuse},
		{"expose, a part missing", Registry(), reassemble.EffortExpose, bad, refuse},
		{"store, a part missing", Registry(), reassemble.EffortStore, bad, none + "store"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			a := newArchive(t, st, tt.reg, reassemble.WithEffort(tt.effort))
			var hs []reassemble.Hash
			for _, p := range tt.parts {
				d, err := a.Ingest(ctx, bytes.NewReader(p), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				hs = append(hs, d.ID)
			}
			hint := reassemble.Hint{Path: "x.zip"}
			whole := reassemble.DefaultHash.Sum(bytes.Join(tt.parts, nil))
			j, err := a.Join(ctx, hs, hint, reassemble.JoinOptions{})
			if tt.no == "" {
				if err != nil || j.ID != whole {
					t.Fatalf("join: %+v, %v", j, err)
				}
			} else {
				var no *reassemble.UnjoinableError
				unjoinable := tt.no == refuse
				if err == nil || !strings.HasPrefix(err.Error(), tt.no) || errors.As(err, &no) != unjoinable || errors.Is(err, reassemble.ErrNoSplittable) == unjoinable {
					t.Fatalf("join: %+v, %v; want %q", j, err, tt.no)
				}
			}
			if len(tt.parts) != len(good) {
				return
			}
			// The parts are as good as they were, and once joined need no analyzer.
			for _, e := range []reassemble.Effort{reassemble.EffortFull, reassemble.EffortStore} {
				if j, err := newArchive(t, st, Registry(), reassemble.WithEffort(e)).Join(ctx, hs, hint, reassemble.JoinOptions{}); err != nil || j.ID != whole {
					t.Errorf("join again at %s: %+v, %v", e, j, err)
				}
			}
		})
	}
}

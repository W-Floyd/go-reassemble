package cpioscan_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/aes"
	"github.com/W-Floyd/go-reassemble/analyze/cpioscan"
	"github.com/W-Floyd/go-reassemble/analyze/zipcrypto"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func noise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

// plain is noise in the lower half of a byte's values: not random, and like no format.
func plain(seed byte, n int) []byte {
	b := noise(seed, n)
	for i := range b {
		b[i] &= 0x7f
	}
	return b
}

func pad(b []byte, to int) []byte { return append(b, make([]byte, (to-len(b)%to)%to)...) }

// entry is a member with its header, which says it holds size bytes.
func entry(name string, mode, size int, data []byte) []byte {
	b := fmt.Appendf(nil, "070701%08x%08x%08x%08x%08x%08X%08x%08x%08x%08x%08x%08x%08x", 1, mode, 0, 0, 1, 0x6789ABCD, size, 0, 0, 0, 0, len(name)+1, 0)
	return append(pad(append(b, name+"\x00"...), 4), pad(slices.Clone(data), 4)...)
}

func regular(name string, data []byte) []byte { return entry(name, 0o100644, len(data), data) }

var end = entry("TRAILER!!!", 0, 0, nil)

func archive(es ...[]byte) []byte { return slices.Concat(append(es, end)...) }

func TestCpioScan(t *testing.T) {
	const window = 1 << 20 // read at once
	join := slices.Concat[[]byte]
	x, y := noise(1, 9001), noise(2, 300)
	code := plain(3, 50_000)
	a := pad(archive(entry(".", 0o040755, 0, nil), regular("x", x), regular("y", y)), 512)
	b := pad(archive(regular("z", x[:777])), 512)
	bare := archive(regular("x", x)) // not padded
	cut := bytes.TrimSuffix(archive(regular("x", x)), end)
	small := archive(regular("s", y))
	random := archive(regular("r", noise(5, 200_000)))
	flip := func(b []byte, at int, v byte) []byte { b = slices.Clone(b); b[at] = v; return b }
	type tcase struct {
		name  string
		data  []byte
		want  [][]byte // the archives found
		names string   // of all the parts listed, if they are the row's point
	}
	tests := []tcase{
		{"after code", join(code, a), [][]byte{a}, "rest cpio"},
		{"zeros after it, past its padding", join(code, a, make([]byte, 1000)), [][]byte{a}, ""},
		{"bytes after it", join(code, a, code), [][]byte{a}, ""},
		{"not padded, bytes after it", join(code, bare, code), [][]byte{bare}, ""},
		{"not padded, at the end", join(code, bare), [][]byte{bare}, ""},
		{"one byte before it", join(code[:1], a), [][]byte{a}, "cpio"},
		{"checksummed", join(code, bytes.ReplaceAll(a, []byte("070701"), []byte("070702"))), [][]byte{bytes.ReplaceAll(a, []byte("070701"), []byte("070702"))}, ""},
		{"the magic as a string before it", join(code, []byte("070701\x00070702\x000707010707010"), code, a), [][]byte{a}, ""},
		{"the magic run into it", join(code, []byte("070701"), a), [][]byte{a}, ""},
		{"offset 1 mod 4", join(code[:4001], a), [][]byte{a}, ""},
		{"offset 2 mod 4", join(code[:4002], a), [][]byte{a}, ""},
		{"offset 3 mod 4", join(code[:4003], a, code), [][]byte{a}, ""},
		{"two, bytes between", join(code, a, code[:99], b, code), [][]byte{a, b}, "rest cpio cpio-2 rest-2"},
		{"two, more bytes between", join(code, a, code[:9000], b, code[:8000]), [][]byte{a, b}, "rest cpio rest-2 cpio-2 rest-3"},
		{"two, nothing between", join(code, a, b), [][]byte{a, b}, ""},
		{"two of the same", join(code, a, code, a), [][]byte{a, a}, "rest cpio rest-2 cpio-2"},
		{"a false header before it, past the end", join(code, entry("f", 0o100644, 1<<30, nil), a), [][]byte{a}, ""},
		{"a false header whose data ends within it", join(code, entry("f", 0o100644, 4001, nil), a), [][]byte{a}, ""},
		{"cut short, then another", join(code, cut, code, b), [][]byte{b}, ""},
		{"one in a member", join(code, archive(regular("in.cpio", a), regular("y", y))), [][]byte{archive(regular("in.cpio", a), regular("y", y))}, ""},
		{"one in a member of one cut short", join(code, regular("in", join(y, a, y)), code), [][]byte{a}, ""},

		{"of random members", join(code, random), [][]byte{random}, ""},
		{"of random members, most of the head", join(code[:5000], random), [][]byte{random}, ""},
		{"after 19 KiB of random bytes, in all", join(noise(6, 19<<10-len(small)), small), [][]byte{small}, ""},
		{"after a random start: missed", join(noise(6, 100_000), a), nil, ""},

		{"at the start: cpio's", a, nil, ""},
		{"no archive", code, nil, ""},
		{"runs past the end", join(code, a[:len(a)/2]), nil, ""},
		{"data one byte past the end", join(code, regular("x", x)[:112+len(x)-1]), nil, ""},
		{"no trailer", join(code, cut), nil, ""},
		{"a trailer alone", join(code, end, code), nil, ""},
		{"no regular file", join(code, archive(entry("d", 0o040755, 0, nil))), nil, ""},
		{"a field not hex", join(code, flip(bare, 6+8*12+7, 'g')), nil, ""},
		{"a field with a sign", join(code, flip(bare, 6+8*12, '+')), nil, ""},
		{"a name not ended", join(code, flip(bare, 111, 'x')), nil, ""},
		{"a name of no length", join(code, flip(bare, 6+8*11+7, '0')), nil, ""},
		{"another format", join(code, bytes.ReplaceAll(bare, []byte("070701"), []byte("070707"))), nil, ""},
	}
	for _, d := range []int{0, 1, 5, 6, 109, 110, 111, 112, 113} { // cuts of the first header and name
		tests = append(tests, tcase{fmt.Sprintf("a header %d bytes before a read ends", d), join(plain(4, window-d), a, code), [][]byte{a}, ""})
	}
	at := len(a) - 512 // within its last headers
	for d := range 8 {
		tests = append(tests, tcase{fmt.Sprintf("later headers %d into a read", d*64), join(plain(4, window-at-d*64), a, code), [][]byte{a}, ""})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			var first []reassemble.Entry
			for i, path := range []string{"", "boot.bin", "a/b/boot.bin"} {
				st := memstore.New()
				ar := reassemble.New(st, builtin.Registry(), reassemble.WithRebuildAll(true))
				t.Cleanup(func() { ar.Close() })
				d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: path})
				if err != nil {
					t.Fatal(err)
				}
				if again, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "elsewhere/" + path}); err != nil || again != d {
					t.Fatalf("%q: ingested again as %v, %v", path, again, err)
				}
				build := func(h reassemble.Hash) []byte {
					var b bytes.Buffer
					if err := ar.Build(ctx, h, &b); err != nil {
						t.Fatal(err)
					}
					return b.Bytes()
				}
				if !bytes.Equal(build(d.ID), tt.data) {
					t.Errorf("%q: rebuilt otherwise", path)
				}
				rs, err := st.Recipes(d.ID)
				if err != nil {
					t.Fatal(err)
				}
				var got [][]byte
				var entries []reassemble.Entry
				var names []string
				for _, r := range rs {
					if r.Meta.Analyzer != "cpio-scan@1" {
						continue
					}
					entries = append(entries, r.Meta.Entries...)
					for _, e := range r.Meta.Entries {
						names = append(names, e.Path)
						if e.Kind != "cpio" {
							continue
						}
						h := r.Inputs[e.Input].Ref.ID
						got = append(got, build(h))
						if in, err := st.Recipes(h); err != nil || len(in) != 1 || !strings.HasPrefix(in[0].Meta.Analyzer, "cpio@") {
							t.Errorf("%s: not decomposed by cpio: %v", e.Path, err)
						}
					}
				}
				if n := strings.Join(names, " "); tt.names != "" && n != tt.names {
					t.Errorf("%q: parts named %q, want %q", path, n, tt.names)
				}
				if i == 0 {
					first = entries
				} else if !slices.Equal(entries, first) {
					t.Errorf("%q: lists %+v, but with no path %+v", path, entries, first)
				}
				if !slices.EqualFunc(got, tt.want, bytes.Equal) {
					t.Errorf("%q: found %d archives of %v bytes, want %d of %v", path, len(got), lens(got), len(tt.want), lens(tt.want))
				}
			}
		})
	}
}

func lens(bs [][]byte) (n []int) {
	for _, b := range bs {
		n = append(n, len(b))
	}
	return n
}

// object counts what is read of it.
type object struct {
	reassemble.Object
	b    []byte
	read int
	end  int64 // of what was read
}

func (o *object) Size() int64 { return int64(len(o.b)) }
func (o *object) ReadAt(p []byte, off int64) (int, error) {
	n, err := bytes.NewReader(o.b).ReadAt(p, off)
	o.read += n
	o.end = max(o.end, off+int64(n))
	return n, err
}

// TestFalseHits: none leads to a second read of anything but where two reads meet.
func TestFalseHits(t *testing.T) {
	for _, tt := range []struct {
		name string
		unit []byte
	}{
		{"the magic", []byte("070701")},
		{"headers in one chain, no trailer", entry("f", 0o100644, 0, nil)},
		{"headers past the end", entry("f", 0o100644, 1<<31, nil)},
		{"headers leading far ahead", entry("f", 0o100644, 4<<20, nil)},
		{"trailers", end},
	} {
		o := &object{b: bytes.Repeat(tt.unit, 16<<20/len(tt.unit))}
		if p, err := (cpioscan.Analyzer{}).Analyze(context.Background(), o, nil); p != nil || err != nil {
			t.Errorf("%s: %v, %v", tt.name, p, err)
		}
		if most := len(o.b) + len(o.b)/100; o.read > most {
			t.Errorf("%s: read %d bytes of %d", tt.name, o.read, len(o.b))
		}
	}
}

// TestRandomStart: a file that starts as random bytes is not read past its head.
func TestRandomStart(t *testing.T) {
	exe, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	const size = 1 << 20
	sparse := make([]byte, size)
	copy(sparse[200_000:], noise(1, 50_000))
	after := func(header int) []byte { return slices.Concat(make([]byte, header), noise(2, size-header)) }
	for _, tt := range []struct {
		name string
		b    []byte
		read bool // through
	}{
		{"random", after(0), false},
		{"random after 16 bytes", after(16), false},
		{"random after 4096 bytes", after(4096), false},
		{"random after 8 KiB", after(8192), true},
		{"random, the least judged", noise(3, 20<<10), false},
		{"random, a byte less", noise(3, 20<<10-1), true},
		{"random, 19 KiB", noise(3, 19<<10), true},
		{"machine code", exe[len(exe)/4:][:size], true},
		{"text", bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog\n"), size/44), true},
		{"zeros", make([]byte, size), true},
		{"a sparse image", sparse, true},
	} {
		o := &object{b: tt.b}
		if p, err := (cpioscan.Analyzer{}).Analyze(context.Background(), o, nil); p != nil || err != nil {
			t.Errorf("%s: %v, %v", tt.name, p, err)
		}
		want := int64(len(tt.b))
		if !tt.read {
			want = min(want, 64<<10)
		}
		// One that is judged on all of itself is read once, not twice.
		if o.end != want || !tt.read && int64(o.read) != want {
			t.Errorf("%s: read %d bytes, to %d, want to %d", tt.name, o.read, o.end, want)
		}
	}
}

// TestProvesNoKey: whatever a key leaves, cpio-scan's taking it is no proof the key is right.
func TestProvesNoKey(t *testing.T) {
	reg := builtin.Registry()
	for name, b := range map[string][]byte{"random": noise(1, 64<<10), "not random": plain(1, 64<<10)} {
		if aes.New(reg, nil).Known(b, 1<<20) {
			t.Errorf("%s: known to aes", name)
		}
		if zipcrypto.New(reg, nil).Known(b, 1<<20) {
			t.Errorf("%s: known to zipcrypto", name)
		}
	}
}

func BenchmarkScan(b *testing.B) {
	for name, data := range map[string][]byte{
		"plain":   plain(1, 64<<20),
		"zeros":   make([]byte, 64<<20),
		"digits":  bytes.Repeat([]byte("0707 0070 "), 64<<20/10),
		"headers": bytes.Repeat(entry("f", 0o100644, 0, nil), 64<<20/112),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := (cpioscan.Analyzer{}).Analyze(context.Background(), &object{b: data}, nil); err != nil && err != io.EOF {
					b.Fatal(err)
				}
			}
		})
	}
}

package reassemble_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestAliases runs the alias step on a store of blobs and a recipe, for each store and
// identity hash: it takes the kinds the store's settings name, optional ones too, a kind added
// later on the next run, nothing on a run with nothing missing; lookups by them find the objects, short ones
// with and without a size, colliding ones all; and Verify checks the rows recorded.
func TestAliases(t *testing.T) {
	// "plumless" and "buckeroo" share a CRC-32, and so, CRCs being linear, do "plumless!"
	// (built by a recipe) and "buckeroo!".
	plum, buck := []byte("plumless"), []byte("buckeroo")
	if crc32.ChecksumIEEE(plum) != crc32.ChecksumIEEE(buck) {
		t.Fatal("not a CRC-32 collision")
	}
	crcHex := fmt.Sprintf("%08x", crc32.ChecksumIEEE(plum))
	md5Of := func(b []byte) string { s := md5.Sum(b); return hex.EncodeToString(s[:]) }
	sha256Of := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	catBytes := []byte("plumless!")

	for _, id := range []reassemble.HashAlgo{reassemble.HashBLAKE3, reassemble.HashSHA256} {
		stores := map[string]func(t *testing.T) reassemble.Store{
			"mem": func(*testing.T) reassemble.Store { return memstore.NewWith(id) },
			"fs": func(t *testing.T) reassemble.Store {
				st, err := fsstore.InitWith(t.TempDir(), fsstore.Settings{Hash: id, Aliases: []reassemble.DigestKind{reassemble.KindMD5}, OptionalAliases: []reassemble.DigestKind{}})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { st.Close() })
				return st
			},
		}
		for sname, open := range stores {
			t.Run(sname+"/"+string(id), func(t *testing.T) {
				st := open(t)
				var touched *blobCounter // a run with nothing to do touches no blob
				if l, ok := st.(reassemble.AliasLacker); ok {
					lc := &lackingCounter{blobCounter{Store: st}, l}
					st, touched = lc, &lc.blobCounter
				} else {
					touched = &blobCounter{Store: st}
					st = touched
				}
				if st.Identity() != id {
					t.Fatalf("identity %s", st.Identity())
				}
				if err := st.SetAliasKinds([]reassemble.DigestKind{reassemble.KindMD5, reassemble.KindSHA256}); err != nil {
					t.Fatal(err)
				}
				p, b := putBlob(t, st, plum), putBlob(t, st, buck)
				putBlob(t, st, []byte("buckeroo!"))
				cat := catRecipe(t, st, catBytes, reassemble.RefTo(p.ID, p.Size), reassemble.InputSpec{Data: []byte("!")})
				if _, err := st.PutRecipe(cat); err != nil {
					t.Fatal(err)
				}
				reg := reassemble.NewRegistry()
				if err := reg.RegisterOp(catOp{}); err != nil {
					t.Fatal(err)
				}
				var progress atomic.Int64
				a := newArchive(t, st, reg, reassemble.WithProgressMin(0), reassemble.WithObserver(func(e reassemble.Event) {
					if _, ok := e.(reassemble.Progress); ok {
						progress.Add(1)
					}
				}))
				ctx := context.Background()
				// sha256 is no alias in a SHA-256 store: it is the identity.
				perObject := 2
				if id == reassemble.HashSHA256 {
					perObject = 1
				}
				runs := []struct {
					kinds, optional []reassemble.DigestKind // set before the run; nil leaves them
					objects, each   int                     // objects read, and kinds added to each
				}{
					{nil, nil, 4, perObject},
					{nil, nil, 0, 0},
					{[]reassemble.DigestKind{reassemble.KindMD5, reassemble.KindSHA256, reassemble.KindCRC32}, nil, 4, 1},
					{[]reassemble.DigestKind{reassemble.KindCRC32}, nil, 0, 0},
					// An explicit run takes optional kinds; one also a kind is no second alias.
					{nil, []reassemble.DigestKind{reassemble.KindXXH32, reassemble.KindCRC32}, 4, 1},
				}
				for i, r := range runs {
					if r.kinds != nil {
						if err := st.SetAliasKinds(r.kinds); err != nil {
							t.Fatal(err)
						}
					}
					if r.optional != nil {
						if err := st.SetOptionalAliasKinds(r.optional); err != nil {
							t.Fatal(err)
						}
					}
					progress.Store(0)
					touched.listed.Store(0)
					touched.opened.Store(0)
					rep, err := a.Aliases(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if n := progress.Load(); (n > 0) != (r.objects > 0) {
						t.Errorf("run %d: %d progress events for %d objects", i, n, r.objects)
					}
					_, lacks := st.(reassemble.AliasLacker)
					if r.objects == 0 && (rep.Bytes != 0 || touched.opened.Load() != 0 || lacks && touched.listed.Load() != 0) {
						t.Errorf("run %d: nothing to do, but %d bytes, %d blobs opened, %d listed", i, rep.Bytes, touched.opened.Load(), touched.listed.Load())
					}
					if added := r.objects * r.each; rep.Objects != r.objects || rep.Added != added || rep.Failed != 0 {
						t.Errorf("run %d: %+v, want %d objects, %d added", i, rep, r.objects, added)
					}
				}

				lookups := []struct {
					d    string
					want []reassemble.Hash
				}{
					{"md5:" + md5Of(catBytes), []reassemble.Hash{cat.Target.ID}},
					{md5Of(plum), []reassemble.Hash{p.ID}},
					{"sha256:" + sha256Of(catBytes), []reassemble.Hash{cat.Target.ID}},
					{"id:" + cat.Target.ID.String(), []reassemble.Hash{cat.Target.ID}},
					{cat.Target.ID.String() + "@9", []reassemble.Hash{cat.Target.ID}},
					{cat.Target.ID.String() + "@8", nil},
					{string(id) + ":" + p.ID.String(), []reassemble.Hash{p.ID}},
					{"crc32:" + crcHex, []reassemble.Hash{p.ID, b.ID}},
					{"crc32:" + crcHex + "@8", []reassemble.Hash{p.ID, b.ID}},
					{"crc32:" + crcHex + "@9", nil},
					{fmt.Sprintf("crc32:%08x@9", crc32.ChecksumIEEE(catBytes)), []reassemble.Hash{cat.Target.ID, putBlob(t, st, []byte("buckeroo!")).ID}},
					{"xxh64:0123456789abcdef", nil}, // a kind never computed
				}
				for _, l := range lookups {
					d, err := reassemble.ParseDigest(l.d)
					if err != nil {
						t.Fatal(err)
					}
					got, err := a.Lookup(d)
					if err != nil {
						t.Fatal(err)
					}
					slices.SortFunc(got, func(x, y reassemble.Hash) int { return bytes.Compare(x[:], y[:]) })
					slices.SortFunc(l.want, func(x, y reassemble.Hash) int { return bytes.Compare(x[:], y[:]) })
					if !slices.Equal(got, l.want) {
						t.Errorf("lookup %s: %v, want %v", l.d, got, l.want)
					}
				}

				if _, err := a.Verify(ctx, cat.Target.ID, true); err != nil {
					t.Fatal(err)
				}
				wrong := md5.Sum([]byte("not it"))
				if err := st.AddAliases(cat.Target.ID, cat.Target.Size, []reassemble.Alias{{Kind: reassemble.KindMD5, Digest: wrong[:]}}); err != nil {
					t.Fatal(err)
				}
				if _, err := a.Verify(ctx, cat.Target.ID, false); err != nil {
					t.Errorf("verify without aliases: %v", err)
				}
				if _, err := a.Verify(ctx, cat.Target.ID, true); err == nil || !strings.Contains(err.Error(), hex.EncodeToString(wrong[:])) {
					t.Errorf("verify of a wrong alias row: %v", err)
				}
			})
		}
	}
}

// blobCounter counts blob listings and opens.
type blobCounter struct {
	reassemble.Store
	listed, opened atomic.Int64
}

func (c *blobCounter) Blobs(fn func(reassemble.Hash, int64) error) error {
	c.listed.Add(1)
	return c.Store.Blobs(fn)
}

func (c *blobCounter) OpenBlob(h reassemble.Hash) (reassemble.Blob, error) {
	c.opened.Add(1)
	return c.Store.OpenBlob(h)
}

// lackingCounter is a blobCounter of a store that finds objects lacking aliases by query.
type lackingCounter struct {
	blobCounter
	l reassemble.AliasLacker
}

func (c *lackingCounter) Lacking(ctx context.Context, q reassemble.LackingQuery, fn func(reassemble.Hash, int64) error) error {
	return c.l.Lacking(ctx, q, fn)
}

func (c *lackingCounter) Complete(ctx context.Context, hs []reassemble.Hash, kinds []reassemble.DigestKind, fn func(reassemble.Hash) error) error {
	return c.l.Complete(ctx, hs, kinds, fn)
}

// TestAliasesFrom takes the aliases of an object and what it is built from, reading known
// bytes in place of building only when they are that object.
func TestAliasesFrom(t *testing.T) {
	for _, known := range []string{"its own bytes", "other bytes"} {
		t.Run(known, func(t *testing.T) {
			st := memstore.New()
			leaf := putBlob(t, st, []byte("leaf"))
			putBlob(t, st, []byte("unrelated"))
			top := catRecipe(t, st, []byte("leaf!"), reassemble.RefTo(leaf.ID, leaf.Size), reassemble.InputSpec{Data: []byte("!")})
			if _, err := st.PutRecipe(top); err != nil {
				t.Fatal(err)
			}
			if err := st.SetAliasKinds([]reassemble.DigestKind{reassemble.KindMD5}); err != nil {
				t.Fatal(err)
			}
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			b := []byte("leaf!")
			if known == "other bytes" {
				b = []byte("leaf?")
			}
			rep, err := newArchive(t, st, reg).AliasesFrom(context.Background(), []reassemble.Hash{top.Target.ID},
				map[reassemble.Hash]io.ReaderAt{top.Target.ID: bytes.NewReader(b)})
			if err != nil || rep.Objects != 2 {
				t.Fatalf("%+v, %v; want 2 objects", rep, err)
			}
			want := md5.Sum([]byte("leaf!"))
			if hs, _ := st.Lookup(reassemble.Digest{Kind: reassemble.KindMD5, Hex: hex.EncodeToString(want[:]), Size: reassemble.NoSize}); !slices.Equal(hs, []reassemble.Hash{top.Target.ID}) {
				t.Errorf("found by its MD5: %v", hs)
			}
		})
	}
}

type countingReader struct {
	r     io.ReaderAt
	reads *atomic.Int64
}

func (c countingReader) ReadAt(p []byte, off int64) (int, error) {
	c.reads.Add(1)
	return c.r.ReadAt(p, off)
}

// TestAliasesOf takes the chosen kinds of the chosen objects only, on a store that requires
// MD5 and has optional kinds set: not other kinds, not what an object is built from, and not
// again what is recorded.
func TestAliasesOf(t *testing.T) {
	tests := []struct {
		name    string
		target  string // blob, recipe or synthetic
		known   string // none, own or other bytes
		twice   bool   // a second call, which reads nothing
		objects int
		skipped int
		reads   bool // known was read by the first call
	}{
		{name: "blob, no known bytes", target: "blob", known: "none", objects: 1},
		{name: "blob, known bytes", target: "blob", known: "own", objects: 1, reads: true},
		{name: "blob, other known bytes", target: "blob", known: "other", objects: 1, reads: true},
		{name: "recorded kinds are not read again", target: "blob", known: "own", twice: true, objects: 1, reads: true},
		{name: "recipe, known bytes", target: "recipe", known: "own", objects: 1, reads: true},
		{name: "recipe, built", target: "recipe", known: "none", objects: 1},
		{name: "recipe, other known bytes", target: "recipe", known: "other", objects: 1, reads: true},
		{name: "synthetic is skipped", target: "synthetic", known: "own", skipped: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			if err := st.SetAliasKinds([]reassemble.DigestKind{}); err != nil {
				t.Fatal(err)
			}
			if err := st.SetOptionalAliasKinds([]reassemble.DigestKind{reassemble.KindMD5, reassemble.KindSHA1}); err != nil {
				t.Fatal(err)
			}
			leaf := putBlob(t, st, []byte("leaf"))
			body := []byte("leaf!")
			var h reassemble.Hash
			switch tt.target {
			case "recipe":
				top := catRecipe(t, st, body, reassemble.RefTo(leaf.ID, leaf.Size), reassemble.InputSpec{Data: []byte("!")})
				if _, err := st.PutRecipe(top); err != nil {
					t.Fatal(err)
				}
				h = top.Target.ID
			default:
				h = putBlob(t, st, body).ID
			}
			if tt.target == "synthetic" {
				if err := st.AddNote("reassemble:synthetic", []string{h.String()}); err != nil {
					t.Fatal(err)
				}
			}
			reg := reassemble.NewRegistry()
			if err := reg.RegisterOp(catOp{}); err != nil {
				t.Fatal(err)
			}
			a := newArchive(t, st, reg)
			var reads atomic.Int64
			var known map[reassemble.Hash]io.ReaderAt
			switch tt.known {
			case "own":
				known = map[reassemble.Hash]io.ReaderAt{h: countingReader{bytes.NewReader(body), &reads}}
			case "other":
				known = map[reassemble.Hash]io.ReaderAt{h: countingReader{bytes.NewReader([]byte("leaf?")), &reads}}
			}
			kinds := []reassemble.DigestKind{reassemble.KindCRC32, reassemble.KindXXH64}
			rep, err := a.AliasesOf(context.Background(), []reassemble.Hash{h}, kinds, known)
			if err != nil {
				t.Fatal(err)
			}
			if rep.Objects != tt.objects || rep.Skipped != tt.skipped || rep.Added != tt.objects*len(kinds) {
				t.Errorf("%+v, want %d objects, %d skipped", rep, tt.objects, tt.skipped)
			}
			if got := reads.Load() > 0; got != tt.reads {
				t.Errorf("known read: %v, want %v", got, tt.reads)
			}
			as, err := st.Aliases(h)
			if err != nil {
				t.Fatal(err)
			}
			var got []reassemble.DigestKind
			for _, x := range as {
				got = append(got, x.Kind)
			}
			slices.Sort(got)
			want := []reassemble.DigestKind{reassemble.KindCRC32, reassemble.KindXXH64}
			if tt.skipped > 0 {
				want = nil
			}
			if !slices.Equal(got, want) {
				t.Errorf("kinds recorded %v, want %v", got, want)
			}
			if tt.skipped == 0 {
				var c [4]byte
				binary.BigEndian.PutUint32(c[:], crc32.ChecksumIEEE(body))
				if i := slices.IndexFunc(as, func(x reassemble.Alias) bool { return x.Kind == reassemble.KindCRC32 }); i < 0 || !bytes.Equal(as[i].Digest, c[:]) {
					t.Errorf("crc32 recorded %x, want %x", as, c)
				}
			}
			if la, _ := st.Aliases(leaf.ID); len(la) != 0 {
				t.Errorf("an input got aliases: %v", la)
			}
			if tt.twice {
				reads.Store(0)
				rep, err := a.AliasesOf(context.Background(), []reassemble.Hash{h}, kinds, known)
				if err != nil || rep.Objects != 0 || reads.Load() != 0 {
					t.Errorf("second call: %+v, %v, %d reads", rep, err, reads.Load())
				}
			}
		})
	}
	t.Run("errors", func(t *testing.T) {
		a := newArchive(t, memstore.New(), reassemble.NewRegistry())
		if _, err := a.AliasesOf(context.Background(), []reassemble.Hash{{1}}, []reassemble.DigestKind{reassemble.KindCRC32}, nil); !errors.Is(err, reassemble.ErrNotFound) {
			t.Errorf("unknown object: %v", err)
		}
		if _, err := a.AliasesOf(context.Background(), nil, []reassemble.DigestKind{"nope"}, nil); err == nil {
			t.Error("unknown kind: no error")
		}
	})
}

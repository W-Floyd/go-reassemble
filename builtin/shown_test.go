package builtin

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"hash/crc32"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/zipcrypto"
	"github.com/W-Floyd/go-reassemble/internal/listtest"
	zipcryptoop "github.com/W-Floyd/go-reassemble/ops/zipcrypto"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// TestMemberFiles follows a zip's members to their files as a password opens the locked ones,
// as a recipe is undone, and as another takes its place.
func TestMemberFiles(t *testing.T) {
	const pw = "not a listed password"
	text := func(s string) []byte { return bytes.Repeat([]byte(s+" line of the text\n"), 500) }
	deflated := func(b []byte) []byte {
		var c bytes.Buffer
		w, _ := flate.NewWriter(&c, 6)
		w.Write(b)
		w.Close()
		return c.Bytes()
	}
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	add := func(name string, method uint16, locked bool, file []byte) {
		data := file
		if method == zip.Deflate {
			data = deflated(file)
		}
		h := &zip.FileHeader{Name: name, Method: method, CRC32: crc32.ChecksumIEEE(file), UncompressedSize64: uint64(len(file))}
		if locked {
			h.Flags = 1
			data = encryptZip(pw, append([]byte("random head"), byte(h.CRC32>>24)), data)
		}
		h.CompressedSize64 = uint64(len(data))
		w, err := zw.CreateRaw(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	files := map[string][]byte{
		"plain": text("plain"), "deflated": text("deflated"), "empty": {}, "empty deflated": {},
		"stream": deflated(text("deflated")), "locked": text("locked"), "locked deflated": text("locked deflated"),
	}
	add("plain", zip.Store, false, files["plain"])
	add("deflated", zip.Deflate, false, files["deflated"])
	add("empty", zip.Store, false, nil)
	add("empty deflated", zip.Deflate, false, nil)
	add("stream", zip.Store, false, files["stream"])
	add("locked", zip.Store, true, files["locked"])
	add("locked deflated", zip.Deflate, true, files["locked deflated"])
	zw.Close()

	for _, name := range []string{"fsstore", "memstore"} {
		t.Run(name, func(t *testing.T) {
			var st listtest.Store = memstore.New()
			if name == "fsstore" {
				fst, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer fst.Close()
				st = fst
			}
			ctx := context.Background()
			a := newArchive(t, st, Registry())
			d, err := a.Ingest(ctx, bytes.NewReader(z.Bytes()), reassemble.Hint{Path: "z.zip"})
			if err != nil {
				t.Fatal(err)
			}
			raw := map[string]reassemble.Hash{}
			// check has every member be its file, but for those of not.
			check := func(when string, not map[string]reassemble.MemberFile) {
				t.Helper()
				listtest.Check(t, st)
				l, err := st.MembersIn(ctx, d.ID, "")
				if err != nil || len(l.Entries) != len(files) {
					t.Fatalf("%s: %d entries: %v", when, len(l.Entries), err)
				}
				fs, err := st.MemberFiles(ctx, l.Entries)
				if err != nil {
					t.Fatal(err)
				}
				for i, m := range l.Entries {
					raw[m.Name] = m.Member
					f, want := fs[i], *ref(files[m.Name]).Ref
					if n, ok := not[m.Name]; ok {
						if f.Stopped != n.Stopped || f.Stopped != reassemble.NoLayer && f.Member != m.Member || f.Stopped == reassemble.NoLayer && f.Member != n.Member {
							t.Errorf("%s: %s is %+v, want %+v", when, m.Name, f, n)
						}
						continue
					}
					if f.Stopped != reassemble.NoLayer || f.Size != want.Size || f.Member != want.ID && (want.Size > 0 || f.Data == nil) {
						t.Errorf("%s: %s is %+v, want %+v", when, m.Name, f, want)
					}
				}
			}
			locked := reassemble.MemberFile{Stopped: reassemble.Encrypted}
			check("locked", map[string]reassemble.MemberFile{"locked": locked, "locked deflated": locked})
			if _, err := a.Aliases(ctx); err != nil {
				t.Fatal(err)
			}
			check("with aliases", map[string]reassemble.MemberFile{"locked": locked, "locked deflated": locked})
			if err := st.AddNote(zipcrypto.PasswordNote, []string{pw}); err != nil {
				t.Fatal(err)
			}
			a = newArchive(t, st, Registry())
			if _, err := a.Rescan(ctx); err != nil {
				t.Fatal(err)
			}
			check("opened", nil)

			h := raw["locked"]
			rs, err := st.Recipes(h)
			if err != nil || len(rs) != 1 {
				t.Fatalf("%d recipes: %v", len(rs), err)
			}
			id, _ := rs[0].ID()
			if err := st.TrashRecipe(h, id, "test"); err != nil {
				t.Fatal(err)
			}
			check("undone", map[string]reassemble.MemberFile{"locked": locked})
			again := recipe(zipcryptoop.ID, struct{}{}, ref(files["plain"]))
			again.Target, again.Params = rs[0].Target, rs[0].Params
			if _, err := st.PutRecipe(again); err != nil {
				t.Fatal(err)
			}
			check("redone", map[string]reassemble.MemberFile{"locked": {Member: ref(files["plain"]).Ref.ID}})
		})
	}
}

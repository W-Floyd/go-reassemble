package builtin

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	zipcryptoana "github.com/W-Floyd/go-reassemble/analyze/zipcrypto"
	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func bundleNoise(seed byte, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{seed}).Read(b)
	return b
}

// bundleText is n bytes of lines, compressible and unlike another seed's.
func bundleText(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 0))
	var b bytes.Buffer
	for b.Len() < n {
		fmt.Fprintf(&b, "%x line %d of text\n", r.Uint64(), r.IntN(1000))
	}
	return b.Bytes()[:n]
}

func bundleEdit(b []byte, at int, s string) []byte {
	b = slices.Clone(b)
	copy(b[at:], s)
	return b
}

func bundleTar(files ...[]byte) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for i, f := range files {
		w.WriteHeader(&tar.Header{Name: fmt.Sprintf("f%d", i), Mode: 0o644, Size: int64(len(f)), Typeflag: tar.TypeReg})
		w.Write(f)
	}
	w.Close()
	return b.Bytes()
}

func bundleGzip(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func bundleZip(files ...[]byte) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i, f := range files {
		fw, _ := w.Create(fmt.Sprintf("z%d", i))
		fw.Write(f)
	}
	w.Close()
	return b.Bytes()
}

func bundleLocked(plain []byte, password string) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	k := zipcrypto.NewKeys([]byte(password))
	crc := crc32.ChecksumIEEE(plain)
	enc := append(append([]byte("random head"), byte(crc>>24)), plain...)
	k.Encrypt(enc)
	fw, _ := w.CreateRaw(&zip.FileHeader{Name: "secret", Method: zip.Store, Flags: 1, CRC32: crc,
		CompressedSize64: uint64(len(enc)), UncompressedSize64: uint64(len(plain))})
	fw.Write(enc)
	w.Close()
	return b.Bytes()
}

const bundlePassword = "correct-horse"

func bundleRegistry() *reassemble.Registry {
	r := reassemble.NewRegistry()
	for _, op := range Ops() {
		r.RegisterOp(op)
	}
	base := Registry()
	r.SetDiffer(base.Differ())
	for i, an := range base.Analyzers() {
		if an.ID().Name == zipcryptoana.New(r, nil).ID().Name {
			an = zipcryptoana.New(r, []string{bundlePassword})
		}
		r.RegisterAnalyzer(an, 1000-i)
	}
	return r
}

type bundleFile struct {
	name string
	b    []byte
}

func exportBundle(t *testing.T, a *reassemble.Archive, targets, have []bundleFile, keys bool) ([]byte, reassemble.ExportReport) {
	t.Helper()
	items := func(fs []bundleFile) (its []reassemble.BundleItem) {
		for _, f := range fs {
			its = append(its, reassemble.BundleItem{Name: f.name, ID: reassemble.HashBLAKE3.Sum(f.b)})
		}
		return its
	}
	var out bytes.Buffer
	rep, err := a.Export(context.Background(), &out, items(targets), reassemble.ExportOptions{Have: items(have), Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), rep
}

func importBundle(st reassemble.Store, a *reassemble.Archive, bundle []byte, trust bool) error {
	b, err := reassemble.OpenBundle(bytes.NewReader(bundle))
	if err != nil {
		return err
	}
	defer b.Close()
	_, err = a.Import(context.Background(), b, trust)
	return err
}

// TestBundle exports files from a store of them and what else is there, and rebuilds them
// from the bundle and the bytes of those had alone.
func TestBundle(t *testing.T) {
	ctx := context.Background()
	noise, text := bundleNoise(1, 300<<10), bundleText(1, 400<<10)
	text2 := bundleEdit(text, 1000, "a small edit")
	noise2 := bundleEdit(noise, 5000, "a small edit")
	small := bundleNoise(3, 5000)
	big := bundleNoise(4, 20<<20)
	big2 := bundleEdit(bundleEdit(big, 9<<20, "an edit"), 100, "another")
	sparse := slices.Concat(bundleNoise(5, 64<<10), make([]byte, 256<<10), bundleNoise(6, 64<<10))
	for _, tt := range []struct {
		name          string
		others        [][]byte
		targets, have []bundleFile
		keys          bool
		max           int // the bundle's bytes
		check         func(reassemble.ExportReport) bool
	}{
		{name: "one blob", targets: []bundleFile{{"a", noise}}, max: 301 << 10},
		{name: "an empty file", targets: []bundleFile{{"a", nil}}, max: 1 << 10},
		{name: "one object by two names", targets: []bundleFile{{"a", noise}, {"d/a", noise}}, max: 301 << 10},
		{name: "archives sharing a member", max: 360 << 10,
			targets: []bundleFile{{"a.tar", bundleTar(noise, small)}, {"b.tgz", bundleGzip(bundleTar(noise, bundleNoise(7, 40<<10)))}, {"c.zip", bundleZip(small, noise)}}},
		{name: "a file and a delta of it", targets: []bundleFile{{"v1", noise}, {"v2", noise2}}, max: 302 << 10,
			check: func(r reassemble.ExportReport) bool { return r.Whole == 0 }},
		{name: "deltas of a base not asked for", others: [][]byte{text},
			targets: []bundleFile{{"v2", text2}, {"v3", bundleEdit(text, 9000, "another edit")}}, max: 240 << 10},
		{name: "one delta, its base not asked for", others: [][]byte{noise}, targets: []bundleFile{{"v2", noise2}}, max: 301 << 10,
			check: func(r reassemble.ExportReport) bool { return r.Bytes < 310<<10 }},
		{name: "a chunked delta", targets: []bundleFile{{"v1", big}, {"v2", big2}}, max: 20<<20 + 64<<10},

		{name: "had: the file itself", targets: []bundleFile{{"a", noise}}, have: []bundleFile{{"a", noise}}, max: 1 << 10},
		{name: "had: a member of an archive", targets: []bundleFile{{"a", noise}}, have: []bundleFile{{"old", bundleGzip(bundleTar(small, noise))}}, max: 1 << 10},
		{name: "had: the last release", targets: []bundleFile{{"v2.tgz", bundleGzip(bundleTar(noise2, text, small))}},
			have: []bundleFile{{"v1.tgz", bundleGzip(bundleTar(noise, text, small))}}, max: 40 << 10},
		{name: "had: the next release", targets: []bundleFile{{"v1.zip", bundleZip(noise, text, small)}},
			have: []bundleFile{{"v2.zip", bundleZip(noise2, text2, small)}}, max: 40 << 10},
		{name: "had: a chunked delta of it", targets: []bundleFile{{"v1", big}}, have: []bundleFile{{"v2", big2}}, max: 64 << 10},
		{name: "had: chunked, its base", targets: []bundleFile{{"v2", big2}}, have: []bundleFile{{"v1", big}}, max: 64 << 10},
		{name: "had: an image", targets: []bundleFile{{"a.tar", bundleTar(sparse, text2)}},
			have: []bundleFile{{"img", bundleExt4(t, sparse, text)}}, max: 40 << 10},

		{name: "locked", targets: []bundleFile{{"l.zip", bundleLocked(text, bundlePassword)}}, max: 402 << 10,
			check: func(r reassemble.ExportReport) bool { return r.Locked == 1 }},
		{name: "locked, with keys", targets: []bundleFile{{"l.zip", bundleLocked(text, bundlePassword)}}, keys: true, max: 220 << 10,
			check: func(r reassemble.ExportReport) bool { return r.Locked == 0 }},
	} {
		// The store packs whichever way it finds; both ways round must do.
		for _, reversed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reversed=%v", tt.name, reversed), func(t *testing.T) {
				t.Parallel()
				for _, f := range tt.have {
					if f.b == nil {
						t.Skip("no mke2fs")
					}
				}
				from := newArchive(t, memstore.New(), bundleRegistry())
				var all [][]byte
				for _, f := range slices.Concat(tt.have, tt.targets) {
					all = append(all, f.b)
				}
				all = append(tt.others[:len(tt.others):len(tt.others)], all...)
				if reversed {
					slices.Reverse(all)
				}
				for i, b := range all {
					if _, err := from.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: "x"}); err != nil {
						t.Fatal(i, err)
					}
				}
				if _, err := from.Pack(ctx); err != nil {
					t.Fatal(err)
				}
				bundle, rep := exportBundle(t, from, tt.targets, tt.have, tt.keys)
				t.Logf("%d bytes: %+v", len(bundle), rep)
				if len(bundle) > tt.max {
					t.Errorf("bundle is %d bytes, over %d", len(bundle), tt.max)
				}
				if tt.check != nil && !tt.check(rep) {
					t.Errorf("report %+v", rep)
				}
				z, _ := zstd.NewReader(bytes.NewReader(bundle[bytes.IndexByte(bundle, '\n')+1:]), zstd.WithDecoderMaxWindow(1<<30))
				var plain bytes.Buffer
				plain.ReadFrom(z)
				z.Close()
				if leak := bytes.Contains(plain.Bytes(), []byte(`"password"`)); leak != tt.keys {
					t.Errorf("a password in the bundle: %v", leak)
				}
				for _, trust := range []bool{false, true} {
					st := memstore.New()
					a := newArchive(t, st, Registry(), reassemble.WithEffort(reassemble.EffortStore))
					if len(tt.have) > 0 {
						if err := importBundle(st, a, bundle, trust); err == nil || !strings.Contains(err.Error(), tt.have[0].name) {
							t.Errorf("without what it needs: %v", err)
						}
					}
					for _, f := range tt.have {
						if _, err := a.Ingest(ctx, bytes.NewReader(f.b), reassemble.Hint{}); err != nil {
							t.Fatal(err)
						}
					}
					for range 2 { // again, all of it had
						if err := importBundle(st, a, bundle, trust); err != nil {
							t.Fatal(err)
						}
						for _, f := range tt.targets {
							var got bytes.Buffer
							if err := a.Build(ctx, reassemble.HashBLAKE3.Sum(f.b), &got); err != nil || !bytes.Equal(got.Bytes(), f.b) {
								t.Fatalf("%s: %v, %d bytes, want %d", f.name, err, got.Len(), len(f.b))
							}
						}
					}
				}
			})
		}
	}
}

func bundleExt4(t *testing.T, files ...[]byte) []byte {
	if mke2fs() == "" {
		return nil
	}
	var fs []file
	for i, f := range files {
		fs = append(fs, file{fmt.Sprintf("f%d", i), f})
	}
	return makeExt4(t, fs, "4M", "-t", "ext4")
}

// TestBundleBad imports bundles damaged, or made to mislead: each is refused, and no recipe
// of it kept.
func TestBundleBad(t *testing.T) {
	ctx := context.Background()
	from := newArchive(t, memstore.New(), Registry())
	x := bundleTar(bundleNoise(1, 9000), bundleText(1, 9000))
	if _, err := from.Ingest(ctx, bytes.NewReader(x), reassemble.Hint{}); err != nil {
		t.Fatal(err)
	}
	good, _ := exportBundle(t, from, []bundleFile{{"x", x}}, nil, false)
	magic, body := good[:bytes.IndexByte(good, '\n')+1], []byte(nil)
	{
		z, _ := zstd.NewReader(bytes.NewReader(good[len(magic):]), zstd.WithDecoderMaxWindow(1<<30))
		var b bytes.Buffer
		if _, err := b.ReadFrom(z); err != nil {
			t.Fatal(err)
		}
		z.Close()
		body = b.Bytes()
	}
	n, k := binary.Uvarint(body)
	head, rest := body[k:k+int(n)], body[k+int(n):]
	pack := func(head, rest []byte) []byte {
		out := bytes.NewBuffer(slices.Clone(magic))
		z, _ := zstd.NewWriter(out)
		z.Write(binary.AppendUvarint(nil, uint64(len(head))))
		z.Write(head)
		z.Write(rest)
		z.Close()
		return out.Bytes()
	}
	reheaded := func(edit func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(head, &m); err != nil {
			t.Fatal(err)
		}
		edit(m)
		b, _ := json.Marshal(m)
		return pack(b, rest)
	}
	named := func(names ...string) []byte {
		return reheaded(func(m map[string]any) {
			tg := m["targets"].([]any)[0].(map[string]any)
			var ts []any
			for _, n := range names {
				ts = append(ts, map[string]any{"name": n, "id": tg["id"], "size": tg["size"]})
			}
			m["targets"] = ts
		})
	}
	for _, tt := range []struct {
		name   string
		b      []byte
		want   string
		trusts bool // caught when the target is built
	}{
		{"as made", pack(head, rest), "", false},
		{"empty", nil, "not a bundle", false},
		{"another file", x, "not a bundle", false},
		{"a later format", bytes.Replace(good, []byte("bundle 1"), []byte("bundle 2"), 1), "format", false},
		{"cut short", good[:len(good)/2], "", false},
		{"cut between records", pack(head, rest[:len(rest)-9000]), "cut short", false},
		{"more after it", pack(head, append(slices.Clone(rest), 0)), "after its end", false},
		{"a blob changed", pack(head, bundleEdit(rest, len(rest)-100, "changed")), "is wrong", false},
		{"a recipe changed", pack(head, bytes.Replace(rest, []byte(`"segments":[[0,0,`), []byte(`"segments":[[1,0,`), 1)), "", true},
		{"a blob left out", reheaded(func(m map[string]any) { m["blobs"] = 1 }), "", false},
		{"a later op", reheaded(func(m map[string]any) { m["ops"] = []string{"splice@9"} }), "splice@9", false},
		{"another hash", reheaded(func(m map[string]any) { m["hash"] = "sha256" }), "sha256", false},
		{"a wrong size", reheaded(func(m map[string]any) { m["targets"].([]any)[0].(map[string]any)["size"] = 5 }), "not 5", false},
		{"no targets", named(), "no targets", false},
		{"a name leading out", named("../x"), "bad ref name", false},
		{"an absolute name", named("/x"), "bad ref name", false},
		{"a name twice", named("x", "x"), "named twice", false},
		{"a file in a file", named("x", "x/y"), "directory of", false},
	} {
		for _, trust := range []bool{false, true} {
			st := memstore.New()
			a := newArchive(t, st, Registry())
			err := importBundle(st, a, tt.b, trust)
			if tt.name == "as made" {
				if err != nil {
					t.Errorf("%s: %v", tt.name, err)
				}
				continue
			}
			if trust && tt.trusts && err == nil {
				err = a.Build(ctx, reassemble.HashBLAKE3.Sum(x), &bytes.Buffer{})
			} else if rs, _ := st.Recipes(reassemble.HashBLAKE3.Sum(x)); len(rs) > 0 {
				t.Errorf("%s: its recipe was kept", tt.name)
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%s, trust %v: %v, want %q", tt.name, trust, err, tt.want)
			}
		}
	}
}

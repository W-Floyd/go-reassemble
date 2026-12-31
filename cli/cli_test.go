package cli_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/cli"
	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	// Small members live in store.db; "noise" is a blob file, "zeros" a compressed one.
	members := map[string][]byte{"a": bytes.Repeat([]byte("a"), 3000), "b": bytes.Repeat([]byte("b"), 3000),
		"noise": make([]byte, 100<<10), "zeros": make([]byte, 100<<10)}
	rand.NewChaCha8([32]byte{1}).Read(members["noise"])
	for _, name := range []string{"a", "b", "noise", "zeros"} {
		data := members[name]
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		tw.Write(data)
	}
	tw.Close()
	archive := filepath.Join(dir, "x.tar")
	if err := os.WriteFile(archive, tb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	lose := func() { // a member's bytes, and any delta they are built from
		st, err := fsstore.Open(store)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		h := st.Identity().Sum(members["noise"])
		rs, err := st.Recipes(h)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			id, _ := r.ID()
			if err := st.TrashRecipe(h, id, "test"); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.TrashBlob(h, "test"); err != nil {
			t.Fatal(err)
		}
	}
	sum := md5.Sum(tb.Bytes())
	out := filepath.Join(dir, "out.tar")
	// A file no ref will name, for gc to collect.
	loose := filepath.Join(dir, "loose.bin")
	looseData := bytes.Repeat([]byte("loose "), 500)
	if err := os.WriteFile(loose, looseData, 0o644); err != nil {
		t.Fatal(err)
	}
	looseSum := md5.Sum(looseData)
	looseID := reassemble.HashBLAKE3.Sum(looseData).String()
	// The next release of "noise", stored as a delta of it.
	noise2Data := slices.Clone(members["noise"])
	copy(noise2Data[5000:], "a small edit")
	noise2 := filepath.Join(dir, "v2", "noise")
	if err := errors.Join(os.MkdirAll(filepath.Dir(noise2), 0o755), os.WriteFile(noise2, noise2Data, 0o644)); err != nil {
		t.Fatal(err)
	}

	// The tar in a zip under a password from a secrets directory's list.
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	k := zipcrypto.NewKeys([]byte("hunter2"))
	crc := crc32.ChecksumIEEE(tb.Bytes())
	enc := append([]byte("random head"), byte(crc>>24))
	enc = append(enc, tb.Bytes()...)
	k.Encrypt(enc)
	fw, _ := zw.CreateRaw(&zip.FileHeader{Name: "x.tar", Method: zip.Store, Flags: 1, CRC32: crc,
		CompressedSize64: uint64(len(enc)), UncompressedSize64: uint64(tb.Len())})
	fw.Write(enc)
	zw.Close()
	locked := filepath.Join(dir, "locked.zip")
	secrets, empty := filepath.Join(dir, "secrets"), filepath.Join(dir, "empty")
	os.MkdirAll(secrets, 0o700)
	os.MkdirAll(empty, 0o700)
	if err := errors.Join(os.WriteFile(locked, zb.Bytes(), 0o644),
		os.WriteFile(filepath.Join(secrets, "zip_passwords.txt"), []byte("# vendor\nletmein\nhunter2\n"), 0o600)); err != nil {
		t.Fatal(err)
	}

	// A jar: a directory entry, then a file in it.
	var jb bytes.Buffer
	jw := zip.NewWriter(&jb)
	// As jar tools write it: deflated, so an empty deflate stream.
	dw, _ := jw.CreateRaw(&zip.FileHeader{Name: "META-INF/", Method: zip.Deflate, CompressedSize64: 2})
	dw.Write([]byte{3, 0})
	mf, _ := jw.CreateHeader(&zip.FileHeader{Name: "META-INF/MANIFEST.MF", Method: zip.Store})
	mf.Write([]byte("Manifest-Version: 1.0\n"))
	jw.Close()
	jar := filepath.Join(dir, "x.jar")
	jarID := reassemble.HashBLAKE3.Sum(jb.Bytes()).String()
	if err := os.WriteFile(jar, jb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	// "plumless" and "buckeroo" share a CRC-32.
	plum, buck := filepath.Join(dir, "plum"), filepath.Join(dir, "buck")
	if err := errors.Join(os.WriteFile(plum, []byte("plumless"), 0o644), os.WriteFile(buck, []byte("buckeroo"), 0o644)); err != nil {
		t.Fatal(err)
	}
	crc8 := fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte("plumless")))
	plumID, buckID := reassemble.HashBLAKE3.Sum([]byte("plumless")).String(), reassemble.HashBLAKE3.Sum([]byte("buckeroo")).String()
	plumSHA256 := reassemble.HashSHA256.Sum([]byte("plumless")).String()
	plumMD5 := hex.EncodeToString(func() []byte { s := md5.Sum([]byte("plumless")); return s[:] }())
	const xxhPlum = "e6f08bec" // XXH32 of "plumless"
	store2, store3 := filepath.Join(dir, "store2"), filepath.Join(dir, "store3")
	bundle, unbundled := filepath.Join(dir, "bundle"), filepath.Join(dir, "unbundled")

	logFile := filepath.Join(dir, "run.jsonl")
	noSplice := reassemble.NewRegistry()
	for _, op := range builtin.Ops() {
		if op.ID().Name != "splice" {
			noSplice.RegisterOp(op)
		}
	}
	steps := []struct {
		pre     func()
		args    []string
		env     map[string]string // set for this step
		want    string            // in stdout
		log     string            // in stderr
		wantErr string
		file    string               // compare this file with the archive afterwards
		tree    string               // a tree under dir: each member of the archive is in it, under x.tar in locked
		has     map[string][]byte    // files under dir and their bytes
		reg     *reassemble.Registry // in place of builtin's
		same    string               // a store this step must leave as it was, file for file
	}{
		{args: []string{"ingest", "--no-ref", archive}, wantErr: "no store"},
		{args: []string{"--store", store, "init", "--aliases", "all", "--optional-aliases", "none"}},
		{args: []string{"--store", store, "ingest", archive}, wantErr: "needs --ref"},
		// A file is read in place: a tar in one pass, not spooled first.
		{args: []string{"--store", store, "-j", "1", "ingest", "-v", "--aliases", "--ref", "rel/1", archive}, want: "x.tar", log: "proven from one pass"},
		{args: []string{"--store", store, "ref"}, want: "rel/1"},
		{args: []string{"ref"}, env: map[string]string{"REASSEMBLE_STORE": store}, want: "rel/1"},
		{args: []string{"--store", store, "ref"}, env: map[string]string{"REASSEMBLE_STORE": dir}, want: "rel/1"},
		{args: []string{"--store", store, "ref"}, env: map[string]string{"REASSEMBLE_JOBS": "lots"}, wantErr: "$REASSEMBLE_JOBS"},
		// $REASSEMBLE_TUNE and --tune both apply.
		{args: []string{"--store", store, "ref"}, env: map[string]string{"REASSEMBLE_TUNE": "nope=1"}, wantErr: "no tunable"},
		{args: []string{"--store", store, "--tune", "zlib-upto=lots", "ref"}, env: map[string]string{"REASSEMBLE_TUNE": "wide-hash=1"}, wantErr: "not a size"},
		{args: []string{"--version"}, want: "reassemble version "},
		{args: []string{"help"}, want: "--search-numeric-maxlen"},
		// The tunables' list is made from their table.
		{args: []string{"help"}, want: "  rankflate-from SIZE           deflate streams"},
		{args: []string{"ingest", "--help"}, want: "--no-ref"},
		{args: []string{}, wantErr: "usage"},
		{args: []string{"--store", store, "mount"}, wantErr: "one directory"},
		{args: []string{"--store", store, "mount", "--ingests", "0", dir}, wantErr: "1 or more"},
		{args: []string{"--store", store, "mount", "--ignore", "*.part,[", dir}, wantErr: `"[" is not a pattern`},
		{args: []string{"--store", store, "mount", "--ignore", "a/*", dir}, wantErr: `"a/*" is not a pattern`},
		{args: []string{"--store", store, "--read-only", "mount", dir}, wantErr: "--read-only"},
		{args: []string{"--store", store, "mount", store}, wantErr: "is not empty"},
		{args: []string{"--store", store, "ingest", "--nope"}, wantErr: "ingest: unknown flag"},
		{args: []string{"--store", store, "--tune", "nope=1", "ref"}, wantErr: "no tunable"},
		{args: []string{"--store", store, "--tune", "wide-hash", "ref"}, wantErr: "want NAME=VALUE"},
		{args: []string{"--store", store, "--tune", "wide-hash=lots", "ref"}, wantErr: "not a size"},
		{args: []string{"--store", store, "--tune", "zlib-upto=lots", "ref"}, wantErr: "not a size"},
		{args: []string{"--store", store, "--tune", "skip-gap=-1", "ref"}, wantErr: "not a size"},
		{args: []string{"--store", store, "--tune", "lzma-workers=-1", "ref"}, wantErr: "want a count"},
		{args: []string{"--store", store, "--tune", "lzma-workers=2", "ref"}, want: "rel/1"},
		{args: []string{"--store", store, "--tune", "alias-pin=64G,rebuild-sequential=1M,zlib-upto=256K,zipvfs-hold=1G,skip-gap=1M,skip-gap-op=16M", "ref"}, want: "rel/1"},
		{args: []string{"--store", store, "--effort", "lots", "ref"}, wantErr: "--effort"},
		{args: []string{"--store", store, "--log-format", "xml", "ref"}, wantErr: "want text or json"},
		{args: []string{"--store", store, "--debug-addr", "0", "ref"}, want: "rel/1", log: "debug server on http://127.0.0.1:"},
		{args: []string{"--store", store, "--debug-addr", "a:b:c", "ref"}, wantErr: "--debug-addr"},
		{args: []string{"--store", store, "--log", logFile, "--log-format", "json", "ref"}, want: "rel/1"},
		{args: []string{"status", logFile}, wantErr: "no progress"},
		{args: []string{"--store", store, "stats"}, want: "refs        1"},
		{args: []string{"--store", store, "stats", "--json"}, want: `"Refs": 1`},
		{args: []string{"--store", store, "sweep", "--dry-run"}, want: "0 files (0 bytes) would be destroyed; 0 (0 bytes) kept"},
		{args: []string{"--store", store, "--effort", "expose", "ref"}, want: "rel/1"},
		{args: []string{"--store", store, "--tune", "wide-hash=1", "get", "-o", out, "rel/1"}, file: out},
		{args: []string{"benchmark"}, wantErr: "benchmark takes a tunable"},
		{args: []string{"benchmark", "alias-pin"}, wantErr: "no benchmark"},
		{args: []string{"benchmark", "wide-hash", "--quick"}, want: "--tune wide-hash="},
		{args: []string{"benchmark", "rebuild-sequential", "--quick"}, want: "--tune rebuild-sequential="},
		{args: []string{"benchmark", "zlib-upto", "--quick"}, want: "--tune zlib-upto="},
		{args: []string{"benchmark", "ingest", "--try", "zlib-upto", archive}, wantErr: "want NAME=V1,V2"},
		{args: []string{"benchmark", "ingest", "--try", "nope=1", archive}, wantErr: "no tunable"},
		{args: []string{"benchmark", "ingest", "--try", "zlib-upto=lots", archive}, wantErr: "not a size"},
		{args: []string{"benchmark", "ingest", "--runs", "0", archive}, wantErr: "--runs must be"},
		{args: []string{"--store", store, "get", "-o", out, "md5:" + hex.EncodeToString(sum[:])}, file: out},
		{args: []string{"--store", store, "ingest", "--ref", "rel/2", archive}, want: "x.tar"},
		// Refs to one object are each reported, though it is built once.
		{args: []string{"--store", store, "verify", "--all"}, want: "  rel/1\n"},
		{args: []string{"--store", store, "verify", "--all"}, want: "  rel/2\n"},
		{args: []string{"--store", store, "verify", "--all"}, want: "\n2 of 2 refs ok\n"},
		{args: []string{"--store", store, "recipe", "rel/1"}, want: `"op": "splice@1"`},
		// A store is checked for recipes this build cannot run when it opens.
		{args: []string{"--store", store, "ref"}, reg: noSplice, wantErr: "no op for splice@1 ("},
		{args: []string{"--store", store, "--allow-unbuildable", "ref"}, reg: noSplice, want: "rel/1", log: "warning: reassemble: this build has no op for splice@1 ("},
		// The built-in analyzers decode nothing one way.
		{args: []string{"--store", store, "views", "rel/1"}},
		{args: []string{"--store", store, "views"}, wantErr: "views takes one object"},
		{args: []string{"--store", store, "ops"}, want: "analyzer  tar@2"},
		// An op runs on files without a store, for a later build that lacks it.
		{args: []string{"op-build", "--op", "splice@1", "--params", `{"segments":[[0,0,4],[1,4,4]]}`, "--size", "8", plum, buck}, want: "plumeroo"},
		{args: []string{"op-build", "--op", "splice@1", "--params", `{"segments":[[0,0,4],[1,4,4]]}`, "--size", "8", "--range", "3,3", plum, buck}, want: "mer"},
		{args: []string{"op-build", "--op", "splice", "--size", "8", plum}, wantErr: "op-build --op"},
		{args: []string{"op-build", "--op", "splice@1", plum}, wantErr: "needs --size"},
		{args: []string{"op-build", "--op", "splice@1", "--params", "{", "--size", "8", plum}, wantErr: "not JSON"},
		{args: []string{"op-build", "--op", "splice@1", "--size", "8", "--range", "3", plum}, wantErr: "want OFF,N"},
		{args: []string{"op-build", "--op", "splice@1", "--params", `{"segments":[[0,0,8]]}`, "--size", "8", dir}, wantErr: "not a regular file"},
		{args: []string{"--store", store, "ingest", "--aliases", "--ref", "locked", locked}},
		{args: []string{"--store", store, "--secrets", empty, "rescan"}, wantErr: "no keys or password lists"},
		{args: []string{"--store", store, "--secrets", secrets, "rescan"}, want: "1 decomposed"},
		// Finding the password bumped the fingerprint, so the next rescan re-examines the
		// opaque leaves once (opening nothing new); the one after that is idle.
		{args: []string{"--store", store, "--secrets", secrets, "rescan"}, want: "0 decomposed"},
		{args: []string{"--store", store, "--secrets", secrets, "rescan"}, want: "0 blobs tried"},
		// Proposed again the same, nothing is replaced.
		{args: []string{"--store", store, "rescan", "--redo", "tar"}, want: "objects redone, 0 recipes replaced"},
		{args: []string{"--store", store, "rescan", "--redo", "nosuch"}, wantErr: `no analyzer "nosuch"`},
		// A recheck needs no secrets: the AES analyzer is there without them; nothing it made
		// here, nothing undone. tar cannot recheck its recipes.
		{args: []string{"--store", store, "rescan", "--redo", "aes", "--redo-drop", "--dry-run"}, want: "0 objects would be undone"},
		{args: []string{"--store", store, "rescan", "--redo", "tar", "--redo-drop"}, wantErr: "cannot recheck"},
		{args: []string{"--store", store, "rescan", "--redo-drop"}, wantErr: "go with --redo"},
		{args: []string{"--store", store, "rescan", "--redo-better"}, wantErr: "go with --redo"},
		{args: []string{"--store", store, "rescan", "--redo", "tar", "--redo-better"}, wantErr: "cannot reconsider"},
		{args: []string{"--store", store, "rescan", "--redo", "tar", "--redo-better", "--redo-drop"}, wantErr: "does not go with"},
		{args: []string{"--store", store, "rescan", "--redo", "aes", "--redo-drop", "--redo-head-only", "--dry-run"}, want: "0 objects need a full read"},
		{args: []string{"--store", store, "rescan", "--redo", "aes", "--redo-head-only"}, wantErr: "goes with --redo-drop"},
		{args: []string{"--store", store, "rescan", "--redo", "deflate", "--redo-op", "rankflate@1", "--redo-min-side", "1", "--dry-run"}, want: "0 objects, 0 bytes, would be redone"},
		{args: []string{"--store", store, "rescan", "--redo", "deflate", "--redo-min-side", "1"}, wantErr: "goes with --redo-op"},
		{args: []string{"--store", store, "compact", "--mem", "lots"}, wantErr: "compact --mem"},
		{args: []string{"--store", store, "compact"}, want: "blobs tried"},
		{args: []string{"--store", store, "compact"}, want: "nothing to prove or pack since"},
		{args: []string{"--store", store, "compact", "--mem", "1G"}, want: "cascade: "},
		{args: []string{"--store", store, "verify", "locked"}, want: "ok "},
		{args: []string{"--store", store, "doctor"}, want: "0 objects cannot be built, 0 refs"},
		{args: []string{"--store", store, "tree", filepath.Join(dir, "tree")},
			want: "3 refs walked, 0 unchanged; 10 linked, 2 copied (6000 bytes), 0 rebuilt (0 bytes), 0 removed, 0 name clashes", tree: "tree"},
		// Walked again, it finds nothing to change.
		{args: []string{"--store", store, "tree", filepath.Join(dir, "tree")}, want: "3 refs walked, 0 unchanged; 0 linked, 0 copied", tree: "tree"},
		{args: []string{"--store", store, "tree"}, want: filepath.Join(dir, "tree")},
		{args: []string{"--store", store, "tree", filepath.Join(dir, "tree"), "rel/1"}, wantErr: "only -n takes refs"},
		{args: []string{"--store", store, "tree", dir}, wantErr: "not a tree"},
		// Ingest keeps the tree in step: only the new ref is walked.
		{args: []string{"--store", store, "ingest", "--aliases", "--ref", "jar", jar}, log: "1 refs walked, 3 unchanged; 0 linked, 1 copied (22 bytes)",
			has: map[string][]byte{"tree/jar/META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n")}},
		{args: []string{"--store", store, "tree", "-n", filepath.Join(dir, "dry")}, want: "13 files, 0 name clashes"},
		{args: []string{"--store", store, "tree", "-n", filepath.Join(dir, "dry"), "nope"}, wantErr: "not found"},
		// A ref moved: its old files go, its new ones come, linked to copies already there.
		{args: []string{"--store", store, "ref", "jar", "rel/1"}, log: "1 refs walked, 3 unchanged; 4 linked, 0 copied (0 bytes), 0 rebuilt (0 bytes), 1 removed",
			has: map[string][]byte{"tree/jar/a": members["a"]}},
		{args: []string{"--store", store, "ref", "jar", jarID}, log: "1 refs walked, 3 unchanged; 0 linked, 1 copied (22 bytes), 0 rebuilt (0 bytes), 4 removed",
			has: map[string][]byte{"tree/jar/META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n")}},
		{args: []string{"--store", store, "ref", "gone", "rel/1"}},
		{args: []string{"--store", store, "ref", "--delete", "gone"}, log: "4 removed"},
		{args: []string{"--store", store, "ref", "--delete", "gone"}, wantErr: "not found"},
		{args: []string{"--store", store, "ref", "--delete"}, wantErr: "takes one name"},
		{args: []string{"--store", store, "ref", "gone"}, wantErr: "not found"},
		{args: []string{"--store", store, "ref", "--history"}, want: "  jar  " + jarID + " -> "},
		{args: []string{"--store", store, "ref", "--history"}, want: " deleted\n"},
		{args: []string{"--store", store, "gc"}, want: "0 unreferenced objects"},
		{args: []string{"--store", store, "ingest", "--no-ref", loose}, want: "loose.bin"},
		{args: []string{"--store", store, "get", "md5:" + hex.EncodeToString(looseSum[:])}, wantErr: "not found"},
		{args: []string{"--store", store, "aliases"}, want: "1 objects read (3000 bytes), 15 aliases added, 0 failed, 0 provisional recipes proven"},
		{args: []string{"--store", store, "aliases"}, want: "0 objects read"},
		{args: []string{"--store", store, "gc", "--dry-run", "--prune-recipes"}, want: "1 unreferenced objects (0 recipes, 3000 blob bytes) would be moved to trash"},
		{args: []string{"--store", store, "gc", "--dry-run", "--prune-superseded"}, want: "0 superseded recipes would be moved to trash"},
		{args: []string{"--store", store, "get", "md5:" + hex.EncodeToString(looseSum[:])}, want: "loose "},
		{args: []string{"--store", store, "gc"}, want: "1 unreferenced objects (0 recipes, 3000 blob bytes) moved to trash"},
		{args: []string{"--store", store, "get", "md5:" + hex.EncodeToString(looseSum[:])}, wantErr: "not found"},
		{args: []string{"--store", store, "trash"}, want: "  blob  " + looseID + "  "},
		{args: []string{"--store", store, "restore"}, wantErr: "restore takes"},
		{args: []string{"--store", store, "restore", "--missing", "--since", "2h"}, wantErr: "restore takes"},
		{args: []string{"--store", store, "restore", "--since", "lately"}, wantErr: "want a date"},
		{args: []string{"--store", store, "restore", "md5:" + hex.EncodeToString(looseSum[:])}, wantErr: "identity hash only"},
		{args: []string{"--store", store, "restore", strings.Repeat("0", 64)}, want: "lost  ", wantErr: "1 objects still do not build"},
		{args: []string{"--store", store, "restore", "never"}, wantErr: "not found"},
		{args: []string{"--store", store, "restore", "gone"}, want: "0 blobs (0 bytes) and 0 recipes restored"},
		{args: []string{"--store", store, "restore", looseID}, want: "unreached  " + looseID + "\n1 blobs (3000 bytes) and 0 recipes restored"},
		{args: []string{"--store", store, "get", looseID}, want: "loose "},
		{args: []string{"--store", store, "gc"}, want: "1 unreferenced objects (0 recipes, 3000 blob bytes) moved to trash"},
		{args: []string{"--store", store, "restore", "--missing"}, want: "0 blobs"},
		{args: []string{"--store", store, "trash", "--retention", "-1h"}, wantErr: "want a duration"},
		{args: []string{"--store", store, "trash", "--retention", "0s"}},
		{args: []string{"--store", store, "trash"}, want: "  gc  expired\n"},
		{args: []string{"--store", store, "trash", "--retention", "720h"}},
		{args: []string{"--store", store, "verify", "--all", "--aliases"}, want: "ok "},
		// Read-only, reads work and writes fail, and the store's files stay as they were.
		{args: []string{"--store", store, "--read-only", "get", "-o", out, "rel/1"}, file: out, same: store},
		{args: []string{"--store", store, "--read-only", "verify", "--all"}, want: "ok ", same: store},
		{args: []string{"--store", store, "--read-only", "stats"}, want: "refs        4", same: store},
		{args: []string{"--store", store, "--read-only", "lookup", "md5:" + hex.EncodeToString(sum[:])}, want: "md5:" + hex.EncodeToString(sum[:]), same: store},
		{args: []string{"--store", store, "--read-only", "ingest", "--ref", "ro", loose}, wantErr: "read-only", same: store},
		{args: []string{"--store", store, "--read-only", "gc"}, wantErr: "read-only", same: store},
		{args: []string{"--store", store, "pack", "--mem", "64M"}, want: "blobs tried"},
		{args: []string{"--store", store, "ingest", "--ref", "v2", noise2}, log: "1 refs walked, 4 unchanged; 1 linked"},
		// Pack makes one release's noise a delta: its links go, for a copy built from it.
		{args: []string{"--store", store, "pack"}, log: "2 linked, 0 copied (0 bytes), 1 rebuilt (102400 bytes), 3 removed",
			has: map[string][]byte{"tree/v2": noise2Data, "tree/rel/1/noise": members["noise"], "tree/locked/x.tar/noise": members["noise"]}},
		{args: []string{"--store", store, "tree", "--rm", filepath.Join(dir, "tree")}},
		{args: []string{"--store", store, "tree"}, want: ""},
		{args: []string{"--store", store, "pack", "--mem", "lots"}, wantErr: "not a size"},
		{args: []string{"--store", store, "get", "nope"}, wantErr: "not found"},
		// Short checksums collide: a lookup lists every match, and naming an object by one
		// that matches several is an error.
		{args: []string{"--store", store, "ingest", "--aliases", "--no-ref", plum, buck}},
		{args: []string{"--store", store, "lookup", "crc32:" + crc8}, want: plumID, log: "2 objects"},
		{args: []string{"--store", store, "lookup", "crc32:" + crc8 + "@8"}, want: buckID},
		{args: []string{"--store", store, "lookup", "crc32:" + crc8 + "@9"}, wantErr: "1 of 1 not found"},
		{args: []string{"--store", store, "get", "crc32:" + crc8 + "@8"}, wantErr: "matches 2 objects"},
		{args: []string{"--store", store, "get", "xxh32:" + xxhPlum}, want: "plumless"},
		{args: []string{"--store", store2, "init", "--hash", "sha512"}, wantErr: "unknown hash"},
		{args: []string{"--store", store2, "init", "--hash", "sha256", "--aliases", "md5,crc32", "--optional-aliases", "none"}},
		{args: []string{"--store", store2, "ingest", "--aliases", "--ref", "p", plum}, want: plumSHA256},
		{args: []string{"--store", store2, "lookup", "sha256:" + plumSHA256, "md5:" + plumMD5}, want: plumSHA256 + "  8  md5:"},
		{args: []string{"--store", store2, "lookup", "xxh32:" + xxhPlum}, wantErr: "not found"},
		{args: []string{"--store", store2, "aliases", "--optional", "xxh32"}, want: "1 objects read (8 bytes), 1 aliases added"},
		{args: []string{"--store", store2, "aliases", "--kinds", "all"}, want: "1 objects read (8 bytes), 11 aliases added"},
		{args: []string{"--store", store2, "lookup", "xxh32:" + xxhPlum}, want: plumSHA256},
		// Bundles: rel/1 and v2, one's noise a delta of the other's, to files and to stores.
		{args: []string{"--store", store, "--read-only", "export", "-o", bundle, "rel/1", "v2"}, log: "2 objects", same: store},
		{args: []string{"--store", store, "export"}, wantErr: "one or more objects"},
		{args: []string{"--store", store, "export", "nope"}, wantErr: "nope"},
		{args: []string{"--store", store, "export", "rel/1", "rel/1"}, wantErr: "named twice"},
		{args: []string{"unbundle", "-o", unbundled, bundle}, want: "rel/1", file: filepath.Join(unbundled, "rel", "1"),
			has: map[string][]byte{"unbundled/v2": noise2Data}},
		{args: []string{"unbundle", "-o", unbundled, bundle}, wantErr: "v2 exists"},
		{args: []string{"unbundle", "-o", unbundled, archive}, wantErr: "not a bundle"},
		{args: []string{"--store", store2, "import", bundle}, wantErr: "blake3"},
		{args: []string{"--store", store3, "init", "--aliases", "none", "--optional-aliases", "none"}},
		{args: []string{"--store", store3, "import", bundle}, want: "v2", log: "added"},
		{args: []string{"--store", store3, "import", bundle}, log: "0 recipes and 0 blobs"},
		{args: []string{"--store", store3, "verify", "--all"}, want: "2 of 2 refs ok"},
		{args: []string{"--store", store3, "get", "-o", out, "rel/1"}, file: out},
		{args: []string{"--store", store3, "ref", "v2", "rel/1"}},
		{args: []string{"--store", store3, "import", bundle}, wantErr: "ref v2 is already"},
		{args: []string{"--store", store3, "import", "--prefix", "new", bundle}},
		{args: []string{"--store", store3, "ref"}, want: "new/v2"},
		// For a receiver with v2.
		{args: []string{"--store", store, "export", "-o", bundle, "--have", "v2", "rel/1"}, log: "1 objects"},
		{args: []string{"unbundle", "-o", unbundled, bundle}, wantErr: "pass each with --have"},
		{args: []string{"unbundle", "-o", unbundled, "--have", noise2, bundle}, file: filepath.Join(unbundled, "rel", "1")},
		{args: []string{"--store", store, "export", "-o", bundle, "locked"}, log: "sent encrypted"},
		{args: []string{"unbundle", "-o", unbundled, bundle}, has: map[string][]byte{"unbundled/locked": zb.Bytes()}},
		{args: []string{"--store", store, "cache", "warm", "rel/1"}, want: "0 copies made, 0 bytes"},
		{args: []string{"--store", store, "cache", "pin", "rel/1"}, want: "0 copies pinned"},
		{args: []string{"--store", store, "--tune", "copies=0", "cache", "pin", "--whole", "rel/1"}, want: "1 copies pinned", wantErr: "no room"},
		{args: []string{"--store", store, "cache"}, want: "missing  asked for"},
		{args: []string{"--store", store, "--tune", "copies-min-free=0", "cache", "warm", "rel/1"}, want: "1 copies made"},
		{args: []string{"--store", store, "cache", "ls"}, want: "pinned  asked for"},
		{args: []string{"--store", store, "get", "-o", out, "rel/1"}, file: out},
		{args: []string{"--store", store, "cache", "unpin", "rel/1"}, want: "1 copies unpinned"},
		{args: []string{"--store", store, "cache", "unpin"}, wantErr: "which objects?"},
		{args: []string{"--store", store, "cache", "burn"}, wantErr: "want ls, warm, pin or unpin"},
		{args: []string{"--store", store, "frobnicate"}, wantErr: "unknown command"},
		{args: []string{"--store", store, "doctor"}, pre: lose, want: "rel/1  does not build", wantErr: "the store is damaged"},
		{args: []string{"--store", store, "restore", "rel/1"}, want: "1 blobs (102400 bytes)"},
		{args: []string{"--store", store, "doctor"}, want: "0 objects cannot be built, 0 refs"},
		{args: []string{"--store", store, "doctor"}, pre: lose, want: "rel/1  does not build", wantErr: "the store is damaged"},
		{args: []string{"--store", store, "ingest", "--ref", "rel/1", archive}},
		{args: []string{"--store", store, "doctor"}, want: "0 objects cannot be built, 0 refs"},
		{args: []string{"--store", store, "verify", "rel/1"}, want: "ok "},
		{args: []string{"--store", store, "restore", "--since", "1h"}, want: "unreached  " + looseID},
		{args: []string{"--store", store, "verify", "--all"}, want: "ok "},
		{args: []string{"--store", store, "gc"}, want: "moved to trash"},
		{args: []string{"--store", store, "purge"}, want: "0 objects (0 bytes) build without it; 0 blobs, 0 recipes, 0 bytes on disk, destroyed"},
		{args: []string{"--store", store, "purge", "now"}, wantErr: "purge takes no arguments"},
		{args: []string{"--store", store, "gc", "--older-than", "-1h"}, wantErr: "want a duration"},
		{args: []string{"--store", store, "gc", "--older-than", "0s", "--dry-run"}, want: "would be moved to trash"},
		{args: []string{"--store", store, "purge", "--rebuild"}, want: "0 objects (0 bytes) rebuilt; 0 blobs, 0 recipes, 0 bytes on disk, destroyed"},
		{args: []string{"--store", store, "purge", "--older-than", "-1h"}, wantErr: "want a duration"},
		{args: []string{"--store", store, "purge", "--older-than", ""}, wantErr: "want a duration"},
		{args: []string{"--store", store, "purge", "--older-than", "30"}, wantErr: "want a duration"},
		{args: []string{"--store", store, "purge", "--older-than", "24h"}, want: "0 objects (0 bytes) build without it; 0 blobs, 0 recipes, 0 bytes on disk, destroyed"},
		{args: []string{"--store", store, "--read-only", "purge", "--dry-run", "--older-than", "24h"}, want: " 0 blobs, 0 recipes,", same: store},
		{args: []string{"--store", store, "--read-only", "purge", "--dry-run", "--older-than", "0s"}, want: " 0 deletions still needed", same: store},
		{args: []string{"--store", store, "trash", "--retention", "0s"}},
		{args: []string{"--store", store, "--read-only", "purge", "--dry-run"}, want: "would be destroyed", same: store},
		{args: []string{"--store", store, "trash"}, want: looseID},
		{args: []string{"--store", store, "doctor"}, pre: lose, want: "rel/1  does not build", wantErr: "the store is damaged"},
		{args: []string{"--store", store, "purge"}, want: "  reached by rel/1\n", wantErr: "purge stopped"},
		{args: []string{"--store", store, "restore", "rel/1"}, want: "1 blobs"},
		{args: []string{"--store", store, "purge"}, want: " 0 deletions still needed"},
		{args: []string{"--store", store, "trash"}, want: ""},
		{args: []string{"--store", store, "restore", looseID}, wantErr: "still do not build"},
		{args: []string{"--store", store, "verify", "--all"}, want: "ok "},
	}
	for _, s := range steps {
		if s.pre != nil {
			s.pre()
		}
		for k, v := range s.env {
			t.Setenv(k, v)
		}
		var before map[string]string
		if s.same != "" {
			before = snapshot(t, s.same)
		}
		var stdout, stderr bytes.Buffer
		reg := s.reg
		if reg == nil {
			reg = builtin.Registry()
		}
		err := cli.Run(context.Background(), reg, s.args, &stdout, &stderr)
		for k := range s.env {
			os.Unsetenv(k)
		}
		name := strings.Join(s.args, " ")
		switch {
		case s.wantErr != "" && (err == nil || !strings.Contains(err.Error(), s.wantErr)):
			t.Errorf("%s: error %v, want %q", name, err, s.wantErr)
		case s.wantErr == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case !strings.Contains(stdout.String(), s.want):
			t.Errorf("%s: stdout %q lacks %q", name, stdout.String(), s.want)
		case !strings.Contains(stderr.String(), s.log):
			t.Errorf("%s: stderr %q lacks %q", name, stderr.String(), s.log)
		}
		if s.same != "" {
			if after := snapshot(t, s.same); !maps.Equal(before, after) {
				t.Errorf("%s: the store changed: %v, then %v", name, before, after)
			}
		}
		for p, data := range s.has {
			if got, err := os.ReadFile(filepath.Join(dir, p)); err != nil || !bytes.Equal(got, data) {
				t.Errorf("%s: %s: %v, or wrong bytes", name, p, err)
			}
		}
		if s.file != "" {
			got, err := os.ReadFile(s.file)
			if err != nil || !bytes.Equal(got, tb.Bytes()) {
				t.Errorf("%s: %s differs from the archive (%v)", name, s.file, err)
			}
			os.Remove(s.file)
		}
		for _, root := range map[bool][]string{true: {"rel/1", "rel/2", "locked/x.tar"}}[s.tree != ""] {
			for m, data := range members {
				p := filepath.Join(dir, s.tree, root, m)
				if m == "zeros" {
					p += ".zst"
					data = nil // its compressed bytes; that it is there is enough
				}
				got, err := os.ReadFile(p)
				if err != nil || data != nil && !bytes.Equal(got, data) {
					t.Errorf("%s: %s: %v, or wrong bytes", name, p, err)
				}
			}
		}
	}
}

// snapshot is every file under dir by path: its size, mode, modification time and hash.
// SQLite's write-ahead log and its index are left out, and dir itself, which they are made in:
// a reader of the log takes its place in the index.
func snapshot(t *testing.T, dir string) map[string]string {
	m := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir || strings.HasSuffix(p, "-wal") || strings.HasSuffix(p, "-shm") {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		h := ""
		if fi.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h = fmt.Sprintf("%x", md5.Sum(b))
		}
		m[p] = fmt.Sprintf("%d %v %d %s", fi.Size(), fi.Mode(), fi.ModTime().UnixNano(), h)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// describe reads a progress record as status shows it.
func TestDescribe(t *testing.T) {
	for _, tt := range []struct{ rec, want string }{
		{`{"time":"2026-12-14T12:58:40Z","msg":"progress","cmd":"ingest","object":"navi.tar.gz","done":12900000000,"total":40800000000,"objects":118,"peak_rss":9600000000,"elapsed_s":370,"eta_s":800}`,
			"ingest navi.tar.gz: 32% (12.9 of 40.8 GB), 118 objects, peak 9.6 GB, 6m10s in, ~13m20s left (as of 12:58:40)"},
		{`{"msg":"progress","cmd":"packing","done":5e9,"total":2e10,"blobs_done":10,"blobs":40,"elapsed_s":60}`,
			"packing: 25% (5.0 of 20.0 GB), 10 of 40 blobs, 1m0s in"},
		// Resident now beside the peak: memory handed back shows.
		{`{"msg":"progress","cmd":"packing","done":5e9,"total":2e10,"rss":2100000000,"peak_rss":9600000000}`,
			"packing: 25% (5.0 of 20.0 GB), resident 2.1 GB, peak 9.6 GB"},
	} {
		var r map[string]any
		if err := json.Unmarshal([]byte(tt.rec), &r); err != nil {
			t.Fatal(err)
		}
		if got := cli.Describe(r); got != tt.want {
			t.Errorf("describe:\n got %s\nwant %s", got, tt.want)
		}
	}
}

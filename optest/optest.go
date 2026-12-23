// Package optest holds op versions to their past behaviour, for this module's ops and for
// any a consumer registers.
//
// Fixtures live under one directory, a case per directory:
//
//	DIR/<op name>/<version>/<case>/recipe.json
//	DIR/<op name>/<version>/<case>/inputs/<hash hex>
//
// Fixtures name objects by reassemble.DefaultHash. The recipe's target records the hash and
// size the op must build from those inputs, forever. A lock file pins every fixture file's
// SHA-256, so fixtures can be added but never changed or removed.
//
// Inputs a Source can regenerate (deterministic synthetic data) are not written to inputs/:
// only bytes that record past behaviour, such as an encoder's output, need committing. The
// recipe still pins every input by its hash, so a generator that drifts fails the test.
package optest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// Source regenerates input bytes by identity hash; ok is false for bytes it cannot make.
type Source func(h reassemble.Hash) (b []byte, ok bool)

// Generated is a Source for exactly these byte strings, by either identity hash.
func Generated(bs ...[]byte) Source {
	m := map[reassemble.Hash][]byte{}
	for _, b := range bs {
		for _, a := range []reassemble.HashAlgo{reassemble.HashBLAKE3, reassemble.HashSHA256} {
			m[a.Sum(b)] = b
		}
	}
	return func(h reassemble.Hash) ([]byte, bool) {
		b, ok := m[h]
		return b, ok
	}
}

// Golden builds every fixture under dir with the registry's ops and checks each output
// against its recipe's target, and, for an op that is Ranged, that ranges of it read as the
// same bytes. src supplies the inputs not committed; nil for none.
func Golden(t *testing.T, reg *reassemble.Registry, dir string, src Source) {
	t.Helper()
	var cases []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "recipe.json" {
			cases = append(cases, p)
		}
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatalf("no fixtures under %s", dir)
	}
	for _, p := range cases {
		caseDir := filepath.Dir(p)
		rel, _ := filepath.Rel(dir, caseDir)
		t.Run(filepath.ToSlash(rel), func(t *testing.T) {
			r, err := Build(reg, caseDir, src)
			if err != nil {
				t.Fatal(err)
			}
			if r.Got != r.Recipe.Target.Digests() {
				t.Errorf("built %s (%d bytes), fixture records %s (%d bytes)",
					r.Got.ID, r.Got.Size, r.Recipe.Target.ID, r.Recipe.Target.Size)
				return
			}
			if err := checkRanges(reg, caseDir, src, r); err != nil {
				t.Error(err)
			}
		})
	}
}

// Result is a fixture and what building it gave.
type Result struct {
	Recipe *reassemble.Recipe
	Got    reassemble.Digests
	Out    []byte // the bytes built
}

// checkRanges reads ranges of r's target through a Ranged op's BuildRange, by
// Archive.OpenRange, and compares them with r.Out: the first and last bytes, a third from
// the middle, and pairs of bytes spread over it, which cross whatever pieces the op builds
// from.
func checkRanges(reg *reassemble.Registry, caseDir string, src Source, r *Result) error {
	id, err := r.Recipe.OpID()
	if err != nil {
		return err
	}
	if op, ok := reg.Op(id); !ok {
		return nil
	} else if _, ok := op.(reassemble.Ranged); !ok {
		return nil
	}
	size := int64(len(r.Out))
	if size == 0 {
		return nil
	}
	st, err := load(caseDir, r.Recipe, src)
	if err != nil {
		return err
	}
	if _, err := st.PutRecipe(r.Recipe); err != nil {
		return err
	}
	a := reassemble.New(st, reg)
	defer a.Close()
	ranges := [][2]int64{{0, 1}, {size - 1, 1}, {size / 3, size / 3}}
	for i := int64(1); i < 16; i++ {
		ranges = append(ranges, [2]int64{i * size / 16, min(2, size-i*size/16)})
	}
	for _, rg := range ranges {
		rc, err := a.OpenRange(context.Background(), r.Recipe.Target.ID, rg[0], rg[1])
		if err != nil {
			return fmt.Errorf("range [%d, +%d): %w", rg[0], rg[1], err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || !bytes.Equal(b, r.Out[rg[0]:rg[0]+rg[1]]) {
			return fmt.Errorf("range [%d, +%d): %d bytes, not the build's (%v)", rg[0], rg[1], len(b), err)
		}
	}
	return nil
}

// Build builds the fixture in caseDir, taking the inputs not in its inputs/ from src.
func Build(reg *reassemble.Registry, caseDir string, src Source) (*Result, error) {
	b, err := os.ReadFile(filepath.Join(caseDir, "recipe.json"))
	if err != nil {
		return nil, err
	}
	r, err := reassemble.DecodeRecipe(b)
	if err != nil {
		return nil, err
	}
	st, err := load(caseDir, r, src)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	a := reassemble.New(st, reg)
	defer a.Close()
	got, err := a.BuildRecipe(context.Background(), r, &out)
	return &Result{r, got, out.Bytes()}, err
}

// load is a store holding the fixture's inputs: those in caseDir's inputs/, and the rest
// from src.
func load(caseDir string, r *reassemble.Recipe, src Source) (*memstore.Store, error) {
	st := memstore.New()
	ents, err := os.ReadDir(filepath.Join(caseDir, "inputs"))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, e := range ents {
		data, err := os.ReadFile(filepath.Join(caseDir, "inputs", e.Name()))
		if err != nil {
			return nil, err
		}
		if d := st.PutBlob(data); d.ID.String() != e.Name() {
			return nil, fmt.Errorf("input %s has hash %s", e.Name(), d.ID)
		}
	}
	for _, in := range r.Inputs {
		if in.Ref == nil {
			continue
		}
		if _, err := st.BlobSize(in.Ref.ID); err == nil {
			continue
		}
		var b []byte
		ok := false
		if src != nil {
			b, ok = src(in.Ref.ID)
		}
		if !ok {
			return nil, fmt.Errorf("input %s is neither committed nor regenerated", in.Ref.ID)
		}
		st.PutBlob(b)
	}
	return st, nil
}

// WriteFixture records a new case. r.Target.Size must be set; the digests are filled in from
// what the registry's op builds now. Inputs src can regenerate are not written. It refuses
// to touch a case that exists. Use it once, when an op version is created; the
// lock then freezes the case.
func WriteFixture(reg *reassemble.Registry, dir, name string, r *reassemble.Recipe, inputs [][]byte, src Source) error {
	id, err := r.OpID()
	if err != nil {
		return err
	}
	caseDir := filepath.Join(dir, id.Name, fmt.Sprint(id.Version), name)
	if _, err := os.Stat(caseDir); err == nil {
		return fmt.Errorf("optest: %s exists; fixtures are never rewritten", caseDir)
	}
	st := memstore.New()
	for _, in := range inputs {
		st.PutBlob(in)
	}
	a := reassemble.New(st, reg)
	defer a.Close()
	got, err := a.BuildRecipe(context.Background(), r, io.Discard)
	if err != nil {
		return err
	}
	r.Target = reassemble.TargetOf(got)
	enc, err := r.Encode()
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	json.Indent(&pretty, enc, "", "  ")
	pretty.WriteByte('\n')
	if err := os.MkdirAll(caseDir, 0o755); err != nil {
		return err
	}
	for _, in := range inputs {
		h := reassemble.DefaultHash.Sum(in)
		if src != nil {
			if _, ok := src(h); ok {
				continue
			}
		}
		if err := os.MkdirAll(filepath.Join(caseDir, "inputs"), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(caseDir, "inputs", hex.EncodeToString(h[:])), in, 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(caseDir, "recipe.json"), pretty.Bytes(), 0o644)
}

// Lock checks the fixtures under dir against lockPath, which lists "sha256  path" for every
// fixture file. It fails if:
//   - a locked file is missing or changed (fixtures are append-only);
//   - a file is not locked, unless update is set, which appends it;
//   - an op version that has locked fixtures is not registered (released ops are forever);
//   - a registered op version has no fixtures (no op ships untested).
func Lock(t *testing.T, reg *reassemble.Registry, dir, lockPath string, update bool) {
	t.Helper()
	locked, err := readLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	actual := map[string]string{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		h := sha256.Sum256(b)
		actual[filepath.ToSlash(rel)] = hex.EncodeToString(h[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for p, h := range locked {
		switch a, ok := actual[p]; {
		case !ok:
			t.Errorf("%s: locked fixture is missing", p)
		case a != h:
			t.Errorf("%s: locked fixture changed (fixtures are never rewritten; add a case or a version)", p)
		}
	}
	var added []string
	for p := range actual {
		if _, ok := locked[p]; !ok {
			added = append(added, p)
		}
	}
	slices.Sort(added)
	if len(added) > 0 && !update {
		t.Errorf("fixtures not in %s (run with -update-lock to add them): %s", lockPath, strings.Join(added, ", "))
	}
	if len(added) > 0 && update {
		f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range added {
			fmt.Fprintf(f, "%s  %s\n", actual[p], p)
			locked[p] = actual[p]
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	lockedOps := map[reassemble.OpID]bool{}
	for p := range locked {
		id, ok := opOf(p)
		if !ok {
			t.Errorf("%s: not under <op>/<version>/", p)
			continue
		}
		lockedOps[id] = true
	}
	for _, id := range slices.SortedFunc(maps.Keys(lockedOps), func(a, b reassemble.OpID) int { return strings.Compare(a.String(), b.String()) }) {
		if _, ok := reg.Op(id); !ok {
			t.Errorf("op %s has locked fixtures but is not registered: released op versions are never removed", id)
		}
	}
	for _, op := range reg.Ops() {
		if !lockedOps[op.ID()] {
			t.Errorf("op %s has no locked fixtures", op.ID())
		}
	}
}

// opOf is the op of the fixture file p, <op>/<version>/<case>/...: a consumer's op name has
// slashes itself (example.com/name), so its version is the first element that is a number.
func opOf(p string) (reassemble.OpID, bool) {
	parts := strings.Split(p, "/")
	for i := 1; i < len(parts)-1; i++ {
		if id, err := reassemble.ParseOpID(strings.Join(parts[:i], "/") + "@" + parts[i]); err == nil {
			return id, true
		}
	}
	return reassemble.OpID{}, false
}

func readLock(path string) (map[string]string, error) {
	out := map[string]string{}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		h, p, ok := strings.Cut(line, "  ")
		if !ok || len(h) != 64 {
			return nil, fmt.Errorf("%s:%d: want \"sha256  path\"", path, n)
		}
		if _, dup := out[p]; dup {
			return nil, fmt.Errorf("%s:%d: %s is locked twice", path, n, p)
		}
		out[p] = h
	}
	return out, sc.Err()
}

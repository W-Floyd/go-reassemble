package cli_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/cli"
)

// TestUnbundleNames unbundles two files whose names some disks take for one: both are written,
// or where this disk is such a one, neither, and it says so.
func TestUnbundleNames(t *testing.T) {
	for _, tt := range []struct{ name, a, b string }{
		{"distinct", "d/a", "d/b"},
		{"by case", "d/A", "d/a"},
		{"by a directory's case", "D/a", "d/a"},
		{"by how a letter is composed", "d/\u00e9", "d/e\u0301"},
		{"a file and a directory, by case", "d/A", "d/a/b"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			run := func(args ...string) error {
				return cli.Run(context.Background(), builtin.Registry(), args, io.Discard, io.Discard)
			}
			store, bundle, out := filepath.Join(dir, "store"), filepath.Join(dir, "bundle"), filepath.Join(dir, "out")
			if err := run("--store", store, "init"); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{tt.a, tt.b} {
				p := filepath.Join(dir, "in")
				if err := os.WriteFile(p, []byte("data of "+name), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := run("--store", store, "ingest", "--ref", name, p); err != nil {
					t.Fatal(err)
				}
			}
			if err := run("--store", store, "export", "-o", bundle, tt.a, tt.b); err != nil {
				t.Fatal(err)
			}
			probe := filepath.Join(dir, "probe")
			if err := os.MkdirAll(filepath.Dir(filepath.Join(probe, tt.a)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(probe, tt.a), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			second := tt.b
			if tt.b == "d/a/b" {
				second = "d/a"
			}
			_, err := os.Lstat(filepath.Join(probe, second))
			clash := err == nil
			t.Logf("one to this disk: %v", clash)

			err = run("unbundle", "-o", out, bundle)
			if clash {
				if err == nil || !strings.Contains(err.Error(), "may ignore case") {
					t.Errorf("%v; want it refused", err)
				}
				if es, err := os.ReadDir(out); err != nil || len(es) > 0 {
					t.Errorf("left %v, %v; want nothing", es, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{tt.a, tt.b} {
				if got, err := os.ReadFile(filepath.Join(out, name)); err != nil || !bytes.Equal(got, []byte("data of "+name)) {
					t.Errorf("%s: %q, %v", name, got, err)
				}
			}
		})
	}
}

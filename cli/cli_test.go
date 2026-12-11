package cli_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/cli"
)

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, name := range []string{"a", "b"} {
		data := bytes.Repeat([]byte(name), 3000)
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		tw.Write(data)
	}
	tw.Close()
	archive := filepath.Join(dir, "x.tar")
	if err := os.WriteFile(archive, tb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := md5.Sum(tb.Bytes())
	out := filepath.Join(dir, "out.tar")

	steps := []struct {
		args    []string
		want    string // in stdout
		wantErr string
		file    string // compare this file with the archive afterwards
	}{
		{args: []string{"ingest", archive}, wantErr: "no store"},
		{args: []string{"-store", store, "init"}},
		{args: []string{"-store", store, "ingest", "-ref", "rel/1", archive}, want: "x.tar"},
		{args: []string{"-store", store, "ref"}, want: "rel/1"},
		{args: []string{"-store", store, "get", "-o", out, "rel/1"}, file: out},
		{args: []string{"-store", store, "get", "-o", out, "md5:" + hex.EncodeToString(sum[:])}, file: out},
		{args: []string{"-store", store, "verify", "-all"}, want: "ok "},
		{args: []string{"-store", store, "recipe", "rel/1"}, want: `"op": "splice@1"`},
		{args: []string{"-store", store, "ops"}, want: "analyzer  tar@1"},
		{args: []string{"-store", store, "get", "nope"}, wantErr: "not found"},
		{args: []string{"-store", store, "frobnicate"}, wantErr: "unknown command"},
	}
	for _, s := range steps {
		var stdout, stderr bytes.Buffer
		err := cli.Run(context.Background(), builtin.Registry(), s.args, &stdout, &stderr)
		name := strings.Join(s.args, " ")
		switch {
		case s.wantErr != "" && (err == nil || !strings.Contains(err.Error(), s.wantErr)):
			t.Errorf("%s: error %v, want %q", name, err, s.wantErr)
		case s.wantErr == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case !strings.Contains(stdout.String(), s.want):
			t.Errorf("%s: stdout %q lacks %q", name, stdout.String(), s.want)
		}
		if s.file != "" {
			got, err := os.ReadFile(s.file)
			if err != nil || !bytes.Equal(got, tb.Bytes()) {
				t.Errorf("%s: %s differs from the archive (%v)", name, s.file, err)
			}
			os.Remove(s.file)
		}
	}
}

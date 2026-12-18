package reassemble_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// An op runs outside any store on input files: a range of its output is that range of the
// whole, whether the op builds ranges itself or the whole is cut down.
func TestRunOp(t *testing.T) {
	reg := reassemble.NewRegistry()
	for _, op := range []reassemble.Op{catOp{}, patternOp{}} {
		if err := reg.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	var files []reassemble.Input
	for _, s := range []string{"plumless", "buckeroo"} {
		p := filepath.Join(dir, s)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		files = append(files, reassemble.FileInput(f, int64(len(s))))
	}
	cat, pattern := reassemble.OpID{Name: "cat", Version: 1}, reassemble.OpID{Name: "pattern", Version: 1}
	for _, tt := range []struct {
		name         string
		op           reassemble.OpID
		inputs       []reassemble.Input
		size, off, n int64
		wantErr      string
	}{
		{"whole", cat, files, 16, 0, 16, ""},
		{"a range, cut from the whole", cat, files, 16, 5, 6, ""},
		{"the end", cat, files, 16, 12, 4, ""},
		{"empty", cat, files, 16, 16, 0, ""},
		{"a range, built as one", pattern, nil, 1 << 20, 70000, 3000, ""},
		{"past the end", cat, files, 16, 10, 7, "range"},
		{"no such op", reassemble.OpID{Name: "nope", Version: 1}, files, 16, 0, 16, "no op nope@1"},
		{"rejected by the op", cat, files, 17, 0, 17, "inputs sum to 16"},
	} {
		var got bytes.Buffer
		err := reassemble.RunOp(context.Background(), reg, tt.op, nil, tt.inputs, tt.size, tt.off, tt.n, dir, &got)
		if tt.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("%s: error %v, want %q", tt.name, err, tt.wantErr)
			}
			continue
		}
		var whole bytes.Buffer
		if err == nil {
			err = reassemble.RunOp(context.Background(), reg, tt.op, nil, tt.inputs, tt.size, 0, tt.size, dir, &whole)
		}
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
		} else if want := whole.Bytes()[tt.off : tt.off+tt.n]; !bytes.Equal(got.Bytes(), want) {
			t.Errorf("%s: %q, want %q", tt.name, got.Bytes(), want)
		}
	}
}

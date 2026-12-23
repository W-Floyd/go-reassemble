package cli_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/W-Floyd/go-reassemble/analyze/aes"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/cli"
	"github.com/W-Floyd/go-reassemble/examples/xorfile"
)

// A consumer's command, with a name, an op, an AES analyzer and commands of its own.
func TestExtended(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte("content "), 2000)
	file := []byte("XOR1")
	for _, b := range content {
		file = append(file, b^0x5a)
	}
	in, keys, out := filepath.Join(dir, "in"), filepath.Join(dir, "keys"), filepath.Join(dir, "out")
	if err := os.WriteFile(in, file, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, "key"), []byte(hex.EncodeToString(make([]byte, 16))), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := builtin.Registry()
	if err := xorfile.Register(reg); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterAnalyzer(aes.New(reg, nil), 20); err != nil {
		t.Fatal(err)
	}
	count := cli.WithCommands(func(app *cli.App) []*cobra.Command {
		return []*cobra.Command{{Use: "count", Short: "count refs", RunE: app.RunE(func(_ context.Context, args []string) error {
			if len(args) > 0 {
				return cli.UsageError("count takes no arguments")
			}
			st, _, err := app.Open()
			if err != nil {
				return err
			}
			refs, err := st.Refs()
			fmt.Fprintf(app.Stdout(), "%d refs\n", len(refs))
			return err
		})}}
	})
	t.Setenv("MY_TOOL_STORE", filepath.Join(dir, "store"))
	t.Setenv("REASSEMBLE_STORE", filepath.Join(dir, "not this one"))
	named := []cli.Option{cli.WithName("my-tool"), count}
	for _, tt := range []struct {
		args    string
		opts    []cli.Option
		want    string
		wantErr string
	}{
		{args: "--version", want: "my-tool version "},
		{args: "--help", want: "MY_TOOL_STORE"},
		{args: "init"},
		{args: "ingest --secrets " + keys + " --ref a " + in},
		{args: "recipe a", want: `"tool": "my-tool"`},
		{args: "recipe a", want: `"op": "example.com/xorfile@1"`},
		{args: "verify a", want: "1 of 1 refs ok"},
		{args: "count", want: "1 refs"},
		{args: "count x", wantErr: "takes no arguments"},
		{args: "tree " + out, want: "1 refs walked"},
		{args: "count", opts: []cli.Option{cli.WithName("my-tool")}, wantErr: "unknown command"},
		{args: "count", opts: append(named, count), wantErr: "added twice"},
	} {
		opts := tt.opts
		if opts == nil {
			opts = named
		}
		var stdout, stderr bytes.Buffer
		err := cli.Run(context.Background(), reg, strings.Fields(tt.args), &stdout, &stderr, opts...)
		if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
			t.Fatalf("%s: %v, want %q", tt.args, err, tt.wantErr)
		}
		if !strings.Contains(stdout.String(), tt.want) {
			t.Errorf("%s: %q, want %q", tt.args, stdout.String(), tt.want)
		}
	}
	if got, err := os.ReadFile(filepath.Join(out, "a")); err != nil || !bytes.Equal(got, content) {
		t.Errorf("the tree has %d bytes for a (%v), not its content", len(got), err)
	}
	// The built-in command refuses the store, naming the op it lacks.
	err := cli.Run(context.Background(), builtin.Registry(), []string{"--store", filepath.Join(dir, "store"), "verify", "a"}, new(bytes.Buffer), new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), xorfile.ID.String()) {
		t.Errorf("without the op: %v", err)
	}
}

package xorfile

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// scripts/build-cli.sh makes a command with this package's op, which stores and rebuilds a file.
func TestBuildCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a command")
	}
	tools := []string{"go", "sh"}
	if runtime.GOOS == "linux" {
		tools = append(tools, "zig")
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no ", tool)
		}
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "my-tool")
	run := func(name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Env = append(os.Environ(), "MY_TOOL_STORE="+filepath.Join(dir, "store"), "VERSION=v1.2.3")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, stderr.String())
		}
		return string(out)
	}
	run("../../scripts/build-cli.sh", "--prebuilt", "--with", "github.com/W-Floyd/go-reassemble/examples/xorfile", "-o", tool)
	if v := run(tool, "--version"); !strings.HasPrefix(v, "my-tool version v1.2.3 (") || !strings.Contains(v, "; go-reassemble ") {
		t.Errorf("version %q", v)
	}
	file := []byte(magic + "\x32\x33")
	in := filepath.Join(dir, "in")
	if err := os.WriteFile(in, file, 0o644); err != nil {
		t.Fatal(err)
	}
	run(tool, "init")
	run(tool, "ingest", "--ref", "a", in)
	if r := run(tool, "recipe", "a"); !strings.Contains(r, ID.String()) {
		t.Errorf("not stored by the op: %s", r)
	}
	if got := run(tool, "get", "a"); got != string(file) {
		t.Errorf("rebuilt %q, want %q", got, file)
	}
}

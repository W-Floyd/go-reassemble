package reassemble

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestCoresIn(t *testing.T) {
	root := t.TempDir()
	// Four threads on two cores.
	for cpu, sib := range []string{"0,2", "1,3", "0,2", "1,3"} {
		d := filepath.Join(root, fmt.Sprintf("cpu%d", cpu), "topology")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "thread_siblings_list"), []byte(sib+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(root, "cpufreq"), 0o755)
	if got := coresIn(root); got != 2 {
		t.Errorf("coresIn = %d, want 2", got)
	}
}

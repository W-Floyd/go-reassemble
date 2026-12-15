package reassemble

import (
	"os"
	"path/filepath"
)

// physicalCores is the number of distinct cores behind the online CPUs, or 0 if unknown.
func physicalCores() int { return coresIn("/sys/devices/system/cpu") }

// coresIn counts distinct sibling sets under a sysfs cpu directory.
func coresIn(root string) int {
	paths, _ := filepath.Glob(filepath.Join(root, "cpu[0-9]*", "topology", "thread_siblings_list"))
	seen := map[string]bool{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return 0
		}
		seen[string(b)] = true
	}
	return len(seen)
}

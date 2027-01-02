package cli

import (
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// limitHeap has the heap collected sooner as it nears what the machine can spare, unless $GOMEMLIMIT says:
// by GOGC alone it grows to twice what is live, and a rescan with 20 GB live was killed at 50.
func limitHeap() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	meminfo, _ := os.ReadFile("/proc/meminfo") // not there but on Linux: no limit
	cgroup, _ := os.ReadFile("/sys/fs/cgroup/memory.max")
	if n := heapLimit(string(meminfo), string(cgroup)); n > 0 {
		debug.SetMemoryLimit(n)
	}
}

// heapLimit is three quarters of what is available, the rest being for memory outside the heap, but no
// less than a quarter of all there is: what fills the machine now may not for long, and a limit under
// what is live only burns CPU. 0 if it is not known.
func heapLimit(meminfo, cgroup string) int64 {
	kb := map[string]int64{}
	for line := range strings.Lines(meminfo) {
		name, rest, _ := strings.Cut(line, ":")
		if f := strings.Fields(rest); len(f) > 0 {
			kb[name], _ = strconv.ParseInt(f[0], 10, 64)
		}
	}
	total, free := kb["MemTotal"]<<10, kb["MemAvailable"]<<10
	if total <= 0 || free <= 0 {
		return 0
	}
	most, err := strconv.ParseInt(strings.TrimSpace(cgroup), 10, 64)
	if err != nil || most <= 0 { // "max"
		most = math.MaxInt64
	}
	total, free = min(total, most), min(free, most)
	return max(free/4*3, total/4)
}

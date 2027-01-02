package cli

import "testing"

func TestHeapLimit(t *testing.T) {
	for _, tt := range []struct {
		name, meminfo, cgroup string
		want                  int64
	}{
		{"most of what is available", "MemTotal:       134217728 kB\nMemFree:  1 kB\nMemAvailable:   67108864 kB\n", "max\n", 48 << 30},
		{"a full machine", "MemTotal:       134217728 kB\nMemAvailable:   1048576 kB\n", "", 32 << 30},
		{"a container's share", "MemTotal:       134217728 kB\nMemAvailable:   67108864 kB\n", "8589934592\n", 6 << 30},
		{"a container of a full machine", "MemTotal:       134217728 kB\nMemAvailable:   1048576 kB\n", "8589934592\n", 2 << 30},
		{"no meminfo", "", "max\n", 0},
		{"no MemAvailable", "MemTotal: 134217728 kB\n", "max\n", 0},
		{"not numbers", "MemTotal: x kB\nMemAvailable:\n", "x", 0},
	} {
		if got := heapLimit(tt.meminfo, tt.cgroup); got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, got, tt.want)
		}
	}
}

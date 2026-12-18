// hdiffmem checks internal/hdiffpatch's memory estimates against the peak RSS of real
// diffs and patches, each run in a child process so its peak is its own.
//
//	hdiffmem [-sizes 16,64,256] [-kinds similar,unrelated,noise]
//	hdiffmem pair BASE TARGET   one real pair: sizes, times, peaks and the cascade's scores
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
	"github.com/W-Floyd/go-reassemble/internal/minhash"
	"github.com/W-Floyd/go-reassemble/spike/zstddelta"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "child":
			child(os.Args[2:])
			return
		case "pair":
			pair(os.Args[2], os.Args[3])
			return
		}
	}
	sizes := flag.String("sizes", "16,64,256", "old and new sizes, MiB")
	kinds := flag.String("kinds", "similar,unrelated,noise", "content")
	flag.Parse()
	fmt.Printf("%-10s %6s %8s %10s %10s %10s %8s %8s\n", "kind", "MiB", "mode", "patch", "peak MB", "est MB", "est/pk", "secs")
	for _, k := range strings.Split(*kinds, ",") {
		for _, s := range strings.Split(*sizes, ",") {
			for _, mode := range []string{"diff", "diff4", "stream", "patch"} {
				run(k, s, mode)
			}
		}
	}
}

func run(kind, size, mode string) {
	if mode == "patch" {
		// The patch is made by a child of its own, so that its peak is not this one's.
		if err := exec.Command(os.Args[0], "child", kind, size, "makepatch").Run(); err != nil {
			fmt.Println(kind, size, mode, err)
			return
		}
	}
	cmd := exec.Command(os.Args[0], "child", kind, size, mode)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Println(kind, size, mode, err)
		return
	}
	ru := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	var patch, est, base int64
	var secs float64
	fmt.Sscan(out.String(), &patch, &est, &base, &secs)
	peak := (int64(ru.Maxrss)*maxrssUnit - base) // what the measured call added
	fmt.Printf("%-10s %6s %8s %10d %10.0f %10.0f %8.2f %8.2f\n", kind, size, mode, patch, float64(peak)/1e6, float64(est)/1e6, float64(est)/float64(peak), secs)
}

func gen(kind string, n int, old, new []byte) {
	r := rand.New(rand.NewPCG(uint64(n), 7))
	fill := func(b []byte) {
		for i := 0; i < len(b); i += 8 {
			v := r.Uint64()
			for j := 0; j < 8 && i+j < len(b); j++ {
				b[i+j] = byte(v >> (8 * j))
			}
		}
	}
	records := func(b []byte) {
		words := []string{"north", "south", "east", "west", "road", "exit", "poi"}
		for i := 0; i < len(b); {
			s := fmt.Sprintf("rec%08d%s%d;", i, words[r.IntN(len(words))], r.IntN(1000))
			i += copy(b[i:], s)
		}
	}
	switch kind {
	case "noise":
		fill(old)
		copy(new, old)
		for i := 0; i < len(new); i += 4096 {
			new[i]++
		}
	case "unrelated":
		records(old)
		fill(new)
	default:
		records(old)
		copy(new, old)
		for i := 0; i < len(new); i += 997 {
			new[i]++
		}
	}
}

// child runs one measured call and prints the patch size, the estimate, the RSS before the
// call (so the parent can take what the inputs alone cost out of the peak, where the
// estimate does not count them) and seconds.
func child(args []string) {
	kind, mode := args[0], args[2]
	mib, _ := strconv.Atoi(args[1])
	n := mib << 20
	old, new := hdiffpatch.NewBuffer(n), hdiffpatch.NewBuffer(n)
	gen(kind, n, old.Bytes(), new.Bytes())
	debug.FreeOSMemory()
	var est int64
	var patch []byte
	var err error
	switch mode {
	case "diff", "diff4":
		est = hdiffpatch.DiffMemory(int64(n), int64(n)) - 2*int64(n)
	case "stream":
		est = hdiffpatch.StreamMemory(int64(n), int64(n))
	case "makepatch":
		patch, err = hdiffpatch.DiffBuffers(old, new, runtime.NumCPU())
		check(err)
		check(os.WriteFile(patchFile(kind, mib), patch, 0o644))
		return
	case "patch":
		patch, err = os.ReadFile(patchFile(kind, mib))
		check(err)
		os.Remove(patchFile(kind, mib))
		est = hdiffpatch.PatchMemory()
	}
	base := rss()
	t0 := time.Now()
	switch mode {
	case "diff":
		patch, err = hdiffpatch.DiffBuffers(old, new, 1)
	case "diff4":
		patch, err = hdiffpatch.DiffBuffers(old, new, 4)
	case "stream":
		var size int64
		_, size, err = hdiffpatch.DiffStream(bytes.NewReader(old.Bytes()), int64(n), bytes.NewReader(new.Bytes()), int64(n), hdiffpatch.ScreenLevel, false)
		patch = make([]byte, size)
	case "patch":
		_, err = hdiffpatch.Patch(bytes.NewReader(old.Bytes()), int64(n), bytes.NewReader(patch), int64(len(patch)), int64(n), io.Discard)
	}
	check(err)
	fmt.Println(len(patch), est, base, time.Since(t0).Seconds())
}

// pair reports what pack's cascade would see of one real pair.
func pair(basePath, targetPath string) {
	base, err := os.ReadFile(basePath)
	check(err)
	target, err := os.ReadFile(targetPath)
	check(err)
	sb, stt := minhash.Sum(base), minhash.Sum(target)
	fmt.Printf("minhash 64: %.3f  32: %.3f\n", stt.W64.Similarity(&sb.W64), stt.W32.Similarity(&sb.W32))
	alone, err := hdiffpatch.AloneSize(bytes.NewReader(target), int64(len(target)), 1)
	check(err)
	fmt.Printf("alone (zstd-%d): %d bytes\n", hdiffpatch.Level, alone)
	t0 := time.Now()
	scr, err := hdiffpatch.Screen(bytes.NewReader(base), int64(len(base)), bytes.NewReader(target), int64(len(target)))
	check(err)
	fmt.Printf("screen (-s-64, zstd-%d): %d bytes, %.1fs\n", hdiffpatch.ScreenLevel, scr, time.Since(t0).Seconds())
	t0 = time.Now()
	p, err := hdiffpatch.Diff(base, target, runtime.NumCPU())
	check(err)
	fmt.Printf("diff (-m, zstd-%d): %d bytes, %.1fs\n", hdiffpatch.Level, len(p), time.Since(t0).Seconds())
	if len(base)+len(target) <= 512<<20 {
		t0 = time.Now()
		z, _, err := zstddelta.Encode(base, target)
		check(err)
		fmt.Printf("zstd delta: %d bytes, %.1fs\n", len(z), time.Since(t0).Seconds())
	}
}

func patchFile(kind string, mib int) string {
	return fmt.Sprintf("%s/hdiffmem-%s-%d.patch", os.TempDir(), kind, mib)
}

func rss() int64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return int64(ru.Maxrss) * maxrssUnit
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

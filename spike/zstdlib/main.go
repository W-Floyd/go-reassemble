// zstdlib compares the in-process delta encoder (spike/zstddelta, klauspost's zstd) with the
// reference zstd (libzstd, through its CLI: --patch-from, long-distance matching, threads)
// on the same pairs: delta size, time and peak memory. Either delta decodes as a zstd patch.
//
//	zstdlib synthetic                          made pairs, in a temporary directory
//	zstdlib pair TAR1 MEMBER1 TAR2 MEMBER2     two tar members (base, target)
package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/W-Floyd/go-reassemble/internal/libzstd"
	"github.com/W-Floyd/go-reassemble/spike/zstddelta"
)

type result struct {
	name  string
	size  int
	secs  float64
	maxMB float64
	err   error
}

// goEncode runs the in-process encoder in a child of this program, so its peak memory is
// its own.
func goEncode(dir string) result {
	return child("go (klauspost, best)", os.Args[0], "encode-go", filepath.Join(dir, "base"), filepath.Join(dir, "target"), filepath.Join(dir, "go.zst"))
}

func cliEncode(dir string, level int, threads bool) result {
	base, target := filepath.Join(dir, "base"), filepath.Join(dir, "target")
	st, _ := os.Stat(base)
	tt, _ := os.Stat(target)
	wl := bits.Len64(uint64(st.Size()+tt.Size()-1)) + 1 // as zstd's own --patch-from sizing
	wl = min(max(wl, 20), 31)
	out := filepath.Join(dir, fmt.Sprintf("cli%d.zst", level))
	args := []string{"-q", "-f", "-" + strconv.Itoa(level), "--long=" + strconv.Itoa(wl), "--patch-from=" + base, target, "-o", out}
	if level > 19 {
		args = append([]string{"--ultra"}, args...)
	}
	name := fmt.Sprintf("zstd -%d --long --patch-from", level)
	if threads {
		args = append([]string{"-T0"}, args...)
		name += " -T0"
	}
	return child(name, "zstd", args...)
}

func child(name, prog string, args ...string) result {
	cmd := exec.Command(prog, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	t0 := time.Now()
	err := cmd.Run()
	r := result{name: name, secs: time.Since(t0).Seconds(), err: err}
	if err != nil {
		r.err = fmt.Errorf("%v: %s", err, stderr.String())
		return r
	}
	if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok {
		r.maxMB = float64(ru.Maxrss) / maxrssPerMB
	}
	out := args[len(args)-1]
	if fi, err := os.Stat(out); err == nil {
		r.size = int(fi.Size())
	}
	return r
}

// checkDecodes decodes a delta with klauspost's decoder, base as its raw dictionary.
func checkDecodes(dir, file string) error {
	base, _ := os.ReadFile(filepath.Join(dir, "base"))
	target, _ := os.ReadFile(filepath.Join(dir, "target"))
	delta, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return err
	}
	d, err := zstd.NewReader(bytes.NewReader(delta), zstd.WithDecoderMaxWindow(1<<31), zstd.WithDecoderDictRaw(0, base), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return err
	}
	defer d.Close()
	got, err := io.ReadAll(d)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, target) {
		return errors.New("decodes to other bytes")
	}
	return nil
}

func compare(label string, base, target []byte) error {
	dir, err := os.MkdirTemp("", "zstdlib-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := errors.Join(os.WriteFile(filepath.Join(dir, "base"), base, 0o600), os.WriteFile(filepath.Join(dir, "target"), target, 0o600)); err != nil {
		return err
	}
	alone := len(mustEncodeAlone(target))
	fmt.Printf("== %s: base %d, target %d, target alone (zstd default) %d\n", label, len(base), len(target), alone)
	rs := []result{}
	if len(base)+len(target) <= zstd.MaxWindowSize {
		rs = append(rs, goEncode(dir))
	} else {
		rs = append(rs, result{name: "go (klauspost, best)", err: errors.New("over its 512 MiB window")})
	}
	rs = append(rs, child("libzstd in process, -3, long", os.Args[0], "encode-lib", filepath.Join(dir, "base"), filepath.Join(dir, "target"), filepath.Join(dir, "lib.zst")),
		cliEncode(dir, 3, true), cliEncode(dir, 19, true), cliEncode(dir, 19, false))
	files := []string{"go.zst", "lib.zst", "cli3.zst", "cli19.zst", "cli19.zst"}
	for i, r := range rs {
		if r.err != nil {
			fmt.Printf("  %-36s %v\n", r.name, r.err)
			continue
		}
		ok := "decodes"
		if err := checkDecodes(dir, files[i]); err != nil {
			ok = "DOES NOT DECODE: " + err.Error()
		}
		fmt.Printf("  %-36s %11d bytes (%6.2f%% of alone) %7.1f s %7.0f MB peak  %s\n", r.name, r.size, 100*float64(r.size)/float64(max(alone, 1)), r.secs, r.maxMB, ok)
	}
	return nil
}

var aloneEnc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))

func mustEncodeAlone(b []byte) []byte { return aloneEnc.EncodeAll(b, nil) }

func noise(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func structured(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for j := 0; j < n; j += 4096 {
		end := min(j+4096, n)
		if r.IntN(2) == 0 {
			for i := j; i < end; i++ {
				b[i] = byte(r.Uint32())
			}
		} else {
			for i := j; i < end; i++ {
				b[i] = byte(i/64) ^ byte(r.IntN(4))
			}
		}
	}
	return b
}

func text(r *rand.Rand, n int) []byte {
	words := []string{"archive", "update", "package", "map", "tile", "road", "the", "of", "and", "segment", "node", "index"}
	var b bytes.Buffer
	for b.Len() < n {
		b.WriteString(words[r.IntN(len(words))])
		b.WriteByte(" \n"[r.IntN(8)/7])
	}
	return b.Bytes()[:n]
}

func synthetic() error {
	r := rand.New(rand.NewPCG(7, 8))
	const n = 128 << 20
	edit := func(b []byte, every int) []byte {
		c := slices.Clone(b)
		for i := every / 2; i < len(c); i += every {
			c[i] ^= 0xff
		}
		return c
	}
	t := text(r, n)
	z := noise(r, n)
	m := structured(r, n)
	big := structured(r, 300<<20)
	cases := []struct {
		label        string
		base, target []byte
	}{
		{"128 MiB text, one edit", t, edit(t, n)},
		{"128 MiB noise, one edit", z, edit(z, n)},
		{"128 MiB map-like, 1 B every 6 KiB", m, edit(m, 6<<10)},
		{"128 MiB map-like, 4 MiB inserted mid", m, slices.Concat(m[:n/2], noise(r, 4<<20), m[n/2:])},
		{"300 MiB map-like, scattered edits (over Go's window)", big, edit(big, 64<<10)},
	}
	for _, c := range cases {
		if err := compare(c.label, c.base, c.target); err != nil {
			return err
		}
	}
	return nil
}

func member(path, name string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("%s in %s: %w", name, path, err)
		}
		if h.Name == name {
			return io.ReadAll(tr)
		}
	}
}

func main() {
	var err error
	switch {
	case len(os.Args) == 5 && os.Args[1] == "encode-go":
		var base, target []byte
		if base, err = os.ReadFile(os.Args[2]); err == nil {
			if target, err = os.ReadFile(os.Args[3]); err == nil {
				var d []byte
				if d, _, err = zstddelta.Encode(base, target); err == nil {
					err = os.WriteFile(os.Args[4], d, 0o600)
				}
			}
		}
	case len(os.Args) == 5 && os.Args[1] == "encode-lib":
		var base, target []byte
		if base, err = os.ReadFile(os.Args[2]); err == nil {
			if target, err = os.ReadFile(os.Args[3]); err == nil {
				var d []byte
				if d, _, err = libzstd.Delta(base, target, 3, 0); err == nil {
					err = os.WriteFile(os.Args[4], d, 0o600)
				}
			}
		}
	case len(os.Args) == 4 && os.Args[1] == "levels":
		err = levels(os.Args[2], os.Args[3])
	case len(os.Args) == 2 && os.Args[1] == "synthetic":
		fmt.Printf("%s/%s, %d CPUs, %s\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version())
		err = synthetic()
	case len(os.Args) == 6 && os.Args[1] == "pair":
		var a, b []byte
		if a, err = member(os.Args[2], os.Args[3]); err == nil {
			if b, err = member(os.Args[4], os.Args[5]); err == nil {
				err = compare(filepath.Base(os.Args[5]), a, b)
			}
		}
	default:
		err = errors.New("usage: zstdlib synthetic | pair TAR1 MEMBER1 TAR2 MEMBER2")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// levels sweeps libzstd's levels for one pair, in process, against klauspost's best.
func levels(basePath, targetPath string) error {
	base, err := os.ReadFile(basePath)
	if err != nil {
		return err
	}
	target, err := os.ReadFile(targetPath)
	if err != nil {
		return err
	}
	alone := len(mustEncodeAlone(target))
	fmt.Printf("== %s: %d against %d, alone %d\n", filepath.Base(targetPath), len(target), len(base), alone)
	row := func(name string, f func() ([]byte, error)) {
		t0 := time.Now()
		d, err := f()
		el := time.Since(t0).Seconds()
		if err != nil {
			fmt.Printf("  %-22s %v\n", name, err)
			return
		}
		fmt.Printf("  %-22s %10d bytes %6.2f%% of alone %6.2f s %7.1f MB/s\n", name, len(d), 100*float64(len(d))/float64(alone), el, float64(len(target))/el/1e6)
	}
	row("go (klauspost, best)", func() ([]byte, error) { d, _, err := zstddelta.Encode(base, target); return d, err })
	for _, l := range []int{1, 3, 5, 7, 9, 11, 13, 15, 16, 17, 18, 19} {
		row(fmt.Sprintf("libzstd -%d, long", l), func() ([]byte, error) { d, _, err := libzstd.Delta(base, target, l, 0); return d, err })
	}
	return nil
}

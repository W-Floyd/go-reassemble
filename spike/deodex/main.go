// Command deodex is a spike: undoes dexopt, and says by the SHA-1 it left in the header if that
// gave the original DEX file. See REPORT.md.
//
//	go run ./spike/deodex [-pkg] [-v] [-o OUT] DIR   # DIR: one release's ODEX files, framework and all
package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"flag"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

type odex struct {
	path string
	dex  []byte
	crc  uint32
	deps []string // SHA-1s
	d    *dexFile
}

func open(p string) (*odex, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if len(b) < 40 || string(b[:8]) != "dey\n036\x00" {
		return nil, fmt.Errorf("%s: not an ODEX file", p)
	}
	x := &odex{path: p, dex: b[le.Uint32(b[8:]):][:le.Uint32(b[12:])]}
	o := le.Uint32(b[16:])
	n := le.Uint32(b[o+12:])
	x.crc = le.Uint32(b[o+4:])
	for o += 16; n > 0; n-- {
		l := le.Uint32(b[o:])
		x.deps = append(x.deps, hex.EncodeToString(b[o+4+l:][:20]))
		o += 24 + l
	}
	x.d, err = parseDex(x.dex)
	return x, err
}

type result struct {
	x     *odex
	n     *inference
	out   []byte
	exact bool     // by the SHA-1
	crc   bool     // by the CRC-32 its package had
	idle  []uint32 // methods nothing refers to
	why   map[string]int
	err   any
	found []flip // what search changed
	tried int
}

func deodex(x *odex, w *world) (r result) {
	r.x, r.why = x, map[string]int{}
	defer func() {
		if e := recover(); e != nil {
			buf := make([]byte, 2000)
			r.err = fmt.Sprint(e, string(buf[:runtime.Stack(buf, false)]))
		}
	}()
	n := newInference(x.d, w)
	r.n = n
	done := map[uint32]bool{}
	for _, c := range x.d.classes {
		for _, l := range [][]classMember{c.direct, c.virtual} {
			for _, m := range l {
				n.used[m.id] = true
				if m.code != 0 && !done[m.code] {
					done[m.code] = true
					n.method(m, c)
				}
			}
		}
	}
	n.settle()
	r.finish()
	return r
}

func (r *result) finish() {
	n := r.n
	out := bytes.Clone(r.x.dex)
	clear(r.why)
	used := map[uint32]bool{}
	for _, p := range n.patches {
		le.PutUint16(out[p.at:], p.v)
	}
	for _, s := range n.sites {
		r.why[s.why]++
		if s.pick < 0 {
			continue
		}
		id := s.cands[s.pick].id
		if s.op >= 0xf2 && s.op <= 0xf7 {
			base := 0x52
			if s.op >= 0xf5 {
				base = 0x59
			}
			out[s.at] = byte(base + width(n.d.fields[id].typ))
		} else {
			used[id] = true
		}
		le.PutUint16(out[s.at+2:], uint16(id))
	}
	for i := range le.Uint32(out[0x60:]) {
		o := le.Uint32(out[0x64:]) + 32*i + 4
		le.PutUint32(out[o:], le.Uint32(out[o:])&^0x30000)
	}
	r.idle = nil
	for i := range n.d.methods {
		if !n.used[uint32(i)] && !used[uint32(i)] {
			r.idle = append(r.idle, uint32(i))
		}
	}
	s := sha1.Sum(out[32:])
	r.exact = bytes.Equal(s[:], out[12:32])
	le.PutUint32(out[8:], adler32.Checksum(out[12:])) // dexopt made it the changed file's
	r.crc = crc32.ChecksumIEEE(out) == r.x.crc
	r.out = out
}

func main() {
	pkg := flag.Bool("pkg", false, "package-private methods are not overridden from another package")
	verbose := flag.Bool("v", false, "what is in doubt in each file")
	seek := flag.Bool("search", false, "look for up to three wrong picks in a file that is not exact")
	outDir := flag.String("o", "", "write the files here, .inexact.dex if they are not exact")
	flag.Parse()
	var all []*odex
	bySig := map[string]*odex{}
	err := filepath.WalkDir(flag.Arg(0), func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".odex") {
			return err
		}
		x, err := open(p)
		if err != nil {
			return err
		}
		all = append(all, x)
		bySig[hex.EncodeToString(x.dex[12:32])] = x
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// The files name the boot class path they were made against; a boot file, what came before it.
	worlds := map[string]*world{}
	worldOf := map[*odex]*world{}
	most := []string{}
	for _, x := range all {
		if len(x.deps) > len(most) {
			most = x.deps
		}
	}
	boot := map[string]bool{}
	for _, s := range most {
		boot[s] = true
	}
	for _, x := range all {
		deps := x.deps
		if boot[hex.EncodeToString(x.dex[12:32])] {
			deps = most
		}
		k := strings.Join(deps, "")
		if worlds[k] == nil {
			var files []*dexFile
			for _, s := range deps {
				if bySig[s] == nil {
					fmt.Fprintln(os.Stderr, x.path, "needs a file that is not here:", s)
					os.Exit(1)
				}
				files = append(files, bySig[s].d)
			}
			worlds[k] = newWorld(nil, *pkg, files...)
		}
		worldOf[x] = worlds[k]
	}
	rs := make([]result, len(all))
	var wg sync.WaitGroup
	sem := make(chan bool, max(1, runtime.NumCPU()-2))
	for i, x := range all {
		wg.Go(func() {
			sem <- true
			rs[i] = deodex(x, newWorld(worldOf[x], *pkg, x.d))
			<-sem
		})
	}
	wg.Wait()
	if *seek {
		for i := range rs {
			wg.Go(func() {
				sem <- true
				defer func() { <-sem }()
				if r := &rs[i]; r.err == nil && !r.exact {
					r.found, r.tried = r.search()
				}
			})
		}
		wg.Wait()
	}
	sort.Slice(rs, func(i, j int) bool { return len(rs[i].x.dex) < len(rs[j].x.dex) })
	tot := map[string]int{}
	files, exact, bytesAll, bytesExact := len(rs), 0, 0, 0
	for _, r := range rs {
		bytesAll += len(r.x.dex)
		if r.err != nil {
			fmt.Println(filepath.Base(r.x.path), r.err)
			continue
		}
		for k, v := range r.why {
			tot[k] += v
		}
		if r.exact {
			exact++
			bytesExact += len(r.x.dex)
		}
		if *outDir != "" {
			ext := ".dex"
			if !r.exact {
				ext = ".inexact.dex"
			}
			if err := os.WriteFile(filepath.Join(*outDir, strings.TrimSuffix(filepath.Base(r.x.path), ".odex")+ext), r.out, 0o644); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
		}
		if *verbose {
			fmt.Printf("%-40s %8d exact=%-5v crc=%-5v idle=%-4d %v\n", filepath.Base(r.x.path), len(r.x.dex), r.exact, r.crc, len(r.idle), r.why)
		}
	}
	for _, r := range rs {
		for _, f := range r.found {
			fmt.Println(filepath.Base(r.x.path), len(f.sites), "sites:", f.text)
		}
	}
	fmt.Println("exact", exact, "of", files, "files,", bytesExact, "of", bytesAll, "bytes;", tot)
}

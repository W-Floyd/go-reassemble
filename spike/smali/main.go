// Command smali is a spike: a smali-like disassembler and assembler for DEX files, shaped as
// an exact transform: a file becomes a residue (the file with its instructions zeroed) and
// text (every class, field and method, instructions with symbolic references and labels),
// and assembling the two rebuilds the file byte for byte.
//
//	go run ./spike/smali dis [opts] DEX OUTDIR  # OUTDIR/residue.dex and the text
//	go run ./spike/smali asm DIR OUT            # what dis wrote, assembled
//	go run ./spike/smali text [opts] DEX        # the text on stdout: rg --pre smali-text --pre-glob '*.dex'
//	go run ./spike/smali check [opts] DEX...    # disassemble, assemble, compare
//
// opts: -readable for all of -p, -labels, -catches, -lines, -literals, -per-class (see Options).
//
//	go run ./spike/smali delta OLD NEW     # hdiffpatch delta of the files, of residue+text, and
//	                                       # of residue+text and residue+program adjusted to OLD
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: smali dis [opts] DEX OUTDIR | asm DIR OUT | text [opts] DEX | check [opts] DEX... | delta OLD NEW")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	var opt Options
	readable := fs.Bool("readable", false, "every option below")
	fs.BoolVar(&opt.ParamRegisters, "p", false, "parameters as p0..pN")
	fs.BoolVar(&opt.TypedLabels, "labels", false, "labels named by kind (:cond_0, :goto_0, ...)")
	fs.BoolVar(&opt.Catches, "catches", false, ".catch and .catchall")
	fs.BoolVar(&opt.Lines, "lines", false, ".line from debug info")
	fs.BoolVar(&opt.Literals, "literals", false, "literals and strings as baksmali writes them")
	fs.BoolVar(&opt.PerClass, "per-class", false, "dis: one file per class")
	fs.Parse(os.Args[2:])
	if *readable {
		opt = Readable
	}
	args := fs.Args()
	var err error
	switch os.Args[1] {
	case "dis":
		err = dis(args[0], args[1], opt)
	case "asm":
		err = asm(args[0], args[1])
	case "text":
		var text string
		if _, _, text, _, err = split(args[0], opt); err == nil {
			_, err = os.Stdout.WriteString(text)
		}
	case "check":
		for _, p := range args {
			if err = check(p, opt); err != nil {
				break
			}
		}
	case "delta":
		err = delta(args[0], args[1])
	default:
		err = fmt.Errorf("unknown command %s", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func split(path string, opt Options) (b, residue []byte, text string, st stats, err error) {
	if b, err = os.ReadFile(path); err != nil {
		return
	}
	d, err := parseDex(b)
	if err != nil {
		return
	}
	text = d.disassemble(&st, opt)
	return b, d.residue(), text, st, nil
}

// dis writes OUTDIR/residue.dex and the text: OUTDIR/classes.smali, or per class
// OUTDIR/smali/<descriptor>.smali, suffixed where names differ only in case.
func dis(path, out string, opt Options) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d, err := parseDex(b)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	var st stats
	if opt.PerClass {
		taken := map[string]bool{}
		d.disassembleEach(&st, opt, func(desc, text string) {
			if err != nil {
				return
			}
			name := strings.TrimSuffix(strings.TrimPrefix(desc, "L"), ";")
			for k := 1; taken[strings.ToLower(name)]; k++ {
				name = fmt.Sprintf("%s.%d", strings.TrimSuffix(strings.TrimPrefix(desc, "L"), ";"), k)
			}
			taken[strings.ToLower(name)] = true
			f := filepath.Join(out, "smali", filepath.FromSlash(name)+".smali")
			if err = os.MkdirAll(filepath.Dir(f), 0o755); err == nil {
				err = os.WriteFile(f, []byte(text), 0o644)
			}
		})
	} else {
		err = os.WriteFile(filepath.Join(out, "classes.smali"), []byte(d.disassemble(&st, opt)), 0o644)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%d code items, %d as raw words\n", st.methods, st.raw)
	return os.WriteFile(filepath.Join(out, "residue.dex"), d.residue(), 0o644)
}

// asm rebuilds a file from what dis wrote to dir.
func asm(dir, out string) error {
	residue, err := os.ReadFile(filepath.Join(dir, "residue.dex"))
	if err != nil {
		return err
	}
	var text strings.Builder
	err = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".smali") {
			return err
		}
		b, err := os.ReadFile(p)
		text.Write(b)
		text.WriteString("\n")
		return err
	})
	if err != nil {
		return err
	}
	b, err := assemble(residue, text.String(), "")
	if err != nil {
		return err
	}
	return os.WriteFile(out, b, 0o644)
}

func check(path string, opt Options) error {
	t := time.Now()
	b, residue, text, st, err := split(path, opt)
	if err != nil {
		return err
	}
	td := time.Since(t)
	t = time.Now()
	got, err := assemble(residue, text, "")
	if err != nil {
		return err
	}
	ok := bytes.Equal(got, b)
	fmt.Printf("%s: %d bytes, %d code items (%d raw), text %d bytes; disassemble %v, assemble %v; exact %v\n",
		path, len(b), st.methods, st.raw, len(text), td.Round(time.Millisecond), time.Since(t).Round(time.Millisecond), ok)
	if !ok {
		return fmt.Errorf("%s: rebuilt file differs", path)
	}
	return nil
}

func diff(a, b []byte) int {
	d, err := hdiffpatch.Diff(a, b, 0)
	if err != nil {
		panic(err)
	}
	return len(d)
}

func delta(oldPath, newPath string) error {
	ob, or, ot, _, err := split(oldPath, Options{})
	if err != nil {
		return err
	}
	nb, nr, nt, _, err := split(newPath, Options{})
	if err != nil {
		return err
	}
	raw := diff(ob, nb)
	res := diff(or, nr)
	txt := diff([]byte(ot), []byte(nt))
	alone := diff(nil, nb)
	fmt.Printf("new alone %d, raw delta %d, residue delta %d + text delta %d = %d (%.2fx)\n",
		alone, raw, res, txt, res+txt, float64(raw)/float64(res+txt))

	t := time.Now()
	od, _ := parseDex(ob)
	nd, _ := parseDex(nb)
	p, ms := matchDex(od, nd)
	n := p.naming()
	tm := time.Since(t)
	nd.setNaming(n)
	var st stats
	at := nd.disassemble(&st, Options{})
	table := n.table()
	got, err := assemble(nr, at, table)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, nb) {
		return fmt.Errorf("adjusted text does not rebuild the new file")
	}
	atx := diff([]byte(ot), []byte(at))
	tab := diff(nil, []byte(table))
	fmt.Printf("paired classes %d of %d (old %d), members %d of %d, %d rounds, %v; raw methods %d\n",
		ms.pairedClasses, ms.newClasses, ms.oldClasses, ms.pairedMembers, ms.newMembers, ms.rounds, tm.Round(time.Millisecond), st.raw)
	fmt.Printf("adjusted: residue %d + text %d + table %d (%d entries, %d bytes) = %d (%.2fx), exact\n",
		res, atx, tab, len(n.types)+len(n.members), len(table), res+atx+tab, float64(raw)/float64(res+atx+tab))

	t = time.Now()
	op := od.program(identityAdjust(od))
	adj := adjustTo(od, nd)
	np := nd.program(adj)
	nd.setNaming(nil)
	if !nd.unprogram(adj, np) {
		return fmt.Errorf("program does not rebuild the new file's code")
	}
	plain := diff(op, nd.program(identityAdjust(nd)))
	pd := diff(op, np)
	ptab := diff(nil, adj.table())
	fmt.Printf("program %d bytes; unadjusted delta %d; adjusted: residue %d + program %d + index table %d = %d (%.2fx), %v\n",
		len(np), plain, res, pd, ptab, res+pd+ptab, float64(raw)/float64(res+pd+ptab), time.Since(t).Round(time.Millisecond))
	return nil
}

// Command textnorm is a spike: plain-text formats (JSON, XML, or anything an external
// formatter reads, such as YAML) as an exact transform. A file becomes a view, its tokens laid
// out one canonical way (2-space indent, a line per member or element), and a residue, the
// file's own whitespace between the tokens coded against the layout that fits it best; joining
// the two rebuilds the file byte for byte. With -fmt the view is the command's output and the
// residue an hdiffpatch patch from it to the file.
//
//	go run ./spike/textnorm view [opts] FILE           # the view on stdout: rg --pre
//	go run ./spike/textnorm check [opts] FILE...       # split, join, compare; residue sizes
//	go run ./spike/textnorm delta [opts] OLD NEW       # hdiffpatch delta of files and of view+residue
//	go run ./spike/textnorm history [opts] REPO PATH   # delta over the last -n revisions in git,
//	                                                   # as committed and minified
//
// opts: -f json|xml (default by extension, else first byte), -fmt 'CMD ARGS' (stdin to stdout).
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

var (
	formatFlag = flag.String("f", "", "json or xml")
	fmtCmd     = flag.String("fmt", "", "external formatter, stdin to stdout")
	revs       = flag.Int("n", 30, "history: revisions")
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: textnorm view|check|delta|history [opts] ARGS")
		os.Exit(2)
	}
	cmd := os.Args[1]
	flag.CommandLine.Parse(os.Args[2:])
	args := flag.Args()
	var err error
	switch cmd {
	case "view":
		var b []byte
		if b, err = os.ReadFile(args[0]); err == nil {
			var v []byte
			if v, _, _, err = codecFor(args[0], b).split(b); err == nil {
				_, err = os.Stdout.Write(v)
			}
		}
	case "check":
		for _, p := range args {
			if err = check(p); err != nil {
				break
			}
		}
	case "delta":
		err = deltaFiles(args[0], args[1])
	case "history":
		err = history(args[0], args[1])
	default:
		err = fmt.Errorf("unknown command %s", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type codec interface {
	split(b []byte) (v, res []byte, info string, err error)
	unsplit(v, res []byte) ([]byte, error)
	minify(b []byte) ([]byte, bool)
	reindent(b []byte) ([]byte, bool)
}

type tokenCodec struct{ f format }

func (c tokenCodec) split(b []byte) ([]byte, []byte, string, error) {
	v, res, st := split(c.f, b)
	return v, res, fmt.Sprintf("%s style nl=%q unit=%q colon=%q", c.f.name(), st.nl, st.unit, st.colon), nil
}
func (c tokenCodec) unsplit(v, res []byte) ([]byte, error) { return unsplit(c.f, v, res) }
func (c tokenCodec) minify(b []byte) ([]byte, bool)        { return restyle(c.f, b, minStyle), true }
func (c tokenCodec) reindent(b []byte) ([]byte, bool) {
	return restyle(c.f, b, style{"\n", "\t", " "}), true
}

// extCodec's residue is the file's size, then a patch from the view to the file.
type extCodec struct{ args []string }

func (c extCodec) split(b []byte) ([]byte, []byte, string, error) {
	cmd := exec.Command(c.args[0], c.args[1:]...)
	cmd.Stdin = bytes.NewReader(b)
	cmd.Stderr = os.Stderr
	v, err := cmd.Output()
	if err != nil {
		return nil, nil, "", fmt.Errorf("%s: %w", c.args[0], err)
	}
	p, err := hdiffpatch.Diff(v, b, 0)
	if err != nil {
		return nil, nil, "", err
	}
	res := fmt.Appendf(nil, "%d\n", len(b))
	return v, append(res, p...), strings.Join(c.args, " "), nil
}

func (c extCodec) unsplit(v, res []byte) ([]byte, error) {
	nl := bytes.IndexByte(res, '\n')
	var n int64
	if _, err := fmt.Sscan(string(res[:nl]), &n); err != nil {
		return nil, err
	}
	p := res[nl+1:]
	var out bytes.Buffer
	_, err := hdiffpatch.Patch(bytes.NewReader(v), int64(len(v)), bytes.NewReader(p), int64(len(p)), n, &out)
	return out.Bytes(), err
}

func (extCodec) minify(b []byte) ([]byte, bool)   { return nil, false }
func (extCodec) reindent(b []byte) ([]byte, bool) { return nil, false }

func codecFor(path string, b []byte) codec {
	if *fmtCmd != "" {
		return extCodec{strings.Fields(*fmtCmd)}
	}
	switch *formatFlag {
	case "json":
		return tokenCodec{jsonFormat{}}
	case "xml":
		return tokenCodec{xmlFormat{}}
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".geojson", ".jsonl":
		return tokenCodec{jsonFormat{}}
	case ".xml", ".svg", ".plist", ".xsd", ".xhtml", ".html", ".kml", ".gpx":
		return tokenCodec{xmlFormat{}}
	}
	if t := bytes.TrimLeft(b, " \t\r\n\xef\xbb\xbf"); len(t) > 0 && t[0] == '<' {
		return tokenCodec{xmlFormat{}}
	}
	return tokenCodec{jsonFormat{}}
}

func diff(a, b []byte) int {
	if a != nil && bytes.Equal(a, b) {
		return 0 // the same object: stored once
	}
	d, err := hdiffpatch.Diff(a, b, 0)
	if err != nil {
		panic(err)
	}
	return len(d)
}

// roundTrip splits b and checks the parts join back to it.
func roundTrip(c codec, b []byte) (v, res []byte, info string, err error) {
	if v, res, info, err = c.split(b); err != nil {
		return
	}
	back, err := c.unsplit(v, res)
	if err == nil && !bytes.Equal(back, b) {
		err = fmt.Errorf("join differs: %d bytes, want %d", len(back), len(b))
	}
	return
}

func check(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	t := time.Now()
	v, res, info, err := roundTrip(codecFor(path, b), b)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	fmt.Printf("%s: exact, %s; %d bytes, view %d, residue %d (%d compressed), %v\n",
		path, info, len(b), len(v), len(res), diff(nil, res), time.Since(t).Round(time.Millisecond))
	return nil
}

type sizes struct{ alone, raw, view, res int }

func (s *sizes) add(t sizes) {
	s.alone += t.alone
	s.raw += t.raw
	s.view += t.view
	s.res += t.res
}

func (s sizes) String() string {
	return fmt.Sprintf("alone %d, raw delta %d, view %d + residue %d = %d (%.2fx)",
		s.alone, s.raw, s.view, s.res, s.view+s.res, float64(s.raw)/float64(s.view+s.res))
}

func pair(c codec, ob, nb []byte) (sizes, error) {
	ov, or, _, err := roundTrip(c, ob)
	if err != nil {
		return sizes{}, err
	}
	nv, nr, _, err := roundTrip(c, nb)
	if err != nil {
		return sizes{}, err
	}
	return sizes{diff(nil, nb), diff(ob, nb), diff(ov, nv), diff(or, nr)}, nil
}

func deltaFiles(oldPath, newPath string) error {
	ob, err := os.ReadFile(oldPath)
	if err != nil {
		return err
	}
	nb, err := os.ReadFile(newPath)
	if err != nil {
		return err
	}
	c := codecFor(newPath, nb)
	s, err := pair(c, ob, nb)
	if err != nil {
		return err
	}
	fmt.Println("as is:   ", s)
	if om, ok := c.minify(ob); ok {
		nm, _ := c.minify(nb)
		if s, err = pair(c, om, nm); err != nil {
			return err
		}
		fmt.Println("minified:", s)
	}
	return nil
}

func git(repo string, args ...string) ([]byte, error) {
	out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return out, nil
}

func history(repo, path string) error {
	log, err := git(repo, "log", "--format=%H", "-n", fmt.Sprint(*revs+1), "--", path)
	if err != nil {
		return err
	}
	hs := strings.Fields(string(log))
	var vers [][]byte
	for i := len(hs) - 1; i >= 0; i-- {
		b, err := git(repo, "show", hs[i]+":"+path)
		if err != nil {
			continue // renamed or deleted at that revision
		}
		if len(vers) == 0 || !bytes.Equal(b, vers[len(vers)-1]) {
			vers = append(vers, b)
		}
	}
	if len(vers) < 2 {
		return fmt.Errorf("%s: fewer than two versions", path)
	}
	last := vers[len(vers)-1]
	c := codecFor(path, last)
	_, res, info, err := roundTrip(c, last)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s: %d versions, last %d bytes, %s, residue %d compressed\n",
		filepath.Base(repo), path, len(vers), len(last), info, diff(nil, res))
	// minified: every version minified. to minified, to tabs: the layout changes once, from
	// the middle version on.
	same := func(b []byte) ([]byte, bool) { return b, true }
	mid := len(vers) / 2
	variants := []struct {
		name string
		to   func([]byte) ([]byte, bool)
		from int
	}{
		{"as is", same, 0},
		{"minified", c.minify, 0},
		{"to minified", c.minify, mid},
		{"to tabs", c.reindent, mid},
	}
	for _, vr := range variants {
		if _, ok := vr.to(vers[0]); !ok {
			continue // a layout the codec cannot write
		}
		layout := func(i int) ([]byte, bool) {
			if i < vr.from {
				return vers[i], true
			}
			return vr.to(vers[i])
		}
		var tot sizes
		for i := 1; i < len(vers); i++ {
			ob, _ := layout(i - 1)
			nb, _ := layout(i)
			s, err := pair(c, ob, nb)
			if err != nil {
				return fmt.Errorf("version %d %s: %w", i, vr.name, err)
			}
			if vr.from > 0 && i == vr.from {
				fmt.Printf("  %-12s the change: %s\n", vr.name+":", s)
			}
			tot.add(s)
		}
		fmt.Printf("  %-12s %s\n", vr.name+":", tot)
	}
	return nil
}

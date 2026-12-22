package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// A format cuts a file into tokens and the whitespace gaps around them: b is gaps[0] toks[0]
// gaps[1] ... toks[n-1] gaps[n], every gap only whitespace. canon writes the gaps a style puts
// between the same tokens; joining toks with them must tokenize back to toks.
type format interface {
	name() string
	tokens(b []byte) (toks, gaps [][]byte)
	canon(toks [][]byte, st style) []string
}

// style is how a writer lays out tokens: newline ("" for none at all, minified), indent unit
// and what follows a key's colon (JSON).
type style struct{ nl, unit, colon string }

var viewStyle = style{"\n", "  ", " "}
var minStyle = style{"", "", ""}

func (st style) ind(d int) string {
	if st.nl == "" {
		return ""
	}
	return st.nl + strings.Repeat(st.unit, max(d, 0))
}

func styles() []style {
	out := []style{{"", "", ""}, {"", "", " "}}
	for _, nl := range []string{"\n", "\r\n"} {
		for _, u := range []string{"  ", "    ", "\t", " ", "   ", "        "} {
			for _, c := range []string{" ", ""} {
				out = append(out, style{nl, u, c})
			}
		}
	}
	return out
}

func join(toks [][]byte, gaps []string) []byte {
	var b bytes.Buffer
	for i, t := range toks {
		b.WriteString(gaps[i])
		b.Write(t)
	}
	b.WriteString(gaps[len(toks)])
	return b.Bytes()
}

func view(f format, b []byte) []byte {
	toks, _ := f.tokens(b)
	return join(toks, f.canon(toks, viewStyle))
}

func restyle(f format, b []byte, st style) []byte {
	toks, _ := f.tokens(b)
	return join(toks, f.canon(toks, st))
}

// Residue codes, one per gap: the style's gap, no gap, or the gap as it was.
const (
	gapCanon   = 0
	gapEmpty   = 1
	gapLiteral = 2 // the run follows, ended by gapEnd (whitespace never holds these bytes)
	gapEnd     = 3
)

// split returns the view and a residue: the style that fits the file best, then a code per gap.
func split(f format, b []byte) (v, res []byte, st style) {
	toks, gaps := f.tokens(b)
	best := -1
	for _, s := range styles() {
		c := f.canon(toks, s)
		n := 0
		for i, g := range gaps {
			if string(g) == c[i] {
				n++
			}
		}
		if n > best {
			best, st = n, s
		}
	}
	var r bytes.Buffer
	for _, s := range []string{st.nl, st.unit, st.colon} {
		r.WriteByte(byte(len(s)))
		r.WriteString(s)
	}
	for i, c := range f.canon(toks, st) {
		switch g := gaps[i]; {
		case string(g) == c:
			r.WriteByte(gapCanon)
		case len(g) == 0:
			r.WriteByte(gapEmpty)
		default:
			r.WriteByte(gapLiteral)
			r.Write(g)
			r.WriteByte(gapEnd)
		}
	}
	return join(toks, f.canon(toks, viewStyle)), r.Bytes(), st
}

func unsplit(f format, v, res []byte) ([]byte, error) {
	toks, _ := f.tokens(v)
	var hdr [3]string
	for i := range hdr {
		if len(res) == 0 || len(res) < 1+int(res[0]) {
			return nil, errors.New("short residue header")
		}
		hdr[i], res = string(res[1:1+res[0]]), res[1+res[0]:]
	}
	c := f.canon(toks, style{hdr[0], hdr[1], hdr[2]})
	gaps := make([]string, 0, len(c))
	for len(res) > 0 {
		switch res[0] {
		case gapCanon:
			gaps = append(gaps, c[len(gaps)])
			res = res[1:]
		case gapEmpty:
			gaps = append(gaps, "")
			res = res[1:]
		case gapLiteral:
			e := bytes.IndexByte(res, gapEnd)
			if e < 0 {
				return nil, errors.New("unterminated literal gap")
			}
			gaps = append(gaps, string(res[1:e]))
			res = res[e+1:]
		default:
			return nil, fmt.Errorf("bad gap code %d", res[0])
		}
		if len(gaps) > len(c) {
			return nil, errors.New("residue has more gaps than the view")
		}
	}
	if len(gaps) != len(c) {
		return nil, fmt.Errorf("residue has %d gaps, view %d", len(gaps), len(c))
	}
	return join(toks, gaps), nil
}

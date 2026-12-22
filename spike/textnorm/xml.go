package main

import "bytes"

// xmlFormat tokenizes markup (tags, comments, CDATA, PIs, declarations; unterminated runs to
// the end) and text, whose leading and trailing whitespace are gaps. Text stays on its tag's
// line; every other token goes on a line of its own, indented by element depth.
type xmlFormat struct{}

func (xmlFormat) name() string { return "xml" }

func (xmlFormat) tokens(b []byte) (toks, gaps [][]byte) {
	i := 0
	for {
		s := i
		for i < len(b) && isWS(b[i]) {
			i++
		}
		gaps = append(gaps, b[s:i])
		if i == len(b) {
			return
		}
		s = i
		if b[i] == '<' {
			i = markupEnd(b, i)
		} else {
			e := bytes.IndexByte(b[i:], '<')
			if e < 0 {
				e = len(b) - i
			}
			i += e
			for isWS(b[i-1]) {
				i--
			}
		}
		toks = append(toks, b[s:i])
	}
}

func markupEnd(b []byte, i int) int {
	until := func(end string) int {
		if e := bytes.Index(b[i:], []byte(end)); e >= 0 {
			return i + e + len(end)
		}
		return len(b)
	}
	r := b[i:]
	switch {
	case bytes.HasPrefix(r, []byte("<!--")):
		return until("-->")
	case bytes.HasPrefix(r, []byte("<![CDATA[")):
		return until("]]>")
	case bytes.HasPrefix(r, []byte("<?")):
		return until("?>")
	}
	var q byte
	nest := 0
	for i++; i < len(b); i++ {
		c := b[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '[':
			nest++
		case c == ']':
			nest--
		case c == '>' && nest <= 0:
			return i + 1
		}
	}
	return len(b)
}

const (
	xText = iota
	xOpen
	xClose
	xOther
)

func xkind(t []byte) int {
	switch {
	case t[0] != '<':
		return xText
	case len(t) > 1 && t[1] == '/':
		return xClose
	case len(t) > 1 && (t[1] == '!' || t[1] == '?'), bytes.HasSuffix(t, []byte("/>")):
		return xOther
	}
	return xOpen
}

func (xmlFormat) canon(toks [][]byte, st style) []string {
	gaps := make([]string, len(toks)+1)
	d := 0
	for i := 1; i < len(toks); i++ {
		p, n := xkind(toks[i-1]), xkind(toks[i])
		if p == xOpen {
			d++
		}
		if n == xClose {
			d = max(d-1, 0)
		}
		switch {
		case p == xOpen && (n == xClose || n == xText), p == xText && n == xClose:
		default:
			gaps[i] = st.ind(d)
		}
	}
	if len(toks) > 0 {
		gaps[len(toks)] = st.nl
	}
	return gaps
}

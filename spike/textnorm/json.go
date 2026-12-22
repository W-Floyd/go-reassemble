package main

// jsonFormat tokenizes leniently: strings, the six punctuators, and barewords (numbers,
// literals, anything else up to whitespace or punctuation), so any file splits and joins.
type jsonFormat struct{}

func (jsonFormat) name() string { return "json" }

func isWS(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isPunct(c byte) bool {
	switch c {
	case '{', '}', '[', ']', ':', ',':
		return true
	}
	return false
}

func (jsonFormat) tokens(b []byte) (toks, gaps [][]byte) {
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
		switch c := b[i]; {
		case c == '"':
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			i = min(i+1, len(b))
		case isPunct(c):
			i++
		default:
			for i < len(b) && !isWS(b[i]) && !isPunct(b[i]) && b[i] != '"' {
				i++
			}
		}
		toks = append(toks, b[s:i])
	}
}

func (jsonFormat) canon(toks [][]byte, st style) []string {
	gaps := make([]string, len(toks)+1)
	d := 0
	for i := 1; i < len(toks); i++ {
		p, n := toks[i-1], toks[i]
		open := len(p) == 1 && (p[0] == '{' || p[0] == '[')
		cls := len(n) == 1 && (n[0] == '}' || n[0] == ']')
		if open {
			d++
		}
		if cls {
			d = max(d-1, 0)
		}
		switch {
		case open && cls:
		case open, cls, len(p) == 1 && p[0] == ',':
			gaps[i] = st.ind(d)
		case len(p) == 1 && p[0] == ':':
			gaps[i] = st.colon
		case len(n) == 1 && (n[0] == ',' || n[0] == ':'):
		case len(p) == 1 && isPunct(p[0]), len(n) == 1 && isPunct(n[0]):
		default:
			gaps[i] = " " // two barewords or strings would read as one
		}
	}
	if len(toks) > 0 {
		gaps[len(toks)] = st.nl
	}
	return gaps
}

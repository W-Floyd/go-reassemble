package main

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"strconv"
	"strings"
)

type refs struct {
	m [refHandle + 1]map[string]uint32
}

func (d *dex) refIndex() *refs {
	if d.idx != nil {
		return d.idx
	}
	r := &refs{}
	for k := range r.m {
		r.m[k] = map[string]uint32{}
	}
	for i, s := range d.strings {
		r.m[refString][strconv.Quote(s)] = uint32(i)
	}
	// Java-escaped too, where that reads as no Go-quoted string: a clash costs exactness
	// checks a raw method, never a wrong file.
	for i, s := range d.strings {
		if q := javaQuote(s); !hasKey(r.m[refString], q) {
			r.m[refString][q] = uint32(i)
		}
	}
	for i := range d.types {
		r.m[refType][d.typeName(uint32(i))] = uint32(i)
	}
	for i := range d.protos {
		r.m[refProto][d.protoText(uint32(i))] = uint32(i)
	}
	for i := range d.fields {
		r.m[refField][d.fieldText(uint32(i))] = uint32(i)
	}
	for i := range d.methods {
		r.m[refMethod][d.methodText(uint32(i))] = uint32(i)
	}
	d.idx = r
	return r
}

var refPrefix = [...]string{refString: "string@", refType: "type@", refField: "field@",
	refMethod: "method@", refProto: "proto@", refCallSite: "call_site@", refHandle: "method_handle@"}

func (d *dex) resolve(k refKind, s string) (uint32, error) {
	if i, ok := d.refIndex().m[k][s]; ok {
		return i, nil
	}
	if p := refPrefix[k]; strings.HasPrefix(s, p) {
		v, err := strconv.ParseUint(s[len(p):], 10, 32)
		return uint32(v), err
	}
	return 0, fmt.Errorf("unknown reference %s", s)
}

// operands splits on commas outside quotes and braces.
func operands(s string) []string {
	var out []string
	depth, quote, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote && c == '\\':
			i++
		case c == '"':
			quote = !quote
		case quote:
		case c == '{':
			depth++
		case c == '}':
			depth--
		case c == ',' && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if t := strings.TrimSpace(s[start:]); t != "" || len(out) > 0 {
		out = append(out, t)
	}
	return out
}

// regs reads vN and pN registers, pN counting from the code item's first in.
type regs struct{ first int64 }

func (r regs) num(s string) (int64, error) {
	if len(s) < 2 || s[0] != 'v' && s[0] != 'p' {
		return 0, fmt.Errorf("bad register %q", s)
	}
	v, err := strconv.ParseInt(s[1:], 10, 64)
	if s[0] == 'p' {
		v += r.first
	}
	return v, err
}

func (r regs) reg(s string) (uint32, error) {
	v, err := r.num(s)
	if err == nil && (v < 0 || v > 0xffff) {
		err = fmt.Errorf("bad register %q", s)
	}
	return uint32(v), err
}

func num(s string) (int64, error) {
	s = strings.TrimSuffix(s, "L")
	if v, err := strconv.ParseInt(s, 0, 64); err == nil {
		return v, nil
	}
	v, err := strconv.ParseUint(s, 0, 64)
	return int64(v), err
}

type pending struct {
	at    int
	line  string
	op    uint8
	data  []uint16 // payloads, filled in the second pass
	kind  string   // "insn", "word", "packed", "sparse", "array"
	items []string // payload lines
	arg   string   // payload header argument
}

// assembleBody is render's inverse: one code item's text lines back to code units. off is
// the code item's in the residue, for its register counts.
func (d *dex) assembleBody(lines []string, off uint32) ([]uint16, error) {
	rs := regs{first: int64(d.u16(off)) - int64(d.u16(off+2))}
	var list []*pending
	labels := map[string]int{}
	at := 0
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		switch {
		case l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ".registers") ||
			strings.HasPrefix(l, ".line ") || strings.HasPrefix(l, ".catch"):
		case strings.HasPrefix(l, ":"):
			labels[l] = at
		case strings.HasPrefix(l, ".word "):
			list = append(list, &pending{at: at, kind: "word", line: l[6:]})
			at++
		case strings.HasPrefix(l, ".packed-switch"), strings.HasPrefix(l, ".sparse-switch"), strings.HasPrefix(l, ".array-data"):
			f := strings.Fields(l)
			p := &pending{at: at, kind: strings.TrimSuffix(strings.TrimPrefix(f[0], "."), "-switch")}
			p.kind = strings.TrimSuffix(p.kind, "-data")
			if len(f) > 1 {
				p.arg = f[1]
			}
			for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), ".end "); i++ {
				p.items = append(p.items, strings.TrimSpace(lines[i]))
			}
			n := len(p.items)
			switch p.kind {
			case "packed":
				at += 4 + 2*n
			case "sparse":
				at += 2 + 4*n
			case "array":
				w, err := strconv.Atoi(p.arg)
				if err != nil {
					return nil, err
				}
				at += 4 + (w*n+1)/2
			}
			list = append(list, p)
		default:
			l = stripComment(l)
			name, _, _ := strings.Cut(l, " ")
			op, ok := opByName[name]
			if !ok {
				return nil, fmt.Errorf("unknown instruction %q", l)
			}
			list = append(list, &pending{at: at, kind: "insn", line: l, op: op})
			at += formatUnits[ops[op].fmt]
		}
	}
	// A payload's labels count from the switch that names it.
	payloadBase := map[int]int{}
	out := make([]uint16, 0, at)
	target := func(from int, s string) (int32, error) {
		if t, ok := labels[s]; ok {
			return int32(t - from), nil
		}
		v, err := strconv.ParseInt(s, 10, 32)
		return int32(v), err
	}
	for _, p := range list {
		if p.kind != "insn" || ops[p.op].fmt != f31t {
			continue
		}
		args := operands(strings.TrimPrefix(p.line, ops[p.op].name))
		if len(args) == 2 {
			if t, ok := labels[args[1]]; ok {
				payloadBase[t] = p.at
			}
		}
	}
	for _, p := range list {
		var u []uint16
		var err error
		switch p.kind {
		case "word":
			var v int64
			v, err = num(p.line)
			u = []uint16{uint16(v)}
		case "insn":
			u, err = d.assembleInsn(p, rs, target)
		default:
			u, err = assemblePayload(p, payloadBase, target)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.line, err)
		}
		out = append(out, u...)
	}
	return out, nil
}

func (d *dex) assembleInsn(p *pending, rs regs, target func(int, string) (int32, error)) ([]uint16, error) {
	o := ops[p.op]
	args := operands(strings.TrimSpace(strings.TrimPrefix(p.line, o.name)))
	in := insn{op: p.op}
	var err error
	next := func() string {
		if len(args) == 0 {
			err = fmt.Errorf("missing operand")
			return ""
		}
		a := args[0]
		args = args[1:]
		return a
	}
	refs := func() {
		in.idx, err = d.resolve(o.ref, next())
		if err == nil && o.ref2 != 0 {
			in.idx2, err = d.resolve(o.ref2, next())
		}
	}
	switch o.fmt {
	case f35c, f45cc:
		list := strings.Trim(next(), "{}")
		if list != "" {
			for _, r := range strings.Split(list, ",") {
				v, e := rs.reg(strings.TrimSpace(r))
				if e != nil {
					return nil, e
				}
				in.regs = append(in.regs, v)
			}
		}
		refs()
	case f3rc, f4rcc:
		a, b, _ := strings.Cut(strings.Trim(next(), "{}"), " .. ")
		first, e1 := rs.reg(a)
		last, e2 := rs.num(b)
		if e1 != nil || e2 != nil {
			return nil, fmt.Errorf("bad range")
		}
		in.regs = []uint32{first}
		in.n = uint32(last - int64(first) + 1)
		refs()
	default:
		nregs := map[format]int{f12x: 2, f11n: 1, f11x: 1, f22x: 2, f21t: 1, f21s: 1, f21h: 1, f21c: 1,
			f23x: 3, f22b: 2, f22t: 2, f22s: 2, f22c: 2, f32x: 2, f31i: 1, f31t: 1, f31c: 1, f51l: 1}[o.fmt]
		for range nregs {
			v, e := rs.reg(next())
			if e != nil {
				return nil, e
			}
			in.regs = append(in.regs, v)
		}
		switch o.fmt {
		case f11n, f21s, f21h, f22b, f22s, f31i, f51l:
			in.lit, err = num(next())
		case f10t, f20t, f30t, f21t, f22t, f31t:
			in.branch, err = target(p.at, next())
		case f21c, f22c, f31c:
			refs()
		}
	}
	if err != nil {
		return nil, err
	}
	if len(args) > 0 {
		return nil, fmt.Errorf("extra operands")
	}
	return encode(in)
}

func assemblePayload(p *pending, base map[int]int, target func(int, string) (int32, error)) ([]uint16, error) {
	put32 := func(u []uint16, v uint32) []uint16 { return append(u, uint16(v), uint16(v>>16)) }
	jump := func(s string) (uint32, error) {
		b, ok := base[p.at]
		if !ok && strings.HasPrefix(s, ":") {
			return 0, fmt.Errorf("payload label without a switch")
		}
		t, err := target(b, s)
		return uint32(t), err
	}
	n := len(p.items)
	switch p.kind {
	case "packed":
		first, err := num(p.arg)
		if err != nil {
			return nil, err
		}
		u := put32([]uint16{0x0100, uint16(n)}, uint32(first))
		for _, it := range p.items {
			t, err := jump(it)
			if err != nil {
				return nil, err
			}
			u = put32(u, t)
		}
		return u, nil
	case "sparse":
		u := []uint16{0x0200, uint16(n)}
		ts := make([]uint32, n)
		for i, it := range p.items {
			k, t, _ := strings.Cut(it, " -> ")
			v, err := num(k)
			if err != nil {
				return nil, err
			}
			u = put32(u, uint32(v))
			if ts[i], err = jump(t); err != nil {
				return nil, err
			}
		}
		for _, t := range ts {
			u = put32(u, t)
		}
		return u, nil
	case "array":
		w, _ := strconv.Atoi(p.arg)
		u := put32([]uint16{0x0300, uint16(w)}, uint32(n))
		b := make([]byte, 0, w*n+1)
		for _, it := range p.items {
			v, err := num(strings.TrimRight(it, "tsL"))
			if err != nil {
				return nil, err
			}
			for k := range w {
				b = append(b, byte(v>>(8*k)))
			}
		}
		if len(b)%2 == 1 {
			b = append(b, 0)
		}
		for i := 0; i < len(b); i += 2 {
			u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
		}
		return u, nil
	}
	return nil, fmt.Errorf("unknown payload %s", p.kind)
}

// assemble rebuilds the file from its residue and its text: each method body in the text,
// in order, fills the next code item of the residue.
func assemble(residue []byte, text string, table string) ([]byte, error) {
	d, err := parseDex(residue)
	if err != nil {
		return nil, err
	}
	if table != "" {
		n, err := parseTable(table)
		if err != nil {
			return nil, err
		}
		d.setNaming(n)
	}
	out := append([]byte(nil), residue...)
	// A body goes to the code item of the method its .method line names.
	codeOf := map[string]uint32{}
	for _, c := range d.classes {
		for _, m := range c.methods {
			if m.code != 0 {
				codeOf[d.methodText(m.idx)] = m.code
			}
		}
	}
	done := map[uint32]bool{}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(l, ".method ") {
			continue
		}
		f := strings.Fields(l)
		name := f[len(f)-1]
		j := i + 1
		for j < len(lines) && strings.TrimSpace(lines[j]) != ".end method" {
			j++
		}
		body := lines[i+1 : j]
		i = j
		if len(body) == 0 || strings.HasPrefix(strings.TrimSpace(body[0]), ".same-code") {
			continue
		}
		off, ok := codeOf[name]
		if !ok || done[off] {
			return nil, fmt.Errorf("%s: no code item, or one already filled", name)
		}
		done[off] = true
		u, err := d.assembleBody(body, off)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if n := d.u32(off + 12); uint32(len(u)) != n {
			return nil, fmt.Errorf("%s: %d code units, the code item holds %d", name, len(u), n)
		}
		for k, x := range u {
			binary.LittleEndian.PutUint16(out[off+16+2*uint32(k):], x)
		}
	}
	if len(done) != len(d.codes) {
		return nil, fmt.Errorf("%d method bodies for %d code items", len(done), len(d.codes))
	}
	sig := sha1.Sum(out[32:])
	copy(out[12:32], sig[:])
	binary.LittleEndian.PutUint32(out[8:], adler32.Checksum(out[12:]))
	return out, nil
}

// stripComment drops a # comment outside quotes.
func stripComment(l string) string {
	quote := false
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case quote && c == '\\':
			i++
		case c == '"':
			quote = !quote
		case !quote && c == '#':
			return strings.TrimSpace(l[:i])
		}
	}
	return l
}

func hasKey(m map[string]uint32, k string) bool {
	_, ok := m[k]
	return ok
}

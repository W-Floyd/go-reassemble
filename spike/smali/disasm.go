package main

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

var accessNames = []string{"public", "private", "protected", "static", "final", "synchronized",
	"volatile", "transient", "native", "interface", "abstract", "strict", "synthetic",
	"annotation", "enum", "", "constructor", "declared-synchronized"}

// access names flags; bit 6 and 7 read bridge/varargs on methods, volatile/transient on fields.
func access(f uint32, method bool) string {
	var s []string
	for i, n := range accessNames {
		if f&(1<<i) == 0 {
			continue
		}
		if method && i == 6 {
			n = "bridge"
		} else if method && i == 7 {
			n = "varargs"
		}
		if n == "" {
			n = fmt.Sprintf("0x%x", 1<<i)
		}
		s = append(s, n)
	}
	if rest := f &^ (1<<len(accessNames) - 1); rest != 0 {
		s = append(s, fmt.Sprintf("0x%x", rest))
	}
	return strings.Join(s, " ")
}

func hex(v int64) string {
	if v < 0 {
		return "-0x" + strconv.FormatUint(uint64(-v), 16)
	}
	return "0x" + strconv.FormatInt(v, 16)
}

func (d *dex) ref(k refKind, i uint32) string { return d.refAs(k, i, false) }

func (d *dex) refAs(k refKind, i uint32, java bool) string {
	switch k {
	case refString:
		if int(i) < len(d.strings) {
			if java {
				return javaQuote(d.strings[i])
			}
			return strconv.Quote(d.strings[i])
		}
		return fmt.Sprintf("string@%d", i)
	case refType:
		return d.typeName(i)
	case refField:
		return d.fieldText(i)
	case refMethod:
		return d.methodText(i)
	case refProto:
		return d.protoText(i)
	case refCallSite:
		return fmt.Sprintf("call_site@%d", i)
	case refHandle:
		return fmt.Sprintf("method_handle@%d", i)
	}
	return ""
}

type stats struct {
	methods, raw int // code items, and those written as raw words
}

// disassemble writes the whole file as smali-like text. Only instruction lines and labels
// are read back by assemble; the class, field and method lines are for reading.
func (d *dex) disassemble(st *stats, opt Options) string {
	var all strings.Builder
	d.disassembleEach(st, opt, func(_, text string) { all.WriteString(text) })
	return all.String()
}

// disassembleEach gives each class's text, with its descriptor as written.
func (d *dex) disassembleEach(st *stats, opt Options, each func(desc, text string)) {
	codeOf := map[uint32]uint32{}
	// Sorted by the names as written, so that an adjusted text keeps the old one's order.
	classes := slices.Clone(d.classes)
	sortBy(classes, func(c class) string { return d.typeName(c.typ) })
	for _, c := range classes {
		var w strings.Builder
		c.fields = slices.Clone(c.fields)
		sortBy(c.fields, func(m classMember) string { return d.fieldText(m.idx) })
		c.methods = slices.Clone(c.methods)
		sortBy(c.methods, func(m classMember) string { return d.methodText(m.idx) })
		fmt.Fprintf(&w, ".class %s %s\n", access(c.access, false), d.typeName(c.typ))
		if c.super != 0xffffffff {
			fmt.Fprintf(&w, ".super %s\n", d.typeName(c.super))
		}
		for _, t := range c.ifaces {
			fmt.Fprintf(&w, ".implements %s\n", d.typeName(t))
		}
		if c.source != 0xffffffff {
			fmt.Fprintf(&w, ".source %s\n", strconv.Quote(d.strings[c.source]))
		}
		for _, f := range c.fields {
			fmt.Fprintf(&w, ".field %s %s\n", access(f.access, false), d.fieldText(f.idx))
		}
		for _, m := range c.methods {
			fmt.Fprintf(&w, "\n.method %s %s\n", access(m.access, true), d.methodText(m.idx))
			if m.code != 0 {
				if first, ok := codeOf[m.code]; ok {
					fmt.Fprintf(&w, "    .same-code %s\n", d.methodText(first))
				} else {
					codeOf[m.code] = m.idx
					fmt.Fprintf(&w, "    .registers %d\n", d.u16(m.code))
					c := code{method: m.idx, off: m.code, insns: d.insnsAt(m.code)}
					body := d.render(c.insns, m.code, opt)
					if got, err := d.assembleBody(strings.Split(body, "\n"), m.code); err != nil || !slices.Equal(got, c.insns) {
						body = rawBody(c.insns)
						st.raw++
					}
					st.methods++
					w.WriteString(body)
				}
			}
			w.WriteString(".end method\n")
		}
		w.WriteString("\n")
		each(d.typeName(c.typ), w.String())
	}
}

func sortBy[T any](s []T, key func(T) string) {
	keys := make(map[int]string, len(s))
	idx := make([]int, len(s))
	for i := range s {
		idx[i] = i
		keys[i] = key(s[i])
	}
	slices.SortStableFunc(idx, func(a, b int) int { return strings.Compare(keys[a], keys[b]) })
	out := make([]T, len(s))
	for i, j := range idx {
		out[i] = s[j]
	}
	copy(s, out)
}

func (d *dex) insnsAt(off uint32) []uint16 {
	u := make([]uint16, d.u32(off+12))
	for i := range u {
		u[i] = d.u16(off + 16 + 2*uint32(i))
	}
	return u
}

func rawBody(u []uint16) string {
	var w strings.Builder
	for _, x := range u {
		fmt.Fprintf(&w, "    .word 0x%04x\n", x)
	}
	return w.String()
}

type decoded struct {
	at      int
	in      insn
	payload int // units of a payload starting here, else 0
	raw     bool
}

// body is one code item's instructions as text, plainly: the form pairing compares.
func (d *dex) body(u []uint16) string { return d.render(u, 0, Options{}) }

// render is the code item at off (0 for none: no registers, tries or lines to read) as text.
func (d *dex) render(u []uint16, off uint32, opt Options) string {
	var list []decoded
	starts := map[int]bool{len(u): true}
	for at := 0; at < len(u); {
		x := decoded{at: at}
		if n := payloadUnits(u[at:]); n > 0 {
			x.payload = n
		} else if in, ok := decode(u[at:]); ok {
			x.in = in
		} else {
			x.raw = true
		}
		list = append(list, x)
		starts[at] = true
		switch {
		case x.payload > 0:
			at += x.payload
		case x.raw:
			at++
		default:
			at += formatUnits[ops[x.in.op].fmt]
		}
	}
	lb := &labels{typed: opt.TypedLabels, want: map[int]map[string]bool{}}
	// A payload's targets count from the switch that names it: label them only if one does.
	base := map[int][]int{}
	for _, x := range list {
		if x.payload > 0 || x.raw {
			continue
		}
		t := x.at + int(x.in.branch)
		if !starts[t] || t == len(u) {
			continue
		}
		switch ops[x.in.op].fmt {
		case f10t, f20t, f30t:
			lb.add(t, "goto")
		case f21t, f22t:
			lb.add(t, "cond")
		case f31t:
			lb.add(t, map[uint8]string{0x26: "array", 0x2b: "pswitch_data", 0x2c: "sswitch_data"}[x.in.op])
			base[t] = append(base[t], x.at)
		}
	}
	payloadBase := map[int]int{}
	payloadKind := map[uint16]string{0x0100: "pswitch", 0x0200: "sswitch"}
	for _, x := range list {
		if x.payload == 0 {
			continue
		}
		if b := base[x.at]; len(b) == 1 {
			payloadBase[x.at] = b[0]
			for _, t := range payloadTargets(u[x.at:]) {
				if starts[b[0]+t] && b[0]+t < len(u) {
					lb.add(b[0]+t, payloadKind[u[x.at]])
				}
			}
		}
	}
	var tries []tryItem
	var lines map[int][]int
	regs, ins := 0, 0
	if off != 0 {
		regs, ins = int(d.u16(off)), int(d.u16(off+2))
		if opt.Catches {
			for _, t := range d.tries(off) {
				ok := starts[t.start] && starts[t.end]
				for _, h := range t.handlers {
					ok = ok && starts[h.addr] && h.addr < len(u)
				}
				if !ok {
					continue // not on instruction boundaries: left to the residue, unwritten
				}
				tries = append(tries, t)
				lb.add(t.start, "try_start")
				lb.add(t.end, "try_end")
				for _, h := range t.handlers {
					if h.typ == "" {
						lb.add(h.addr, "catchall")
					} else {
						lb.add(h.addr, "catch")
					}
				}
			}
		}
		if opt.Lines {
			lines = d.lines(off)
		}
	}
	addrs := make([]int, 0, len(lb.want))
	for at := range lb.want {
		addrs = append(addrs, at)
	}
	slices.Sort(addrs)
	lb.number(addrs)

	jump := func(from, off int, kind string) string {
		if l, ok := lb.get(from+off, kind); ok {
			return l
		}
		if off >= 0 {
			return fmt.Sprintf("+%d", off)
		}
		return strconv.Itoa(off)
	}
	reg := func(r int64) string {
		if opt.ParamRegisters && off != 0 && r >= int64(regs-ins) && r < int64(regs) {
			return fmt.Sprintf("p%d", r-int64(regs-ins))
		}
		return fmt.Sprintf("v%d", r)
	}
	var w strings.Builder
	catches := func(at int) {
		for _, t := range tries {
			if t.end != at {
				continue
			}
			s, _ := lb.get(t.start, "try_start")
			e, _ := lb.get(t.end, "try_end")
			for _, h := range t.handlers {
				if h.typ == "" {
					c, _ := lb.get(h.addr, "catchall")
					fmt.Fprintf(&w, "    .catchall {%s .. %s} %s\n", s, e, c)
				} else {
					c, _ := lb.get(h.addr, "catch")
					fmt.Fprintf(&w, "    .catch %s {%s .. %s} %s\n", h.typ, s, e, c)
				}
			}
		}
	}
	// A position inside an instruction is written before the next one, as baksmali does.
	lineAt := slices.Sorted(maps.Keys(lines))
	for _, x := range list {
		for _, l := range lb.at(x.at) {
			fmt.Fprintf(&w, "  %s\n", l)
		}
		catches(x.at)
		for len(lineAt) > 0 && lineAt[0] <= x.at {
			for _, n := range lines[lineAt[0]] {
				fmt.Fprintf(&w, "    .line %d\n", n)
			}
			lineAt = lineAt[1:]
		}
		if x.raw {
			fmt.Fprintf(&w, "    .word 0x%04x\n", u[x.at])
			continue
		}
		if x.payload > 0 {
			d.payloadText(&w, u[x.at:x.at+x.payload], payloadBase, x.at, payloadKind[u[x.at]], opt.Literals, jump)
			continue
		}
		in, o := x.in, ops[x.in.op]
		var args []string
		switch o.fmt {
		case f35c, f45cc:
			rs := make([]string, len(in.regs))
			for i, r := range in.regs {
				rs[i] = reg(int64(r))
			}
			args = append(args, "{"+strings.Join(rs, ", ")+"}", d.ref(o.ref, in.idx))
			if o.ref2 != 0 {
				args = append(args, d.ref(o.ref2, in.idx2))
			}
		case f3rc, f4rcc:
			args = append(args, fmt.Sprintf("{%s .. %s}", reg(int64(in.regs[0])), reg(int64(in.regs[0])+int64(in.n)-1)), d.ref(o.ref, in.idx))
			if o.ref2 != 0 {
				args = append(args, d.ref(o.ref2, in.idx2))
			}
		default:
			for _, r := range in.regs {
				args = append(args, reg(int64(r)))
			}
			switch o.fmt {
			case f11n, f21s, f21h, f22b, f22s, f31i, f51l:
				l := hex(in.lit)
				if opt.Literals && (o.fmt == f51l || o.fmt == f21h && o.wide) {
					l += "L"
				}
				args = append(args, l)
			case f10t, f20t, f30t:
				args = append(args, jump(x.at, int(in.branch), "goto"))
			case f21t, f22t:
				args = append(args, jump(x.at, int(in.branch), "cond"))
			case f31t:
				args = append(args, jump(x.at, int(in.branch), map[uint8]string{0x26: "array", 0x2b: "pswitch_data", 0x2c: "sswitch_data"}[in.op]))
			case f21c, f22c, f31c:
				args = append(args, d.refAs(o.ref, in.idx, opt.Literals))
			}
		}
		if len(args) == 0 {
			fmt.Fprintf(&w, "    %s\n", o.name)
		} else {
			fmt.Fprintf(&w, "    %s %s\n", o.name, strings.Join(args, ", "))
		}
	}
	for _, l := range lb.at(len(u)) {
		fmt.Fprintf(&w, "  %s\n", l)
	}
	catches(len(u))
	return w.String()
}

// payloadTargets are a switch payload's branch offsets, relative to its switch.
func payloadTargets(u []uint16) []int {
	u32 := func(i int) int { return int(int32(uint32(u[i]) | uint32(u[i+1])<<16)) }
	var t []int
	switch u[0] {
	case 0x0100:
		for i := range int(u[1]) {
			t = append(t, u32(4+2*i))
		}
	case 0x0200:
		n := int(u[1])
		for i := range n {
			t = append(t, u32(2+2*n+2*i))
		}
	}
	return t
}

func (d *dex) payloadText(w *strings.Builder, u []uint16, base map[int]int, at int, kind string, literals bool, jump func(int, int, string) string) {
	u32 := func(i int) int64 { return int64(int32(uint32(u[i]) | uint32(u[i+1])<<16)) }
	target := func(off int) string {
		if b, ok := base[at]; ok {
			return jump(b, off, kind)
		}
		if off >= 0 {
			return fmt.Sprintf("+%d", off)
		}
		return strconv.Itoa(off)
	}
	switch u[0] {
	case 0x0100:
		fmt.Fprintf(w, "    .packed-switch %s\n", hex(u32(2)))
		for _, t := range payloadTargets(u) {
			fmt.Fprintf(w, "        %s\n", target(t))
		}
		w.WriteString("    .end packed-switch\n")
	case 0x0200:
		w.WriteString("    .sparse-switch\n")
		for i, t := range payloadTargets(u) {
			fmt.Fprintf(w, "        %s -> %s\n", hex(u32(2+2*i)), target(t))
		}
		w.WriteString("    .end sparse-switch\n")
	case 0x0300:
		width := int(u[1])
		n := int(uint32(u[2]) | uint32(u[3])<<16)
		fmt.Fprintf(w, "    .array-data %d\n", width)
		b := make([]byte, 0, 2*(len(u)-4))
		for _, x := range u[4:] {
			b = append(b, byte(x), byte(x>>8))
		}
		for i := range n {
			var v uint64
			for k := width - 1; k >= 0; k-- {
				v = v<<8 | uint64(b[i*width+k])
			}
			if literals {
				sh := 64 - 8*uint(width)
				x := int64(v<<sh) >> sh
				suffix := map[int]string{1: "t", 2: "s"}[width]
				if width == 8 && x != int64(int32(x)) {
					suffix = "L"
				}
				fmt.Fprintf(w, "        %s%s\n", hex(x), suffix)
			} else {
				fmt.Fprintf(w, "        0x%x\n", v)
			}
		}
		w.WriteString("    .end array-data\n")
	}
}

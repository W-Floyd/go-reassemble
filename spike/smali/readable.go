package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Options choose how readable the text is. None changes what assembles: what they add is
// rendered from the residue, which keeps it, and the assembler skips it.
type Options struct {
	ParamRegisters bool // a method's ins as p0..pN, as baksmali writes them
	TypedLabels    bool // :cond_0, :goto_0, :pswitch_data_0, :try_start_0, ... in place of :L0
	Catches        bool // .catch and .catchall, from the code item's try items
	Lines          bool // .line, from the code item's debug info
	Literals       bool // baksmali's: L on const-wide, array data signed with t/s/L, strings Java-escaped
	PerClass       bool // one file per class, at its descriptor's path (dis only)
}

// Readable is every option.
var Readable = Options{ParamRegisters: true, TypedLabels: true, Catches: true, Lines: true, Literals: true, PerClass: true}

func sleb(b []byte, o *uint32) int32 {
	var v int32
	s := 0
	for {
		c := b[*o]
		*o++
		v |= int32(c&0x7f) << s
		s += 7
		if c < 0x80 {
			if s < 32 && c&0x40 != 0 {
				v |= -1 << s
			}
			return v
		}
	}
}

type handler struct {
	typ  string // "" for catch-all
	addr int
}

type tryItem struct {
	start, end int
	handlers   []handler
}

// tries are the code item at off's try items.
func (d *dex) tries(off uint32) []tryItem {
	n := uint32(d.u16(off + 6))
	if n == 0 {
		return nil
	}
	size := d.u32(off + 12)
	at := off + 16 + 2*size
	if size%2 == 1 {
		at += 2
	}
	list := at + 8*n
	var out []tryItem
	for i := range n {
		t := at + 8*i
		start := int(d.u32(t))
		item := tryItem{start: start, end: start + int(d.u16(t+4))}
		o := list + uint32(d.u16(t+6))
		cnt := sleb(d.b, &o)
		for range max(cnt, -cnt) {
			typ := uleb(d.b, &o)
			item.handlers = append(item.handlers, handler{typ: d.typeName(typ), addr: int(uleb(d.b, &o))})
		}
		if cnt <= 0 {
			item.handlers = append(item.handlers, handler{addr: int(uleb(d.b, &o))})
		}
		out = append(out, item)
	}
	return out
}

// lines maps each address of the code item at off to the source lines its debug info
// gives it.
func (d *dex) lines(off uint32) map[int][]int {
	o := d.u32(off + 8)
	if o == 0 {
		return nil
	}
	b := d.b
	line := int(uleb(b, &o))
	for range uleb(b, &o) {
		uleb(b, &o) // parameter names
	}
	out := map[int][]int{}
	addr := 0
	for {
		op := b[o]
		o++
		switch {
		case op == 0x00:
			return out
		case op == 0x01:
			addr += int(uleb(b, &o))
		case op == 0x02:
			line += int(sleb(b, &o))
		case op == 0x03:
			uleb(b, &o)
			uleb(b, &o)
			uleb(b, &o)
		case op == 0x04:
			uleb(b, &o)
			uleb(b, &o)
			uleb(b, &o)
			uleb(b, &o)
		case op == 0x05, op == 0x06, op == 0x09:
			uleb(b, &o)
		case op == 0x07, op == 0x08:
		default:
			adj := int(op) - 0x0a
			line += -4 + adj%15
			addr += adj / 15
			out[addr] = append(out[addr], line)
		}
	}
}

// labels names branch targets by kind, each kind numbered in address order; untyped, every
// target is :L numbered in address order.
type labels struct {
	typed bool
	want  map[int]map[string]bool
	name  map[[2]string]string
}

func (l *labels) add(at int, kind string) {
	if !l.typed {
		kind = "L"
	}
	if l.want[at] == nil {
		l.want[at] = map[string]bool{}
	}
	l.want[at][kind] = true
}

func (l *labels) number(addrs []int) {
	l.name = map[[2]string]string{}
	count := map[string]int{}
	for _, at := range addrs {
		for _, k := range sortedKeys(l.want[at]) {
			n := count[k]
			count[k]++
			s := fmt.Sprintf(":%s_%x", k, n)
			if !l.typed {
				s = fmt.Sprintf(":L%d", n)
			}
			l.name[[2]string{fmt.Sprint(at), k}] = s
		}
	}
}

func (l *labels) get(at int, kind string) (string, bool) {
	if !l.typed {
		kind = "L"
	}
	s, ok := l.name[[2]string{fmt.Sprint(at), kind}]
	return s, ok
}

func (l *labels) at(at int) []string {
	var out []string
	for _, k := range sortedKeys(l.want[at]) {
		s, _ := l.get(at, k)
		out = append(out, s)
	}
	return out
}

func sortedKeys(m map[string]bool) []string { return slices.Sorted(maps.Keys(m)) }

// javaQuote is s, MUTF-8, quoted as baksmali writes it: printable ASCII as is (quotes and
// backslash escaped), \n \r \t, and every other UTF-16 unit as \uXXXX.
func javaQuote(s string) string {
	var w strings.Builder
	w.WriteByte('"')
	b := []byte(s)
	for i := 0; i < len(b); {
		var c uint16
		switch x := b[i]; {
		case x < 0x80:
			c, i = uint16(x), i+1
		case x&0xe0 == 0xc0 && i+1 < len(b):
			c, i = uint16(x&0x1f)<<6|uint16(b[i+1]&0x3f), i+2
		case x&0xf0 == 0xe0 && i+2 < len(b):
			c, i = uint16(x&0x0f)<<12|uint16(b[i+1]&0x3f)<<6|uint16(b[i+2]&0x3f), i+3
		default:
			c, i = uint16(x), i+1
		}
		switch {
		case c == '\'', c == '"', c == '\\':
			w.WriteByte('\\')
			w.WriteByte(byte(c))
		case c >= ' ' && c < 0x7f:
			w.WriteByte(byte(c))
		case c == '\n':
			w.WriteString(`\n`)
		case c == '\r':
			w.WriteString(`\r`)
		case c == '\t':
			w.WriteString(`\t`)
		default:
			fmt.Fprintf(&w, `\u%04x`, c)
		}
	}
	w.WriteByte('"')
	return w.String()
}

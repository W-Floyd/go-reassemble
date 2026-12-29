package fdt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/W-Floyd/go-reassemble/ops/dtb"
)

// lists are properties that name nodes by phandle, each followed by as many cells as the
// property named here of that node says; none if it is "". Others are left as numbers, as what
// they hold is their driver's to say.
var lists = map[string]string{
	"assigned-clock-parents": "#clock-cells",
	"assigned-clocks":        "#clock-cells",
	"clocks":                 "#clock-cells",
	"cooling-device":         "#cooling-cells",
	"dmas":                   "#dma-cells",
	"hwlocks":                "#hwlock-cells",
	"interconnects":          "#interconnect-cells",
	"interrupts-extended":    "#interrupt-cells",
	"io-channels":            "#io-channel-cells",
	"iommus":                 "#iommu-cells",
	"mboxes":                 "#mbox-cells",
	"phys":                   "#phy-cells",
	"power-domains":          "#power-domain-cells",
	"pwms":                   "#pwm-cells",
	"resets":                 "#reset-cells",
	"sound-dai":              "#sound-dai-cells",
	"thermal-sensors":        "#thermal-sensor-cells",

	"cpu":                 "",
	"interrupt-parent":    "",
	"memory-region":       "",
	"next-level-cache":    "",
	"operating-points-v2": "",
	"remote-endpoint":     "",
}

// listOf is what lists has for a property, or has for those of its kind.
func listOf(name string) (cells string, ok bool) {
	if cells, ok = lists[name]; ok {
		return cells, true
	}
	if n, ok := strings.CutPrefix(name, "pinctrl-"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
		return "", true
	}
	switch {
	case strings.HasSuffix(name, "-supply"):
		return "", true
	case name == "gpios" || name == "gpio" || strings.HasSuffix(name, "-gpios") || strings.HasSuffix(name, "-gpio"):
		return "#gpio-cells", true
	}
	return "", false
}

type writer struct {
	bytes.Buffer
	nodes map[uint32]*node // by phandle
}

// decompile is the source of root, and of the memory reservations before it.
func decompile(root *node, reserved []byte) []byte {
	w := writer{nodes: phandles(root)}
	w.label(root)
	w.WriteString("/dts-v1/;\n\n")
	for r := reserved; len(r) >= 16; r = r[16:] {
		fmt.Fprintf(&w, "/memreserve/ %#x %#x;\n", binary.BigEndian.Uint64(r), binary.BigEndian.Uint64(r[8:]))
	}
	if len(reserved) > 0 {
		w.WriteByte('\n')
	}
	w.node(root, "")
	return w.Bytes()
}

// phandles is the nodes that say theirs, but for any two say.
func phandles(root *node) map[uint32]*node {
	out := map[uint32]*node{}
	root.walk(func(n *node) {
		if v, ok := n.cell("phandle"); ok {
			if _, twice := out[v]; twice {
				n = nil
			}
			out[v] = n
		}
	})
	return out
}

// label labels the nodes referred to: as the tree does, if it was compiled to say (dtc -@);
// by its aliases; or by their names, with their parents' where two would be the same.
func (w *writer) label(root *node) {
	type step struct {
		in   *node
		name string
	}
	steps := map[step]*node{}
	root.walk(func(n *node) {
		for _, k := range n.kids {
			steps[step{n, k.name}] = k
		}
	})
	named := map[*node]string{}
	for _, by := range []string{"aliases", "__symbols__"} {
		for _, k := range root.kids {
			if k.name != by {
				continue
			}
			given := map[*node]bool{}
			for _, p := range k.props {
				n := root
				for name := range strings.SplitSeq(strings.Trim(string(p.value), "/\x00"), "/") {
					if n = steps[step{n, name}]; n == nil {
						break
					}
				}
				l := strings.ReplaceAll(p.name, "-", "_")
				if n != nil && !given[n] && dtb.IsLabel(l) {
					named[n], given[n] = l, true
				}
			}
		}
	}
	var refs []*node
	seen := map[*node]bool{}
	root.walk(func(n *node) {
		for _, p := range n.props {
			for _, e := range w.entries(n, p) {
				if m := e.to; m != nil && !seen[m] {
					seen[m] = true
					refs = append(refs, m)
				}
			}
		}
	})
	of := func(n *node) string {
		s := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
				return r
			}
			return '_'
		}, n.name)
		if !dtb.IsLabel(s) {
			s = "_" + s
		}
		return s
	}
	labels := make([]string, len(refs))
	for i, n := range refs {
		if labels[i] = named[n]; labels[i] == "" {
			labels[i] = of(n)
		}
	}
	at := append([]*node(nil), refs...)
	for range 3 {
		count := map[string]int{}
		for _, l := range labels {
			count[l]++
		}
		more := false
		for i, l := range labels {
			if count[l] > 1 && named[refs[i]] == "" && at[i].parent != nil && at[i].parent.parent != nil {
				at[i], more = at[i].parent, true
				labels[i] = of(at[i]) + "_" + l
			}
		}
		if !more {
			break
		}
	}
	used := map[string]bool{}
	for i, n := range refs {
		if l := labels[i]; !used[l] { // else its references stay numbers
			used[l], n.label = true, l
		}
	}
}

// entry is cells that belong together: the first a reference, if to is set.
type entry struct {
	to    *node
	cells []byte
}

// entries is p of n cut where the tree says, or nil if it does not, or p is not so many.
func (w *writer) entries(n *node, p prop) []entry {
	if len(p.value) == 0 || len(p.value)%4 != 0 {
		return nil
	}
	if by, ok := listOf(p.name); ok {
		var out []entry
		for v := p.value; len(v) > 0; {
			e := entry{cells: v[:4]}
			// No node is 0: an entry left out.
			if h := binary.BigEndian.Uint32(v); h != 0 {
				if e.to = w.nodes[h]; e.to == nil {
					return nil
				}
				if by != "" {
					c, ok := e.to.cell(by)
					if !ok || int64(c) > int64(len(v)/4-1) {
						return nil
					}
					e.cells = v[:4+4*c]
				}
			}
			out, v = append(out, e), v[len(e.cells):]
		}
		return out
	}
	size := 0
	switch p.name {
	case "reg":
		if n.parent != nil {
			size = n.parent.cells("#address-cells", 2) + n.parent.cells("#size-cells", 1)
		}
	case "ranges", "dma-ranges":
		if n.parent != nil {
			size = n.cells("#address-cells", 2) + n.parent.cells("#address-cells", 2) + n.cells("#size-cells", 1)
		}
	case "interrupts":
		for at := n; at != nil; at = at.parent {
			if h, ok := at.cell("interrupt-parent"); ok {
				if to := w.nodes[h]; to != nil {
					size = to.cells("#interrupt-cells", 0)
				}
				break
			}
		}
	}
	if size == 0 || len(p.value)%(4*size) != 0 {
		return nil
	}
	var out []entry
	for v := p.value; len(v) > 0; v = v[4*size:] {
		out = append(out, entry{cells: v[:4*size]})
	}
	return out
}

// cells is a count of cells n gives, or what it is if not given; 0 if it makes no sense.
func (n *node) cells(name string, none int) int {
	if n.get(name) == nil {
		return none
	}
	if v, ok := n.cell(name); ok && v <= 16 {
		return int(v)
	}
	return 0
}

func (w *writer) node(n *node, indent string) {
	w.WriteString(indent)
	if n.label != "" {
		w.WriteString(n.label + ": ")
	}
	if n.parent == nil {
		w.WriteByte('/')
	}
	w.WriteString(n.name + " {\n")
	for _, p := range n.props {
		w.WriteString(indent + "\t" + p.name)
		if len(p.value) > 0 {
			w.WriteString(" = ")
			w.value(n, p)
		}
		w.WriteString(";\n")
	}
	for i, k := range n.kids {
		if i > 0 || len(n.props) > 0 {
			w.WriteByte('\n')
		}
		w.node(k, indent+"\t")
	}
	w.WriteString(indent + "};\n")
}

func (w *writer) value(n *node, p prop) {
	es := w.entries(n, p)
	switch {
	case es != nil:
	case isText(p.value):
		for i, s := range strings.Split(string(p.value[:len(p.value)-1]), "\x00") {
			if i > 0 {
				w.WriteString(", ")
			}
			w.WriteString(`"` + escape.Replace(s) + `"`)
		}
		return
	case len(p.value)%4 != 0:
		fmt.Fprintf(w, "[% x]", p.value)
		return
	default:
		es = []entry{{cells: p.value}}
	}
	for i, e := range es {
		if i > 0 {
			w.WriteString(", ")
		}
		w.WriteByte('<')
		for c := e.cells; len(c) > 0; c = c[4:] {
			if len(c) < len(e.cells) {
				w.WriteByte(' ')
			} else if e.to != nil && e.to.label != "" {
				w.WriteString("&" + e.to.label)
				continue
			}
			fmt.Fprintf(w, "%#x", binary.BigEndian.Uint32(c))
		}
		w.WriteByte('>')
	}
}

var escape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)

// isText reports whether v is strings, each ended by a NUL and none but a lone one empty.
func isText(v []byte) bool {
	if len(v) == 0 || v[len(v)-1] != 0 {
		return false
	}
	for i, c := range v {
		if c == 0 && len(v) > 1 && (i == 0 || v[i-1] == 0) || c != 0 && (c < ' ' || c > '~') && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}

// Package dtb is the dtb@1 op: a flattened device tree (version 17) compiled from its source
// text, laid out as dtc does. inputs: [source] or [source, strings]; params: {"boot_cpu",
// "total_size"}: what the header says of each, 0 and the target's size if absent. strings is what the strings block starts as, for a tree
// whose names are not in the order dtc puts them. Zeros follow the strings to the target's size.
//
// The source is a subset of dtc's, which compiles it to the same tree: /dts-v1/, /memreserve/
// and one root node; labels on nodes; comments; and values of strings, [bytes] and <cells>,
// a cell being a number or a &label, which is the phandle property of the node so labelled.
// Properties come before subnodes, and nothing is merged, computed or made up.
package dtb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

var ID = reassemble.OpID{Name: "dtb", Version: 1}

const (
	Magic     = 0xd00dfeed
	HeaderLen = 40
	Version   = 17
	// LastCompatible is the version the header says readers may take it for.
	LastCompatible = 16

	BeginNode = 1
	EndNode   = 2
	Property  = 3
	End       = 9

	// MaxDepth is how deep nodes nest: Linux reads no deeper.
	MaxDepth = 64
	// maxInput bounds each input, which are held in memory.
	maxInput = 64 << 20
)

type Params struct {
	BootCPU uint32 `json:"boot_cpu,omitempty"`
	// TotalSize is less than the target's size for a tree at the start of a partition.
	TotalSize uint32 `json:"total_size,omitempty"`
}

type Op struct{}

func (Op) ID() reassemble.OpID { return ID }

// Describe implements reassemble.Describer.
func (Op) Describe() string {
	return "Device trees, compiled again"
}

func (Op) Estimate() reassemble.Speed { return reassemble.Speed{Throughput: 100e6} }

func parse(params json.RawMessage) (Params, error) {
	var p Params
	err := json.Unmarshal(params, &p)
	return p, err
}

func (Op) Check(params json.RawMessage, inputs []int64, size int64) error {
	if _, err := parse(params); err != nil {
		return err
	}
	if len(inputs) != 1 && len(inputs) != 2 {
		return fmt.Errorf("want inputs [source] or [source, strings], got %d", len(inputs))
	}
	for i, n := range inputs {
		if n > maxInput {
			return fmt.Errorf("input %d is %d bytes, over %d", i, n, maxInput)
		}
	}
	return nil
}

func (Op) Build(ctx context.Context, _ reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	p, err := parse(params)
	if err != nil {
		return err
	}
	var in [2][]byte
	for i := range inputs {
		if in[i], err = readAll(inputs[i]); err != nil {
			return err
		}
	}
	head, err := Compile(in[0], in[1], p, size)
	if err != nil {
		return err
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	zeros := make([]byte, 64<<10)
	for left := size - int64(len(head)); left > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := w.Write(zeros[:min(left, int64(len(zeros)))])
		if err != nil {
			return err
		}
		left -= int64(n)
	}
	return nil
}

func readAll(in reassemble.Input) ([]byte, error) {
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, in.Size())
	_, err = io.ReadFull(r, b)
	return b, err
}

// Compile is the tree of source, size bytes in all, without the zeros that end it.
func Compile(source, strs []byte, p Params, size int64) ([]byte, error) {
	c := compiler{src: source, strs: bytes.Clone(strs), names: map[string]uint32{}, phandles: map[string]int{}}
	if err := c.file(); err != nil {
		return nil, fmt.Errorf("line %d: %w", 1+bytes.Count(source[:c.at], []byte("\n")), err)
	}
	be := binary.BigEndian
	for _, f := range c.refs {
		at, ok := c.phandles[f.label]
		if !ok || at < 0 {
			return nil, fmt.Errorf("&%s: no phandle", f.label)
		}
		copy(c.tree[f.at:f.at+4], c.tree[at:at+4])
	}
	treeAt := HeaderLen + len(c.reserved) + 16
	stringsAt := treeAt + len(c.tree)
	total := int64(p.TotalSize)
	if total == 0 {
		total = size
	}
	if end := int64(stringsAt) + int64(len(c.strs)); end > total || total > size || total > math.MaxUint32 {
		return nil, fmt.Errorf("compiles to %d bytes, want %d of %d", end, total, size)
	}
	b := make([]byte, 0, stringsAt+len(c.strs))
	for _, v := range []uint32{Magic, uint32(total), uint32(treeAt), uint32(stringsAt), HeaderLen, Version, LastCompatible, p.BootCPU, uint32(len(c.strs)), uint32(len(c.tree))} {
		b = be.AppendUint32(b, v)
	}
	b = append(b, c.reserved...)
	b = append(b, make([]byte, 16)...)
	b = append(b, c.tree...)
	return append(b, c.strs...), nil
}

type compiler struct {
	src []byte
	at  int

	reserved, tree, strs []byte
	names                map[string]uint32 // where each property name is in strs
	phandles             map[string]int    // by label, where in tree its node's phandle is; -1 if it has none
	refs                 []ref
}

// ref is a cell of the tree to be the phandle of the node labelled so.
type ref struct {
	at    int
	label string
}

// space skips white space and comments.
func (c *compiler) space() error {
	for c.at < len(c.src) {
		rest := c.src[c.at:]
		switch {
		case strings.IndexByte(" \t\r\n", rest[0]) >= 0:
			c.at++
		case bytes.HasPrefix(rest, []byte("//")):
			n := bytes.IndexByte(rest, '\n')
			if n < 0 {
				n = len(rest)
			}
			c.at += n
		case bytes.HasPrefix(rest, []byte("/*")):
			n := bytes.Index(rest[2:], []byte("*/"))
			if n < 0 {
				return errors.New("a comment with no end")
			}
			c.at += n + 4
		default:
			return nil
		}
	}
	return nil
}

// has takes s, after any space, if it is next.
func (c *compiler) has(s string) (bool, error) {
	if err := c.space(); err != nil || !bytes.HasPrefix(c.src[c.at:], []byte(s)) {
		return false, err
	}
	c.at += len(s)
	return true, nil
}

func (c *compiler) want(s string) error {
	if ok, err := c.has(s); err != nil || ok {
		return err
	}
	return fmt.Errorf("want %q", s)
}

// run takes the bytes next, after any space, that is says are in it.
func (c *compiler) run(is func(byte) bool) (string, error) {
	if err := c.space(); err != nil {
		return "", err
	}
	from := c.at
	for c.at < len(c.src) && is(c.src[c.at]) {
		c.at++
	}
	return string(c.src[from:c.at]), nil
}

func alnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// NameByte reports whether b may be in the name of a node or property.
func NameByte(b byte) bool { return alnum(b) || strings.IndexByte(",._+*#?@-", b) >= 0 }

func labelByte(b byte) bool { return alnum(b) || b == '_' }

// IsLabel reports whether s may be a label.
func IsLabel(s string) bool {
	for i := range len(s) {
		if !labelByte(s[i]) {
			return false
		}
	}
	return s != "" && (s[0] < '0' || s[0] > '9')
}

func (c *compiler) file() error {
	if err := c.want("/dts-v1/"); err != nil {
		return err
	}
	if err := c.want(";"); err != nil {
		return err
	}
	for {
		if ok, err := c.has("/memreserve/"); err != nil {
			return err
		} else if !ok {
			break
		}
		for range 2 {
			v, err := c.number(64)
			if err != nil {
				return err
			}
			c.reserved = binary.BigEndian.AppendUint64(c.reserved, v)
		}
		if err := c.want(";"); err != nil {
			return err
		}
	}
	if err := c.want("/"); err != nil {
		return err
	}
	if err := c.want("{"); err != nil {
		return err
	}
	if err := c.node("", "", 1); err != nil {
		return err
	}
	c.word(End)
	if err := c.space(); err != nil {
		return err
	}
	if c.at < len(c.src) {
		return errors.New("text after the root node")
	}
	return nil
}

func (c *compiler) word(v uint32) { c.tree = binary.BigEndian.AppendUint32(c.tree, v) }

func (c *compiler) align() {
	for len(c.tree)%4 != 0 {
		c.tree = append(c.tree, 0)
	}
}

// node is a node whose brace is open.
func (c *compiler) node(label, name string, depth int) error {
	if depth > MaxDepth {
		return fmt.Errorf("nodes over %d deep", MaxDepth)
	}
	if label != "" {
		if _, twice := c.phandles[label]; twice {
			return fmt.Errorf("label %s twice", label)
		}
		c.phandles[label] = -1
	}
	c.word(BeginNode)
	c.tree = append(append(c.tree, name...), 0)
	c.align()
	for kids := false; ; {
		if ok, err := c.has("}"); err != nil {
			return err
		} else if ok {
			c.word(EndNode)
			return c.want(";")
		}
		var of string
		name, err := c.run(NameByte)
		if err != nil {
			return err
		}
		if c.at < len(c.src) && c.src[c.at] == ':' {
			if of = name; !IsLabel(of) {
				return fmt.Errorf("label %q", of)
			}
			c.at++
			if name, err = c.run(NameByte); err != nil {
				return err
			}
		}
		if name == "" {
			return errors.New("want a node, a property or }")
		}
		if ok, err := c.has("{"); err != nil {
			return err
		} else if ok {
			kids = true
			if err := c.node(of, name, depth+1); err != nil {
				return err
			}
			continue
		}
		switch {
		case of != "":
			return fmt.Errorf("label %s of a property", of)
		case kids:
			return fmt.Errorf("property %s after a subnode", name)
		}
		if err := c.property(label, name); err != nil {
			return err
		}
	}
}

func (c *compiler) property(node, name string) error {
	c.word(Property)
	head := len(c.tree)
	c.word(0)
	c.word(c.name(name))
	from, refs := len(c.tree), len(c.refs)
	if ok, err := c.has("="); err != nil {
		return err
	} else if ok {
		for {
			if err := c.value(); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if ok, err := c.has(","); err != nil {
				return err
			} else if !ok {
				break
			}
		}
	}
	n := len(c.tree) - from
	binary.BigEndian.PutUint32(c.tree[head:], uint32(n))
	c.align()
	if name == "phandle" && node != "" {
		if n != 4 || len(c.refs) != refs {
			return errors.New("a phandle that is no number")
		}
		c.phandles[node] = from
	}
	return c.want(";")
}

// name is where s is in the strings, added if it is nowhere: the end of another name will do.
func (c *compiler) name(s string) uint32 {
	at, ok := c.names[s]
	if !ok {
		z := append([]byte(s), 0)
		i := bytes.Index(c.strs, z)
		if i < 0 {
			i = len(c.strs)
			c.strs = append(c.strs, z...)
		}
		at = uint32(i)
		c.names[s] = at
	}
	return at
}

func (c *compiler) value() error {
	if err := c.space(); err != nil {
		return err
	}
	if c.at == len(c.src) {
		return io.ErrUnexpectedEOF
	}
	open := c.src[c.at]
	c.at++
	switch open {
	case '"':
		return c.str()
	case '[':
		return c.bytes()
	case '<':
		return c.cells()
	}
	return fmt.Errorf("a value of %q", open)
}

// str is a string whose quote is open, and the NUL that ends it.
func (c *compiler) str() error {
	for c.at < len(c.src) {
		b := c.src[c.at]
		c.at++
		switch b {
		case '"':
			c.tree = append(c.tree, 0)
			return nil
		case '\n':
			return errors.New("a string over two lines")
		case '\\':
			if c.at == len(c.src) {
				return io.ErrUnexpectedEOF
			}
			e := c.src[c.at]
			c.at++
			switch e {
			case '\\', '"':
				b = e
			case 'n':
				b = '\n'
			case 'r':
				b = '\r'
			case 't':
				b = '\t'
			default:
				return fmt.Errorf(`escape \%c`, e)
			}
		}
		c.tree = append(c.tree, b)
	}
	return errors.New("a string with no end")
}

func isHex(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' }

func (c *compiler) bytes() error {
	for {
		if ok, err := c.has("]"); err != nil || ok {
			return err
		}
		if len(c.src)-c.at < 2 || !isHex(c.src[c.at]) || !isHex(c.src[c.at+1]) {
			return errors.New("want two hex digits or ]")
		}
		v, _ := strconv.ParseUint(string(c.src[c.at:c.at+2]), 16, 8)
		c.tree = append(c.tree, byte(v))
		c.at += 2
	}
}

func (c *compiler) cells() error {
	for {
		if ok, err := c.has(">"); err != nil || ok {
			return err
		}
		if ok, err := c.has("&"); err != nil {
			return err
		} else if ok {
			from := c.at
			for c.at < len(c.src) && labelByte(c.src[c.at]) {
				c.at++
			}
			label := string(c.src[from:c.at])
			if !IsLabel(label) {
				return fmt.Errorf("label %q", label)
			}
			c.refs = append(c.refs, ref{len(c.tree), label})
			c.word(0)
			continue
		}
		v, err := c.number(32)
		if err != nil {
			return err
		}
		c.word(uint32(v))
	}
}

// number is 0x and hex digits, or decimal ones without a leading zero, which would be octal.
func (c *compiler) number(bits int) (uint64, error) {
	s, err := c.run(alnum)
	if err != nil {
		return 0, err
	}
	digits, base := s, 10
	if h, ok := strings.CutPrefix(s, "0x"); ok {
		digits, base = h, 16
	} else if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("number %q", s)
	}
	v, err := strconv.ParseUint(digits, base, bits)
	if err != nil {
		return 0, fmt.Errorf("number %q", s)
	}
	return v, nil
}

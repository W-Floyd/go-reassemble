// Package fdt decomposes flattened device trees (version 17) into their source text, as a
// dtb@1 of it, if that compiles to the same bytes. The text says which node a reference is to,
// and sets apart the entries of a list, where the tree itself says how.
package fdt

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/dtb"
)

var ID = reassemble.OpID{Name: "fdt", Version: 1}

const (
	// maxSize is past any tree seen but a FIT image: a tree whose properties are files.
	maxSize = 16 << 20
	// maxValue is the largest property written as numbers, several bytes of text to each: past
	// it is a file, not a description of a device.
	maxValue = 64 << 10
	// maxStrings bounds the time to find each name among them: a tree with a symbol for every
	// label has some 200 KB.
	maxStrings = 512 << 10
	// maxName is far past the 31 bytes the specification allows.
	maxName = 255
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	_, err := parseHeader(head, size)
	return err == nil
}

type header struct{ total, tree, strings, reserved, bootCPU, stringsLen, treeLen uint32 }

func parseHeader(b []byte, size int64) (header, error) {
	be := binary.BigEndian
	if len(b) < dtb.HeaderLen || be.Uint32(b) != dtb.Magic {
		return header{}, errors.New("bad magic")
	}
	w := func(i int) uint32 { return be.Uint32(b[4*i:]) }
	switch {
	case int64(w(1)) > size:
		return header{}, fmt.Errorf("%d bytes, says %d", size, w(1))
	case size > maxSize:
		return header{}, fmt.Errorf("%d bytes, over %d", size, maxSize)
	case w(5) != dtb.Version || w(6) != dtb.LastCompatible:
		return header{}, fmt.Errorf("version %d, compatible with %d", w(5), w(6))
	}
	h := header{total: w(1), tree: w(2), strings: w(3), reserved: w(4), bootCPU: w(7), stringsLen: w(8), treeLen: w(9)}
	if h.stringsLen > maxStrings {
		return header{}, fmt.Errorf("%d bytes of names", h.stringsLen)
	}
	if h.reserved != dtb.HeaderLen || int64(h.tree) < dtb.HeaderLen+16 || int64(h.tree)+int64(h.treeLen) != int64(h.strings) || int64(h.strings)+int64(h.stringsLen) > int64(h.total) {
		return header{}, errors.New("laid out as dtc does not")
	}
	return h, nil
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	size := obj.Size()
	head := make([]byte, min(size, dtb.HeaderLen))
	if _, err := obj.ReadAt(head, 0); err != nil && err != io.EOF {
		return nil, err
	}
	h, err := parseHeader(head, size)
	if err != nil {
		return nil, err
	}
	b := make([]byte, size)
	if _, err := obj.ReadAt(b, 0); err != nil && err != io.EOF {
		return nil, err
	}
	names := b[h.strings:][:h.stringsLen]
	root, err := parseTree(b[h.tree:][:h.treeLen], names)
	if err != nil {
		return nil, err
	}
	source := decompile(root, b[h.reserved:h.tree-16])
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	params := dtb.Params{BootCPU: h.bootCPU}
	if int64(h.total) != size {
		params.TotalSize = h.total
	}
	var inputs []reassemble.InputSpec
	if !builds(source, nil, params, b) {
		if !builds(source, names, params, b) {
			return nil, errors.New("its source compiles to another tree")
		}
		inputs = append(inputs, reassemble.InputSpec{})
	}
	name := sourceName(obj.Hint().Path)
	in, err := emit.Child(bytes.NewReader(source), reassemble.Hint{Path: name})
	if err != nil {
		return nil, err
	}
	if inputs = append([]reassemble.InputSpec{in}, inputs...); len(inputs) == 2 {
		if len(names) <= reassemble.MaxInline {
			inputs[1], err = emit.Data(names)
		} else {
			inputs[1], err = emit.Raw(bytes.NewReader(names))
		}
		if err != nil {
			return nil, err
		}
	}
	return &reassemble.Proposal{
		Op:       dtb.ID,
		Params:   params,
		Inputs:   inputs,
		Entries:  []reassemble.Entry{{Input: 0, Path: name}},
		Verified: true,
	}, nil
}

// builds reports whether dtb@1 makes want of source.
func builds(source, names []byte, p dtb.Params, want []byte) bool {
	got, err := dtb.Compile(source, names, p, int64(len(want)))
	return err == nil && bytes.HasPrefix(want, got) && len(bytes.Trim(want[len(got):], "\x00")) == 0
}

// sourceName is what the source of the tree at p is called: Linux's names for each.
func sourceName(p string) string {
	base := path.Base(p)
	if p == "" || base == "/" || base == "." {
		return "tree.dts"
	}
	switch ext := path.Ext(base); ext {
	case ".dtb":
		return base[:len(base)-len(ext)] + ".dts"
	case ".dtbo":
		return base[:len(base)-len(ext)] + ".dtso"
	}
	return base + ".dts"
}

type node struct {
	name   string
	label  string // only if something refers to it
	parent *node
	props  []prop
	kids   []*node
}

type prop struct {
	name  string
	value []byte
}

// get is a property's value, nil if n has none so named.
func (n *node) get(name string) []byte {
	for _, p := range n.props {
		if p.name == name {
			return p.value
		}
	}
	return nil
}

// cell is a property that is one number.
func (n *node) cell(name string) (uint32, bool) {
	v := n.get(name)
	if len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

// walk calls f with n and each node under it, in order.
func (n *node) walk(f func(*node)) {
	f(n)
	for _, k := range n.kids {
		k.walk(f)
	}
}

// parseTree reads b, a structure block. What it does not mind (padding that is not zeros,
// properties after subnodes), the source compiled shows.
func parseTree(b, names []byte) (*node, error) {
	be := binary.BigEndian
	at := 0
	word := func() (uint32, error) {
		if len(b)-at < 4 {
			return 0, io.ErrUnexpectedEOF
		}
		at += 4
		return be.Uint32(b[at-4:]), nil
	}
	str := func(b []byte) (string, error) {
		s, _, ok := bytes.Cut(b[:min(len(b), maxName+1)], []byte{0})
		if !ok {
			return "", errors.New("a name with no end, or too long")
		}
		for _, c := range s {
			if !dtb.NameByte(c) {
				return "", fmt.Errorf("name %q", s)
			}
		}
		return string(s), nil
	}
	var root, in *node
	for depth := 0; ; {
		token, err := word()
		if err != nil {
			return nil, err
		}
		if in == nil && (token != dtb.BeginNode || root != nil) && (token != dtb.End || root == nil) {
			return nil, fmt.Errorf("token %d outside the root", token)
		}
		switch token {
		case dtb.BeginNode:
			name, err := str(b[at:])
			if err != nil {
				return nil, err
			}
			if depth++; depth > dtb.MaxDepth || (name == "") != (in == nil) {
				return nil, fmt.Errorf("node %q, %d deep", name, depth)
			}
			at = min(len(b), at+(len(name)+4)&^3)
			n := &node{name: name, parent: in}
			if in == nil {
				root = n
			} else {
				in.kids = append(in.kids, n)
			}
			in = n
		case dtb.EndNode:
			in = in.parent
			depth--
		case dtb.Property:
			n, err := word()
			if err != nil {
				return nil, err
			}
			off, err := word()
			if err != nil {
				return nil, err
			}
			if int64(n) > int64(len(b)-at) || int64(off) >= int64(len(names)) {
				return nil, errors.New("a property past the end")
			}
			name, err := str(names[off:])
			if err != nil {
				return nil, err
			}
			p := prop{name, b[at:][:n]}
			if name == "" || n > maxValue && !isText(p.value) {
				return nil, fmt.Errorf("property %q of %d bytes", name, n)
			}
			in.props = append(in.props, p)
			at = min(len(b), at+int(n+3)&^3)
		case dtb.End:
			if at != len(b) {
				return nil, fmt.Errorf("%d bytes after the end", len(b)-at)
			}
			return root, nil
		default:
			return nil, fmt.Errorf("token %d", token)
		}
	}
}

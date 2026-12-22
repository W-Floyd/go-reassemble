package main

import "fmt"

// Instruction formats, named as in the Dalvik bytecode spec.
type format uint8

const (
	f10x format = iota
	f12x
	f11n
	f11x
	f10t
	f20t
	f22x
	f21t
	f21s
	f21h
	f21c
	f23x
	f22b
	f22t
	f22s
	f22c
	f30t
	f32x
	f31i
	f31t
	f31c
	f35c
	f3rc
	f45cc
	f4rcc
	f51l
)

var formatUnits = [...]int{f10x: 1, f12x: 1, f11n: 1, f11x: 1, f10t: 1, f20t: 2, f22x: 2, f21t: 2,
	f21s: 2, f21h: 2, f21c: 2, f23x: 2, f22b: 2, f22t: 2, f22s: 2, f22c: 2, f30t: 3, f32x: 3,
	f31i: 3, f31t: 3, f31c: 3, f35c: 3, f3rc: 3, f45cc: 4, f4rcc: 4, f51l: 5}

// Kinds of pool index an instruction refers to.
type refKind uint8

const (
	refNone refKind = iota
	refString
	refType
	refField
	refMethod
	refProto
	refCallSite
	refHandle
)

type opInfo struct {
	name string
	fmt  format
	ref  refKind
	ref2 refKind // 45cc/4rcc: the proto
	wide bool    // 21h: const-wide/high16 shifts by 48, not 16
}

var ops [256]opInfo
var opByName = map[string]uint8{}

func def(op int, name string, f format, ref refKind) { ops[op] = opInfo{name: name, fmt: f, ref: ref} }

func init() {
	for i := range ops {
		ops[i] = opInfo{name: fmt.Sprintf("unused-%02x", i), fmt: f10x}
	}
	def(0x00, "nop", f10x, 0)
	moves := []string{"move", "move-wide", "move-object"}
	for i, m := range moves {
		def(0x01+3*i, m, f12x, 0)
		def(0x02+3*i, m+"/from16", f22x, 0)
		def(0x03+3*i, m+"/16", f32x, 0)
	}
	for i, n := range []string{"move-result", "move-result-wide", "move-result-object", "move-exception"} {
		def(0x0a+i, n, f11x, 0)
	}
	def(0x0e, "return-void", f10x, 0)
	for i, n := range []string{"return", "return-wide", "return-object"} {
		def(0x0f+i, n, f11x, 0)
	}
	def(0x12, "const/4", f11n, 0)
	def(0x13, "const/16", f21s, 0)
	def(0x14, "const", f31i, 0)
	def(0x15, "const/high16", f21h, 0)
	def(0x16, "const-wide/16", f21s, 0)
	def(0x17, "const-wide/32", f31i, 0)
	def(0x18, "const-wide", f51l, 0)
	def(0x19, "const-wide/high16", f21h, 0)
	ops[0x19].wide = true
	def(0x1a, "const-string", f21c, refString)
	def(0x1b, "const-string/jumbo", f31c, refString)
	def(0x1c, "const-class", f21c, refType)
	def(0x1d, "monitor-enter", f11x, 0)
	def(0x1e, "monitor-exit", f11x, 0)
	def(0x1f, "check-cast", f21c, refType)
	def(0x20, "instance-of", f22c, refType)
	def(0x21, "array-length", f12x, 0)
	def(0x22, "new-instance", f21c, refType)
	def(0x23, "new-array", f22c, refType)
	def(0x24, "filled-new-array", f35c, refType)
	def(0x25, "filled-new-array/range", f3rc, refType)
	def(0x26, "fill-array-data", f31t, 0)
	def(0x27, "throw", f11x, 0)
	def(0x28, "goto", f10t, 0)
	def(0x29, "goto/16", f20t, 0)
	def(0x2a, "goto/32", f30t, 0)
	def(0x2b, "packed-switch", f31t, 0)
	def(0x2c, "sparse-switch", f31t, 0)
	for i, n := range []string{"cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long"} {
		def(0x2d+i, n, f23x, 0)
	}
	cmps := []string{"eq", "ne", "lt", "ge", "gt", "le"}
	for i, c := range cmps {
		def(0x32+i, "if-"+c, f22t, 0)
		def(0x38+i, "if-"+c+"z", f21t, 0)
	}
	kinds := []string{"", "-wide", "-object", "-boolean", "-byte", "-char", "-short"}
	for i, k := range kinds {
		def(0x44+i, "aget"+k, f23x, 0)
		def(0x4b+i, "aput"+k, f23x, 0)
		def(0x52+i, "iget"+k, f22c, refField)
		def(0x59+i, "iput"+k, f22c, refField)
		def(0x60+i, "sget"+k, f21c, refField)
		def(0x67+i, "sput"+k, f21c, refField)
	}
	for i, k := range []string{"virtual", "super", "direct", "static", "interface"} {
		def(0x6e+i, "invoke-"+k, f35c, refMethod)
		def(0x74+i, "invoke-"+k+"/range", f3rc, refMethod)
	}
	for i, n := range []string{"neg-int", "not-int", "neg-long", "not-long", "neg-float", "neg-double",
		"int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float", "long-to-double",
		"float-to-int", "float-to-long", "float-to-double", "double-to-int", "double-to-long",
		"double-to-float", "int-to-byte", "int-to-char", "int-to-short"} {
		def(0x7b+i, n, f12x, 0)
	}
	var bin []string
	for _, t := range []string{"int", "long"} {
		for _, o := range []string{"add", "sub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr"} {
			bin = append(bin, o+"-"+t)
		}
	}
	for _, t := range []string{"float", "double"} {
		for _, o := range []string{"add", "sub", "mul", "div", "rem"} {
			bin = append(bin, o+"-"+t)
		}
	}
	for i, n := range bin {
		def(0x90+i, n, f23x, 0)
		def(0xb0+i, n+"/2addr", f12x, 0)
	}
	for i, n := range []string{"add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16",
		"rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16"} {
		def(0xd0+i, n, f22s, 0)
	}
	for i, n := range []string{"add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8",
		"rem-int/lit8", "and-int/lit8", "or-int/lit8", "xor-int/lit8", "shl-int/lit8",
		"shr-int/lit8", "ushr-int/lit8"} {
		def(0xd8+i, n, f22b, 0)
	}
	def(0xfa, "invoke-polymorphic", f45cc, refMethod)
	ops[0xfa].ref2 = refProto
	def(0xfb, "invoke-polymorphic/range", f4rcc, refMethod)
	ops[0xfb].ref2 = refProto
	def(0xfc, "invoke-custom", f35c, refCallSite)
	def(0xfd, "invoke-custom/range", f3rc, refCallSite)
	def(0xfe, "const-method-handle", f21c, refHandle)
	def(0xff, "const-method-type", f21c, refProto)
	for i, o := range ops {
		opByName[o.name] = uint8(i)
	}
}

// insn is one decoded instruction: its registers, literal, branch offset and pool indices,
// all as the encoding holds them.
type insn struct {
	op     uint8
	regs   []uint32 // 35c/45cc: the argument list; 3rc/4rcc: first register only, count in n
	n      uint32   // 3rc/4rcc register count
	lit    int64
	branch int32
	idx    uint32
	idx2   uint32
}

func sext(v uint32, bits uint) int64 { return int64(int32(v<<(32-bits)) >> (32 - bits)) }

// decode decodes the instruction at u[0]; ok is false if u is too short.
func decode(u []uint16) (in insn, ok bool) {
	in.op = uint8(u[0])
	o := ops[in.op]
	if len(u) < formatUnits[o.fmt] {
		return in, false
	}
	a := uint32(u[0] >> 8)
	u32 := func(i int) uint32 { return uint32(u[i]) | uint32(u[i+1])<<16 }
	switch o.fmt {
	case f10x:
		if a != 0 {
			return in, false
		}
	case f12x:
		in.regs = []uint32{a & 0xf, a >> 4}
	case f11n:
		in.regs = []uint32{a & 0xf}
		in.lit = sext(a>>4, 4)
	case f11x:
		in.regs = []uint32{a}
	case f10t:
		in.branch = int32(int8(a))
	case f20t:
		if a != 0 {
			return in, false
		}
		in.branch = int32(int16(u[1]))
	case f22x:
		in.regs = []uint32{a, uint32(u[1])}
	case f21t:
		in.regs = []uint32{a}
		in.branch = int32(int16(u[1]))
	case f21s:
		in.regs = []uint32{a}
		in.lit = int64(int16(u[1]))
	case f21h:
		in.regs = []uint32{a}
		in.lit = int64(int16(u[1]))
		if o.wide {
			in.lit <<= 48
		} else {
			in.lit <<= 16
		}
	case f21c:
		in.regs = []uint32{a}
		in.idx = uint32(u[1])
	case f23x:
		in.regs = []uint32{a, uint32(u[1] & 0xff), uint32(u[1] >> 8)}
	case f22b:
		in.regs = []uint32{a, uint32(u[1] & 0xff)}
		in.lit = int64(int8(u[1] >> 8))
	case f22t:
		in.regs = []uint32{a & 0xf, a >> 4}
		in.branch = int32(int16(u[1]))
	case f22s:
		in.regs = []uint32{a & 0xf, a >> 4}
		in.lit = int64(int16(u[1]))
	case f22c:
		in.regs = []uint32{a & 0xf, a >> 4}
		in.idx = uint32(u[1])
	case f30t:
		if a != 0 {
			return in, false
		}
		in.branch = int32(u32(1))
	case f32x:
		if a != 0 {
			return in, false
		}
		in.regs = []uint32{uint32(u[1]), uint32(u[2])}
	case f31i:
		in.regs = []uint32{a}
		in.lit = int64(int32(u32(1)))
	case f31t:
		in.regs = []uint32{a}
		in.branch = int32(u32(1))
	case f31c:
		in.regs = []uint32{a}
		in.idx = u32(1)
	case f35c, f45cc:
		cnt := a >> 4
		if cnt > 5 {
			return in, false
		}
		in.idx = uint32(u[1])
		all := []uint32{uint32(u[2] & 0xf), uint32(u[2] >> 4 & 0xf), uint32(u[2] >> 8 & 0xf), uint32(u[2] >> 12), a & 0xf}
		in.regs = all[:cnt]
		if o.fmt == f45cc {
			in.idx2 = uint32(u[3])
		}
	case f3rc, f4rcc:
		in.n = a
		in.idx = uint32(u[1])
		in.regs = []uint32{uint32(u[2])}
		if o.fmt == f4rcc {
			in.idx2 = uint32(u[3])
		}
	case f51l:
		in.regs = []uint32{a}
		in.lit = int64(uint64(u32(1)) | uint64(u32(3))<<32)
	}
	return in, true
}

// encode is decode's inverse; it fails on a field out of its format's range.
func encode(in insn) ([]uint16, error) {
	o := ops[in.op]
	op := uint16(in.op)
	r := func(i int, bits uint) (uint16, error) {
		if i >= len(in.regs) || in.regs[i] >= 1<<bits {
			return 0, fmt.Errorf("%s: register %d out of range", o.name, i)
		}
		return uint16(in.regs[i]), nil
	}
	fits := func(v int64, bits uint) bool { return v >= -(1<<(bits-1)) && v < 1<<(bits-1) }
	errLit := fmt.Errorf("%s: literal or offset out of range", o.name)
	var err error
	must := func(v uint16, e error) uint16 {
		if e != nil && err == nil {
			err = e
		}
		return v
	}
	var u []uint16
	switch o.fmt {
	case f10x:
		u = []uint16{op}
	case f12x:
		u = []uint16{op | must(r(0, 4))<<8 | must(r(1, 4))<<12}
	case f11n:
		if !fits(in.lit, 4) {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 4))<<8 | uint16(in.lit&0xf)<<12}
	case f11x:
		u = []uint16{op | must(r(0, 8))<<8}
	case f10t:
		if !fits(int64(in.branch), 8) {
			return nil, errLit
		}
		u = []uint16{op | uint16(uint8(in.branch))<<8}
	case f20t:
		if !fits(int64(in.branch), 16) {
			return nil, errLit
		}
		u = []uint16{op, uint16(in.branch)}
	case f22x:
		u = []uint16{op | must(r(0, 8))<<8, must(r(1, 16))}
	case f21t:
		if !fits(int64(in.branch), 16) {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 8))<<8, uint16(in.branch)}
	case f21s:
		if !fits(in.lit, 16) {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 8))<<8, uint16(in.lit)}
	case f21h:
		s := uint(16)
		if o.wide {
			s = 48
		}
		v := in.lit >> s
		if v<<s != in.lit || !fits(v, 16) {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 8))<<8, uint16(v)}
	case f21c:
		if in.idx > 0xffff {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 8))<<8, uint16(in.idx)}
	case f23x:
		u = []uint16{op | must(r(0, 8))<<8, must(r(1, 8)) | must(r(2, 8))<<8}
	case f22b:
		if !fits(in.lit, 8) {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 8))<<8, must(r(1, 8)) | uint16(uint8(in.lit))<<8}
	case f22t:
		if !fits(int64(in.branch), 16) {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 4))<<8 | must(r(1, 4))<<12, uint16(in.branch)}
	case f22s:
		if !fits(in.lit, 16) {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 4))<<8 | must(r(1, 4))<<12, uint16(in.lit)}
	case f22c:
		if in.idx > 0xffff {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 4))<<8 | must(r(1, 4))<<12, uint16(in.idx)}
	case f30t:
		u = []uint16{op, uint16(in.branch), uint16(uint32(in.branch) >> 16)}
	case f32x:
		u = []uint16{op, must(r(0, 16)), must(r(1, 16))}
	case f31i:
		if !fits(in.lit, 32) {
			return nil, errLit
		}
		u = []uint16{op | must(r(0, 8))<<8, uint16(in.lit), uint16(uint32(in.lit) >> 16)}
	case f31t:
		u = []uint16{op | must(r(0, 8))<<8, uint16(in.branch), uint16(uint32(in.branch) >> 16)}
	case f31c:
		u = []uint16{op | must(r(0, 8))<<8, uint16(in.idx), uint16(in.idx >> 16)}
	case f35c, f45cc:
		n := len(in.regs)
		if n > 5 || in.idx > 0xffff {
			return nil, errLit
		}
		var g [5]uint16
		for i := range n {
			g[i] = must(r(i, 4))
		}
		u = []uint16{op | uint16(n)<<12 | g[4]<<8, uint16(in.idx), g[0] | g[1]<<4 | g[2]<<8 | g[3]<<12}
		if o.fmt == f45cc {
			u = append(u, uint16(in.idx2))
		}
	case f3rc, f4rcc:
		if in.n > 0xff || in.idx > 0xffff {
			return nil, errLit
		}
		u = []uint16{op | uint16(in.n)<<8, uint16(in.idx), must(r(0, 16))}
		if o.fmt == f4rcc {
			u = append(u, uint16(in.idx2))
		}
	case f51l:
		v := uint64(in.lit)
		u = []uint16{op | must(r(0, 8))<<8, uint16(v), uint16(v >> 16), uint16(v >> 32), uint16(v >> 48)}
	}
	return u, err
}

// payloadUnits is the length of the switch or array payload at u[0], or 0 if u[0] starts none.
func payloadUnits(u []uint16) int {
	if len(u) < 2 {
		return 0
	}
	var n int
	switch u[0] {
	case 0x0100:
		n = 4 + 2*int(u[1])
	case 0x0200:
		n = 2 + 4*int(u[1])
	case 0x0300:
		if len(u) < 4 {
			return 0
		}
		w, size := int(u[1]), int(uint32(u[2])|uint32(u[3])<<16)
		n = 4 + (w*size+1)/2
	default:
		return 0
	}
	if n > len(u) {
		return 0
	}
	return n
}

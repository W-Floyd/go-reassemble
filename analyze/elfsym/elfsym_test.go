package elfsym_test

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

const (
	rodata = iota + 1
	bss
	packed // compressed
	modinfo
	symtab
	strtab
	shstrtab
	sections
)

type sym struct {
	name      string
	typ       elf.SymType
	shndx     elf.SectionIndex
	off, size uint64
}

type module struct {
	order  binary.ByteOrder
	wide   bool // 64-bit
	typ    elf.Type
	info   bool   // has .modinfo
	name   string // .modinfo's name=, if not ""
	claims uint64 // .rodata's size as its header says, if not its own
	syms   []sym
}

// build is m with data as .rodata, at offset 64.
func (m module) build(data []byte) []byte {
	names, strs, table := []byte{0}, []byte{0}, new(bytes.Buffer)
	put := func(w *bytes.Buffer, v any) { binary.Write(w, m.order, v) }
	name := func(to *[]byte, s string) uint32 {
		at := len(*to)
		*to = append(append(*to, s...), 0)
		return uint32(at)
	}
	entry, head, class := 16, 52, elf.ELFCLASS32
	if m.wide {
		entry, head, class = 24, 64, elf.ELFCLASS64
	}
	table.Write(make([]byte, entry))
	for _, s := range m.syms {
		info := elf.ST_INFO(elf.STB_GLOBAL, s.typ)
		if m.wide {
			put(table, elf.Sym64{Name: name(&strs, s.name), Info: info, Shndx: uint16(s.shndx), Value: s.off, Size: s.size})
		} else {
			put(table, elf.Sym32{Name: name(&strs, s.name), Info: info, Shndx: uint16(s.shndx), Value: uint32(s.off), Size: uint32(s.size)})
		}
	}
	modinfo := "license=GPL\x00filename=no\x00"
	if m.name != "" {
		modinfo += "name=" + m.name + "\x00"
	}
	info := ".modinfo"
	if !m.info {
		info = ".comment"
	}
	hdrs := []elf.Section64{{},
		{Name: name(&names, ".rodata"), Type: uint32(elf.SHT_PROGBITS)},
		{Name: name(&names, ".bss"), Type: uint32(elf.SHT_NOBITS)},
		{Name: name(&names, ".packed"), Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_COMPRESSED)},
		{Name: name(&names, info), Type: uint32(elf.SHT_PROGBITS)},
		{Name: name(&names, ".symtab"), Type: uint32(elf.SHT_SYMTAB), Link: strtab, Entsize: uint64(entry)},
		{Name: name(&names, ".strtab"), Type: uint32(elf.SHT_STRTAB)},
		{Name: name(&names, ".shstrtab"), Type: uint32(elf.SHT_STRTAB)},
	}
	zpacked := append(make([]byte, 24), data...) // a compression header of no known type
	body := make([]byte, 64)
	for i, b := range [][]byte{nil, data, nil, zpacked, []byte(modinfo), table.Bytes(), strs, names} {
		hdrs[i].Off, hdrs[i].Size = uint64(len(body)), uint64(len(b))
		body = append(body, b...)
	}
	hdrs[bss].Size = 1 << 20
	if m.claims != 0 {
		hdrs[rodata].Size = m.claims
	}
	out := new(bytes.Buffer)
	ident := [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(class), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)}
	if m.order == binary.BigEndian {
		ident[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	}
	if m.wide {
		put(out, elf.Header64{Ident: ident, Type: uint16(m.typ), Machine: uint16(elf.EM_AARCH64), Version: 1, Shoff: uint64(len(body)), Ehsize: uint16(head), Shentsize: 64, Shnum: sections, Shstrndx: shstrtab})
	} else {
		put(out, elf.Header32{Ident: ident, Type: uint16(m.typ), Machine: uint16(elf.EM_ARM), Version: 1, Shoff: uint32(len(body)), Ehsize: uint16(head), Shentsize: 40, Shnum: sections, Shstrndx: shstrtab})
	}
	copy(body, out.Bytes())
	out = bytes.NewBuffer(body)
	for _, h := range hdrs {
		if m.wide {
			put(out, h)
		} else {
			put(out, elf.Section32{Name: h.Name, Type: h.Type, Flags: uint32(h.Flags), Off: uint32(h.Off), Size: uint32(h.Size), Link: h.Link, Entsize: uint32(h.Entsize)})
		}
	}
	return out.Bytes()
}

func TestSymbols(t *testing.T) {
	const k = 1 << 10
	le, be := binary.ByteOrder(binary.LittleEndian), binary.ByteOrder(binary.BigEndian)
	obj := elf.STT_OBJECT
	data := make([]byte, 100*k)
	rand.NewChaCha8([32]byte{1}).Read(data)
	type view struct {
		name      string
		off, size int // in data
	}
	two := []sym{{"image_b", obj, rodata, 40*k + 3, 20 * k}, {"image_a", obj, rodata, 0, 16 * k}}
	twoViews := []view{{"image_a", 0, 16 * k}, {"image_b", 40*k + 3, 20 * k}}
	one := []sym{{"image", obj, rodata, k, 16 * k}}
	tests := []struct {
		name string
		m    module
		want []view
	}{
		{"64-bit", module{le, true, elf.ET_REL, true, "", 0, two}, twoViews},
		{"32-bit", module{le, false, elf.ET_REL, true, "", 0, two}, twoViews},
		{"32-bit, big-endian", module{be, false, elf.ET_REL, true, "", 0, two}, twoViews},
		{"64-bit, big-endian", module{be, true, elf.ET_REL, true, "", 0, two}, twoViews},
		{"an object file", module{le, true, elf.ET_REL, false, "", 0, one}, nil},
		{"a shared library", module{le, true, elf.ET_DYN, true, "", 0, one}, nil},
		{"no symbols", module{le, true, elf.ET_REL, true, "", 0, nil}, nil},
		{"named by .modinfo", module{le, true, elf.ET_REL, true, "drv", 0, append([]sym{{"other.mod.c", elf.STT_FILE, elf.SHN_ABS, 0, 0}}, two...)},
			[]view{{"drv.image_a", 0, 16 * k}, {"drv.image_b", 40*k + 3, 20 * k}}},
		{"named by its source", module{le, false, elf.ET_REL, true, "", 0, append([]sym{{"drv.c", elf.STT_FILE, elf.SHN_ABS, 0, 0}, {"drivers/a/my-drv.mod.c", elf.STT_FILE, elf.SHN_ABS, 0, 0}}, one...)},
			[]view{{"my_drv.image", k, 16 * k}}},
		{"a module name no file has", module{le, true, elf.ET_REL, true, "../../up", 0, one}, []view{{"image", k, 16 * k}}},
		{"a module name of dots", module{le, true, elf.ET_REL, true, "..", 0, one}, []view{{"image", k, 16 * k}}},
		{"a module name too long beside a symbol's", module{le, true, elf.ET_REL, true, strings.Repeat("m", 123), 0, one}, []view{{"image", k, 16 * k}}},
		{"a module name that just fits", module{le, true, elf.ET_REL, true, strings.Repeat("m", 122), 0, one}, []view{{strings.Repeat("m", 122) + ".image", k, 16 * k}}},
		{"one name twice", module{le, true, elf.ET_REL, true, "", 0, []sym{{"tab", obj, rodata, 0, 16 * k}, {"tab", obj, rodata, 20 * k, 17 * k}}},
			[]view{{"tab", 0, 16 * k}, {"tab-2", 20 * k, 17 * k}}},
		{"overlapping", module{le, true, elf.ET_REL, true, "", 0, []sym{{"short", obj, rodata, 0, 16 * k}, {"long", obj, rodata, 0, 32 * k}, {"inner", obj, rodata, 8 * k, 80 * k}, {"alias", obj, rodata, 0, 32 * k}, {"next", obj, rodata, 32 * k, 16 * k}}},
			[]view{{"long", 0, 32 * k}, {"next", 32 * k, 16 * k}}},
		{"not data in the file", module{le, true, elf.ET_REL, true, "", 0, []sym{
			{"small", obj, rodata, 0, 16*k - 1},
			{"code", elf.STT_FUNC, rodata, 0, 16 * k},
			{"tls", elf.STT_TLS, rodata, 0, 16 * k},
			{"zeros", obj, bss, 0, 16 * k},
			{"packed", obj, packed, 0, 16 * k},
			{"undefined", obj, elf.SHN_UNDEF, 0, 16 * k},
			{"absolute", obj, elf.SHN_ABS, 0, 16 * k},
			{"common", obj, elf.SHN_COMMON, 0, 16 * k},
			{"no_section", obj, sections, 0, 16 * k},
		}}, nil},
		{"out of its section", module{le, true, elf.ET_REL, true, "", 0, []sym{
			{"over", obj, rodata, 90 * k, 16 * k},
			{"past", obj, rodata, 101 * k, 16 * k},
			{"huge", obj, rodata, 0, 1 << 63},
			{"wraps", obj, rodata, 1<<64 - 16*k, 32 * k},
		}}, nil},
		{"a section past the file", module{le, true, elf.ET_REL, true, "", 1 << 40, []sym{{"far", obj, rodata, 1 << 30, 16 * k}}}, nil},
		{"names no file has", module{le, true, elf.ET_REL, true, "", 0, []sym{
			{"", obj, rodata, 0, 16 * k},
			{"..", obj, rodata, 16 * k, 16 * k},
			{"../up", obj, rodata, 32 * k, 16 * k},
			{"a\nb", obj, rodata, 48 * k, 16 * k},
			{strings.Repeat("n", 129), obj, rodata, 64 * k, 16 * k},
		}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			img := tt.m.build(data)
			st := memstore.New()
			a := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			defer a.Close()
			d, err := a.Ingest(ctx, bytes.NewReader(img), reassemble.Hint{Path: "driver.ko"})
			if err != nil {
				t.Fatal(err)
			}
			if rs, err := st.Recipes(d.ID); err != nil || len(rs) != 0 {
				t.Errorf("the module's recipes: %v, %v; want none", rs, err)
			}
			vs, err := a.Views(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			var got, want []string
			for _, v := range vs {
				got = append(got, v.Name)
			}
			for _, w := range tt.want {
				want = append(want, w.name)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("views %q; want %q", got, want)
			}
			for _, w := range tt.want {
				v := vs[slices.IndexFunc(vs, func(v reassemble.View) bool { return v.Name == w.name })]
				var b bytes.Buffer
				if err := a.Build(ctx, v.ID, &b); err != nil || !bytes.Equal(b.Bytes(), data[w.off:w.off+w.size]) {
					t.Errorf("%s: %d bytes, %v; want data[%d:+%d]", w.name, b.Len(), err, w.off, w.size)
				}
				if _, err := st.BlobSize(v.ID); err == nil {
					t.Errorf("%s: its bytes are kept beside the module's", w.name)
				}
			}
		})
	}
}

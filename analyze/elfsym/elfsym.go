// Package elfsym gives the large data symbols of a Linux kernel module, such as an image its
// driver loads into a device, each as a view named after it. The module itself stays whole.
package elfsym

import (
	"cmp"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"slices"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

var ID = reassemble.OpID{Name: "elfsym", Version: 1}

const (
	// minSize is the least symbol given: a module's own tables are nearly all smaller.
	minSize = 16 << 10
	// maxName leaves a file name room for the module's own before the symbol's.
	maxName = 128
)

type Analyzer struct{}

func (Analyzer) ID() reassemble.OpID { return ID }

func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	if size <= minSize || len(head) < 18 || string(head[:4]) != elf.ELFMAG {
		return false
	}
	typ := head[16:18] // in the file's byte order
	if elf.Data(head[elf.EI_DATA]) == elf.ELFDATA2MSB {
		typ = []byte{typ[1], typ[0]}
	}
	return typ[0] == byte(elf.ET_REL) && typ[1] == 0
}

type symbol struct {
	name      string
	off, size int64
}

func (Analyzer) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	f, err := elf.NewFile(obj)
	if err != nil {
		return nil, err
	}
	if f.Section(".modinfo") == nil {
		return nil, nil // an object file, not a module
	}
	syms, err := symbols(f, obj.Size())
	if err != nil {
		return nil, err
	}
	for _, s := range syms {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := splice.Params{Segments: []splice.Segment{{0, s.off, s.size}}}
		if _, err := emit.View(nil, reassemble.Hint{Path: s.name}, splice.ID, p); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// symbols are f's data symbols of minSize or more, by offset. None overlaps another, so that
// what a hostile table lists is no more than the file: of those that do, the first and
// longest is kept.
func symbols(f *elf.File, size int64) ([]symbol, error) {
	table, err := f.Symbols()
	if errors.Is(err, elf.ErrNoSymbols) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var all []symbol
	for _, s := range table {
		if elf.ST_TYPE(s.Info) != elf.STT_OBJECT || s.Size < minSize || !validName(s.Name) ||
			s.Section == elf.SHN_UNDEF || int(s.Section) >= len(f.Sections) {
			continue
		}
		// A symbol's value is relative to its section: the file is not linked.
		sec := f.Sections[s.Section]
		if sec.Type == elf.SHT_NOBITS || sec.Flags&elf.SHF_COMPRESSED != 0 ||
			sec.Offset > uint64(size) || sec.FileSize > uint64(size)-sec.Offset ||
			s.Value > sec.FileSize || s.Size > sec.FileSize-s.Value {
			continue
		}
		all = append(all, symbol{s.Name, int64(sec.Offset + s.Value), int64(s.Size)})
	}
	slices.SortStableFunc(all, func(a, b symbol) int {
		return cmp.Or(cmp.Compare(a.off, b.off), cmp.Compare(b.size, a.size))
	})
	var out []symbol
	var end int64
	names := map[string]int{}
	for _, s := range all {
		if s.off < end {
			continue
		}
		end = s.off + s.size
		// Two source files may each have a static symbol of one name.
		if names[s.name]++; names[s.name] > 1 {
			s.name = fmt.Sprintf("%s-%d", s.name, names[s.name])
		}
		out = append(out, s)
	}
	return out, nil
}

// validName reports whether name can be a file's: a C identifier, or one a compiler derived.
func validName(name string) bool {
	return name != "" && len(name) <= maxName && strings.Trim(name, ".") != "" &&
		!strings.ContainsFunc(name, func(c rune) bool {
			return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '$')
		})
}

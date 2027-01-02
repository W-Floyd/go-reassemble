// place finds where in the files a store was made of its preflate@1 and rankflate@1 streams lie,
// going up by splice@1, from a dump of its recipes and its refs.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
)

type up struct {
	in  reassemble.Hash
	off int64
}

func main() {
	f, err := os.Open(os.Args[1])
	check(err)
	r := bufio.NewReaderSize(f, 1<<20)
	dec, err := zstd.NewReader(nil)
	check(err)
	ups := map[reassemble.Hash][]up{}
	streams := map[reassemble.Hash]*reassemble.Recipe{}
	crypt := map[reassemble.Hash]*reassemble.Recipe{} // by the stream encrypted
	for {
		var head [7]byte
		if _, err := io.ReadFull(r, head[:]); err == io.EOF {
			break
		} else {
			check(err)
		}
		b := make([]byte, int(binary.LittleEndian.Uint16(head[1:]))+int(binary.LittleEndian.Uint32(head[3:])))
		_, err := io.ReadFull(r, b)
		check(err)
		if head[0] == 2 {
			break // blobs follow the recipes
		}
		body := b[binary.LittleEndian.Uint16(head[1:]):]
		if d, err := dec.DecodeAll(body, nil); err == nil {
			body = d
		}
		p := new(reassemble.Recipe)
		check(json.Unmarshal(body, p))
		switch p.Op {
		case "preflate@1", "rankflate@1":
			streams[p.Target.ID] = p
		case "zipcrypto@1":
			if p.Inputs[0].Ref != nil {
				crypt[p.Inputs[0].Ref.ID] = p
			}
		case "splice@1":
			var q splice.Params
			check(json.Unmarshal(p.Params, &q))
			at := int64(0)
			for _, s := range q.Segments {
				if s[0] >= 0 && p.Inputs[s[0]].Ref != nil && s[1] == 0 && s[2] == p.Inputs[s[0]].Ref.Size {
					if k := p.Inputs[s[0]].Ref.ID; len(ups[k]) < 20 {
						ups[k] = append(ups[k], up{p.Target.ID, at})
					}
				}
				at += s[2]
			}
		}
	}
	refs := map[reassemble.Hash]string{}
	g, err := os.Open(os.Args[2])
	check(err)
	for sc := bufio.NewScanner(g); sc.Scan(); {
		h, name, _ := strings.Cut(sc.Text(), "\t")
		if id, err := reassemble.ParseHash(h); err == nil {
			refs[id] = name
		}
	}
	type place struct {
		name string
		off  int64
		ok   bool
	}
	seen := map[reassemble.Hash]place{}
	var find func(id reassemble.Hash) place
	find = func(id reassemble.Hash) place {
		if n, ok := refs[id]; ok {
			return place{n, 0, true}
		}
		if p, ok := seen[id]; ok {
			return p
		}
		seen[id] = place{}
		for _, u := range ups[id] {
			if p := find(u.in); p.ok {
				p.off += u.off
				seen[id] = p
				break
			}
		}
		return seen[id]
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for id, p := range streams {
		at, key := find(id), "-"
		if c := crypt[id]; !at.ok && c != nil {
			if at = find(c.Target.ID); at.ok {
				key = string(c.Params)
			}
		}
		if !at.ok {
			at.name = "-"
		}
		side := int64(0)
		for _, in := range p.Inputs[1:] {
			if in.Ref != nil {
				side += in.Ref.Size
			} else {
				side += int64(len(in.Data))
			}
		}
		fmt.Fprintf(w, "%v\t%s\t%d\t%d\t%d\t%s\t%d\t%s\n", id, p.Op, p.Target.Size, p.Inputs[0].Ref.Size, side, at.name, at.off, key)
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

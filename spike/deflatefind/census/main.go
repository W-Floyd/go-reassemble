// census counts a store's deflate recipes from a dump of its recipes and blobs tables, and lists
// the streams no zlib setting made.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func main() {
	f, err := os.Open(os.Args[1])
	check(err)
	r := bufio.NewReaderSize(f, 1<<20)
	dec, err := zstd.NewReader(nil)
	check(err)
	type blob struct{ size, stored int64 }
	blobs := map[reassemble.Hash]blob{}
	var recipes []*reassemble.Recipe
	bad := 0
	for {
		var head [7]byte
		if _, err := io.ReadFull(r, head[:]); err == io.EOF {
			break
		} else {
			check(err)
		}
		id := make([]byte, binary.LittleEndian.Uint16(head[1:]))
		body := make([]byte, binary.LittleEndian.Uint32(head[3:]))
		_, err = io.ReadFull(r, id)
		check(err)
		_, err = io.ReadFull(r, body)
		check(err)
		if head[0] == 2 {
			blobs[reassemble.Hash(id)] = blob{int64(binary.LittleEndian.Uint64(body)), int64(binary.LittleEndian.Uint64(body[8:]))}
			continue
		}
		if b, err := dec.DecodeAll(body, nil); err == nil {
			body = b
		}
		p := new(reassemble.Recipe)
		if err := json.Unmarshal(body, p); err != nil {
			if bad++; bad < 3 {
				fmt.Fprintln(os.Stderr, err, string(body[:min(len(body), 200)]))
			}
			continue
		}
		recipes = append(recipes, p)
	}
	fmt.Println(len(recipes), "recipes,", bad, "unread,", len(blobs), "blobs")
	type sum struct{ n, size, plain, side, kept int64 }
	sums := map[string]*sum{}
	add := func(k string, s sum) {
		t := sums[k]
		if t == nil {
			t = new(sum)
			sums[k] = t
		}
		t.n, t.size, t.plain, t.side, t.kept = t.n+s.n, t.size+s.size, t.plain+s.plain, t.side+s.side, t.kept+s.kept
	}
	ours := map[reassemble.Hash]*reassemble.Recipe{}
	sides := map[reassemble.Hash]int64{}
	for _, p := range recipes {
		s := sum{n: 1, size: p.Target.Size}
		switch p.Op {
		case "preflate@1", "rankflate@1", "zlib@1":
			s.plain = p.Inputs[0].Ref.Size
			for _, in := range p.Inputs[1:] {
				if in.Ref == nil {
					s.side += int64(len(in.Data))
					s.kept += int64(len(in.Data))
				} else {
					s.side += in.Ref.Size
					s.kept += blobs[in.Ref.ID].stored
				}
			}
			ours[p.Target.ID] = p
			sides[p.Target.ID] = s.side
		}
		add(p.Op, s)
		if p.Op == "preflate@1" || p.Op == "rankflate@1" {
			b := "  <4K"
			for _, c := range []struct {
				n int64
				s string
			}{{4 << 10, "  4K-64K"}, {64 << 10, "  64K-1M"}, {1 << 20, "  1M-64M"}, {64 << 20, "  >64M"}} {
				if p.Target.Size >= c.n {
					b = c.s
				}
			}
			add(p.Op+b, s)
		}
	}
	var ks []string
	for k := range sums {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	fmt.Println("op\tn\tstreams MB\tplain MB\tside MB\tstored side MB")
	for _, k := range ks {
		s := sums[k]
		fmt.Printf("%s\t%d\t%.1f\t%.1f\t%.3f\t%.3f\n", k, s.n, float64(s.size)/1e6, float64(s.plain)/1e6, float64(s.side)/1e6, float64(s.kept)/1e6)
	}
	w, err := os.Create(os.Args[2])
	check(err)
	defer w.Close()
	for _, p := range recipes { // what holds a stream
		for i, in := range p.Inputs {
			if in.Ref == nil {
				continue
			}
			if q := ours[in.Ref.ID]; q != nil && q.Op != "zlib@1" {
				fmt.Fprintf(w, "%v\t%s\t%d\t%d\t%d\t%v\t%s\t%v\t%d\t%d\n", q.Target.ID, q.Op, q.Target.Size, q.Inputs[0].Ref.Size, sides[q.Target.ID], q.Inputs[0].Ref.ID, p.Op, p.Target.ID, p.Target.Size, i)
			}
		}
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

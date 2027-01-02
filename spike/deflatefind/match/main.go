// match finds which of go-deflate's encoders write the start of each sampled stream.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	deflate "github.com/W-Floyd/go-deflate"
	"github.com/W-Floyd/go-deflate/inflate"

	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
)

type job struct {
	f    []string
	head []byte
}

type hit struct {
	e    deflate.Encoder
	same int
}

func common(a, b []byte) int {
	n := min(len(a), len(b))
	for i := range n {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

func main() {
	list, err := os.ReadFile(os.Args[1])
	check(err)
	h, err := os.Open(os.Args[2])
	check(err)
	r := bufio.NewReaderSize(h, 1<<20)
	jobs := make(chan job)
	var mu sync.Mutex
	done, t0 := 0, time.Now()
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			for j := range jobs {
				s := match(j)
				mu.Lock()
				done++
				fmt.Println(s)
				fmt.Fprintf(os.Stderr, "%s %d %s\n", time.Since(t0).Round(time.Second), done, j.f[0])
				mu.Unlock()
			}
		})
	}
	for l := range strings.Lines(string(list)) {
		var n [4]byte
		_, err := io.ReadFull(r, n[:])
		check(err)
		b := make([]byte, binary.LittleEndian.Uint32(n[:]))
		_, err = io.ReadFull(r, b)
		check(err)
		jobs <- job{strings.Split(strings.TrimSuffix(l, "\n"), "\t"), b}
	}
	close(jobs)
	wg.Wait()
}

func match(j job) string {
	head, f := j.head, j.f
	if f[13] != "-" {
		var p zipcrypto.Params
		check(json.Unmarshal([]byte(f[13]), &p))
		k := zipcrypto.NewKeys([]byte(p.Password))
		k.Decrypt(head)
		if want, _ := hex.DecodeString(p.Header); !bytes.HasPrefix(head, want) {
			return strings.Join(f[:13], "\t") + "\tBAD decrypt"
		}
		head = head[zipcrypto.HeaderLen:]
	}
	size, _ := strconv.Atoi(f[7])
	plain, used, err := inflate.Decompress(nil, head, 24<<20)
	whole := err == nil && used == size
	if len(plain) == 0 {
		return strings.Join(f[:13], "\t") + "\tBAD " + fmt.Sprint(err)
	}
	all := deflate.Encoders()
	ctx := context.Background()
	var best []hit
	for _, n := range []int{128 << 10, 1 << 20, len(plain)} {
		n = min(n, len(plain))
		try := all
		if n == len(plain) && len(best) > 0 && best[0].same > 2000 {
			try = nil
			for _, b := range best {
				if b.same*2 >= best[0].same && len(try) < 24 {
					try = append(try, b.e)
				}
			}
		}
		best = best[:0]
		for _, e := range try {
			out, err := e.Compress(ctx, nil, plain[:n])
			check(err)
			best = append(best, hit{e, common(out, head)})
		}
		sort.SliceStable(best, func(a, b int) bool { return best[a].same > best[b].same })
		if n == len(plain) {
			break
		}
		if best[0].same > 2000 { // now over all of it
			try = nil
			for _, b := range best {
				if b.same*2 >= best[0].same && len(try) < 24 {
					try = append(try, b.e)
				}
			}
			best = best[:0]
			for _, e := range try {
				out, err := e.Compress(ctx, nil, plain)
				check(err)
				best = append(best, hit{e, common(out, head)})
			}
			sort.SliceStable(best, func(a, b int) bool { return best[a].same > best[b].same })
			break
		}
	}
	var names []string
	for _, b := range best {
		if b.same == best[0].same && len(names) < 4 {
			names = append(names, b.e.String())
		}
	}
	exact := whole && best[0].same == size
	return fmt.Sprintf("%s\t%d\t%d\t%d\t%v\t%v\t%s", strings.Join(f[:13], "\t"), len(head), len(plain), best[0].same, whole, exact, strings.Join(names, " | "))
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

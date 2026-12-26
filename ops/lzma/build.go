package lzma

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/W-Floyd/go-lzma/lzma"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// DefaultMemory is SetMemory's default.
const DefaultMemory = 8 << 30

var memory, held atomic.Int64

func init() { memory.Store(DefaultMemory) }

// SetMemory bounds what the encoders past each build's first hold, by estimate, across the
// process: 11 dictionaries each, and what they wrote ahead of its turn. No build waits for it,
// which could be on a build of its own input: short of memory, it runs fewer at once.
func SetMemory(n int64) { memory.Store(n) }

func reserve(n int64) bool {
	if held.Add(n) <= memory.Load() {
		return true
	}
	held.Add(-n)
	return false
}

func (Op) Build(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size int64, w io.Writer) error {
	return Op{}.BuildRange(ctx, env, params, inputs, size, 0, size, w)
}

// stream is an lzma@1 build's output to be.
type stream struct {
	settings
	in     reassemble.Input
	plain  int64   // prefix and input
	size   int64   // header not included
	points []point // the first at 0
}

func (s *stream) end(i int) int64 {
	if i+1 < len(s.points) {
		return s.points[i+1].stream
	}
	return s.size
}

// BuildRange compresses the stretches that own [off, off+n), at once as far as cores and
// SetMemory allow. With a Cache, those compressed whole are kept.
func (Op) BuildRange(ctx context.Context, env reassemble.Env, params json.RawMessage, inputs []reassemble.Input, size, off, n int64, w io.Writer) error {
	set, err := parse(params)
	if err != nil {
		return err
	}
	s := &stream{settings: set, in: inputs[0], plain: int64(len(set.prefix)) + inputs[0].Size(), size: size - int64(len(set.header)), points: []point{{}}}
	cache, _ := reassemble.CacheOf(env)
	if len(inputs) == 2 {
		if s.points, err = s.index(cache, inputs[1]); err != nil {
			return err
		}
	}
	if head := int64(len(s.header)); off < head && n > 0 {
		k := min(n, head-off)
		if _, err := w.Write(s.header[off : off+k]); err != nil {
			return err
		}
		off, n = off+k, n-k
	}
	off -= int64(len(s.header))
	if n <= 0 {
		return nil
	}
	owner := func(b int64) int {
		return sort.Search(len(s.points), func(i int) bool { return s.points[i].stream > b }) - 1
	}
	from, to := owner(off), owner(off+n-1)+1
	return s.build(ctx, cache, from, to, off, n, w)
}

func stretchKey(i int) string { return "stretch/" + strconv.Itoa(i) }

// stretch is one being compressed: its bytes wait in buf for those before it.
type stretch struct {
	buf  []byte
	kept []byte // all of it, for the cache
	done bool
	err  error
	held int64
}

// coder is what compressing a stretch allocates, for the next to reuse: a new one each time
// would be garbage of gigabytes.
type coder struct {
	enc    *lzma.XZEncoder
	window []byte
}

// build writes [off, off+n) of the stream, which stretches from to to-1 own.
func (s *stream) build(ctx context.Context, cache reassemble.Cache, from, to int, off, n int64, w io.Writer) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	running := map[int]*stretch{} // by index, from the one being written on
	defer func() {
		cancel()
		wg.Wait()
		for _, st := range running {
			held.Add(-st.held)
		}
	}()
	var idle []*coder // of stretches done, for those to come
	next := from
	cores := runtime.GOMAXPROCS(0)
	start := func() { // with mu held
		for ; next < to && len(running) < cores; next++ {
			i, st := next, &stretch{}
			if cache != nil {
				if v, ok := cache.Get(stretchKey(i)); ok {
					st.buf, st.done = v.([]byte), true
					running[i] = st
					continue
				}
			}
			if len(running) > 0 {
				cost := s.enc.Memory() + s.end(i) - s.points[i].stream
				if !reserve(cost) {
					idle = nil
					return
				}
				st.held = cost
			}
			running[i] = st
			c := &coder{}
			if k := len(idle) - 1; k >= 0 {
				c, idle = idle[k], idle[:k]
			}
			wg.Go(func() {
				err := s.compress(ctx, c, i, func(b []byte) error {
					mu.Lock()
					defer mu.Unlock()
					st.buf = append(st.buf, b...)
					if cache != nil {
						st.kept = append(st.kept, b...)
					}
					cond.Broadcast()
					return nil
				})
				mu.Lock()
				defer mu.Unlock()
				st.done, st.err = true, err
				if next < to {
					idle = append(idle, c)
				}
				if err == nil && cache != nil {
					cache.Put(stretchKey(i), st.kept, int64(len(st.kept)))
				}
				st.kept = nil
				cond.Broadcast()
			})
		}
	}
	for i := from; i < to; i++ {
		at := s.points[i].stream
		for done := false; !done; {
			mu.Lock()
			start()
			st := running[i]
			for len(st.buf) == 0 && !st.done {
				cond.Wait()
			}
			b, err := st.buf, st.err
			st.buf, done = nil, st.done
			if done {
				held.Add(-st.held)
				delete(running, i)
			}
			mu.Unlock()
			if err != nil {
				return err
			}
			lo, hi := max(off, at), min(off+n, at+int64(len(b)))
			if lo < hi {
				if _, err := w.Write(b[lo-at : hi-at]); err != nil {
					return err
				}
			}
			if at += int64(len(b)); cache == nil && at >= off+n && (off > 0 || n < s.size) {
				return nil // the rest is not wanted, nor kept
			}
		}
	}
	return nil
}

var errEnough = errors.New("lzma: the stretch is whole")

type writerFunc func([]byte) error

func (f writerFunc) Write(b []byte) (int, error) {
	if err := f(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// compress gives emit stretch i.
func (s *stream) compress(ctx context.Context, c *coder, i int, emit func([]byte) error) error {
	pt, last := s.points[i], i+1 == len(s.points)
	hist := s.props.history(pt.plain)
	r := &plainReader{s: s, at: pt.plain - hist, until: s.plain}
	if !last {
		// The encoder reads some way ahead of what it writes, seldom past this.
		r.until = min(s.plain, s.points[i+1].plain+1<<20)
	}
	defer r.Close()
	left := s.end(i) - pt.stream
	if left == 0 && !last {
		return nil
	}
	give := writerFunc(func(b []byte) error {
		if int64(len(b)) > left {
			if last {
				return fmt.Errorf("compresses past %d bytes", s.size+int64(len(s.header)))
			}
			b = b[:left]
		}
		if left -= int64(len(b)); len(b) > 0 {
			if err := emit(b); err != nil {
				return err
			}
		}
		if left == 0 && !last {
			return errEnough
		}
		return nil
	})
	if c.enc == nil {
		var err error
		if c.enc, err = s.enc.NewEncoder(give); err != nil {
			return err
		}
	} else if i == 0 {
		c.enc.Reset(give)
	}
	if i > 0 {
		if int64(cap(c.window)) < hist {
			c.window = make([]byte, hist)
		}
		window := c.window[:hist]
		if _, err := io.ReadFull(r, window); err != nil {
			return err
		}
		if err := c.enc.Resume(give, pt.plain, pt.state, window); err != nil {
			return err
		}
	}
	buf, free := reassemble.Buffer(256 << 10) // a tenth of a second's work, between looks at ctx
	defer free()
	for done := false; !done; {
		if err := ctx.Err(); err != nil {
			return err
		}
		k, err := io.ReadFull(r, buf)
		if done = err == io.EOF || err == io.ErrUnexpectedEOF; err != nil && !done {
			return err
		}
		if _, err = c.enc.Write(buf[:k]); err == nil && done {
			err = c.enc.Close()
		}
		if err == errEnough {
			return nil
		} else if err != nil {
			return err
		}
	}
	if left != 0 {
		return fmt.Errorf("compresses to %d bytes short of %d", left, s.end(i)+int64(len(s.header)))
	}
	return nil
}

// plainReader reads the plain text, prefix and input, from at to its end: to until first, so
// that an input built on demand is not built far past it.
type plainReader struct {
	s         *stream
	at, until int64
	r         io.ReadCloser
	end       int64 // where r's end is
}

func (p *plainReader) Read(b []byte) (int, error) {
	for {
		if p.r == nil {
			if p.at >= p.s.plain {
				return 0, io.EOF
			}
			if p.at >= p.until {
				p.until = min(p.s.plain, p.at+4<<20)
			}
			if prefix := p.s.prefix; p.at < int64(len(prefix)) {
				p.r, p.end = io.NopCloser(bytes.NewReader(prefix[p.at:])), int64(len(prefix))
			} else {
				var err error
				p.end = p.until
				if p.r, err = p.s.in.OpenRange(p.at-int64(len(prefix)), p.until-p.at); err != nil {
					p.r = nil
					return 0, err
				}
			}
		}
		n, err := p.r.Read(b)
		p.at += int64(n)
		if err == io.EOF {
			if cerr := p.Close(); cerr != nil {
				return n, cerr
			}
			if err = nil; p.at != p.end {
				// Wrapped, or io.ReadFull's caller would take it for the end.
				return n, fmt.Errorf("the plain text ends at %d: %w", p.at, io.ErrUnexpectedEOF)
			}
		}
		if n > 0 || err != nil {
			return n, err
		}
	}
}

func (p *plainReader) Close() error {
	if p.r == nil {
		return nil
	}
	r := p.r
	p.r = nil
	return r.Close()
}

// index is the points of the index input, kept in cache.
func (s *stream) index(cache reassemble.Cache, in reassemble.Input) ([]point, error) {
	if cache != nil {
		if v, ok := cache.Get("index"); ok {
			return v.([]point), nil
		}
	}
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b := make([]byte, in.Size())
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("reading the index: %w", err)
	}
	points, err := parseIndex(b, s.enc.StateLen(), s.plain, s.size)
	if err == nil && cache != nil {
		cache.Put("index", points, int64(len(b)))
	}
	return points, err
}

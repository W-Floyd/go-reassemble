package farm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	hdp "github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
	"github.com/W-Floyd/go-reassemble/spike/wasm/hdiff"
)

// banFor is how long an address is refused once a lender there was thrown out.
const banFor = 10 * time.Minute

// lender is a stream of offers. What is not of its channels is under Farm.mu.
type lender struct {
	addr     string
	all      int // slots
	slots    int // free
	late     int // jobs, since it last answered
	taken    int // patches
	auditing bool
	lines    []string // to send
	more     chan struct{}
	gone     chan struct{}
	once     sync.Once
}

func (l *lender) say(line string) {
	l.lines = append(l.lines, line)
	select {
	case l.more <- struct{}{}:
	default:
	}
}

func (l *lender) leave() { l.once.Do(func() { close(l.gone) }) }

// throwOut ends l's stream, saying why, and refuses its address for a while.
func (f *Farm) throwOut(l *lender, why string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	for a, until := range f.banned {
		if now.After(until) {
			delete(f.banned, a)
		}
	}
	if f.lenders[l] {
		delete(f.lenders, l)
		f.stats.Thrown++
	}
	f.banned[l.addr] = now.Add(banFor)
	l.lines = []string{"!" + why}
	l.leave()
}

// right is whether patch makes target of base. It is read in Go: whoever sent it may mean harm.
func right(base, target, patch []byte) bool {
	same := &matcher{want: target}
	err := hdiff.Patch(context.Background(), bytes.NewReader(base), int64(len(base)), bufio.NewReader(bytes.NewReader(patch)), int64(len(target)), same,
		hdiff.Limits{Step: hdp.StepMem, Window: 1 << hdp.DictBits, Strict: true})
	return err == nil && len(same.want) == 0
}

// matcher takes only what it wants.
type matcher struct{ want []byte }

func (m *matcher) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(m.want, p) {
		return 0, errors.New("farm: the patch makes something else")
	}
	m.want = m.want[len(p):]
	return len(p), nil
}

// WebPath is where Web is to be served.
const WebPath = "/api/workers/"

// Web is the lenders' side. It asks for no password, and gives who asks parts of what is stored.
func (f *Farm) Web() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+WebPath+"{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(f.Stats())
	})
	for _, name := range []string{"lend.js", "hdiff.js", "hdiff.wasm"} {
		mux.HandleFunc("GET "+WebPath+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(f.dir, name))
		})
	}
	mux.HandleFunc("GET "+WebPath+"offers", f.offers)
	// A job's id is known to its lender alone.
	mux.HandleFunc("GET "+WebPath+"job/{id}", func(w http.ResponseWriter, r *http.Request) {
		j := f.job(r)
		if j == nil {
			http.Error(w, "no such job", http.StatusGone)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(j.sent())
	})
	mux.HandleFunc("POST "+WebPath+"job/{id}", func(w http.ResponseWriter, r *http.Request) {
		j := f.job(r)
		if j == nil {
			http.Error(w, "no such job", http.StatusGone)
			return
		}
		var patch []byte
		if r.Header.Get("X-Failed") == "" {
			var err error
			// A patch may be larger than its target, if by little.
			if patch, err = io.ReadAll(http.MaxBytesReader(w, r.Body, int64(len(j.target))+1<<20)); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		select {
		case j.answer <- patch:
		default: // answered already
		}
	})
	return mux
}

func (f *Farm) job(r *http.Request) *job {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.jobs[r.PathValue("id")]
}

// addressOf is who r is from, as far as limits go: an IPv6 network of 64 bits is one.
func addressOf(r *http.Request) string {
	a, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := a.Addr().Unmap()
	if ip.Is6() {
		if p, err := ip.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// admit makes r's sender a lender of up to n slots, as many as its address may still have.
func (f *Farm) admit(r *http.Request, n int) (*lender, int, string) {
	l := &lender{addr: addressOf(r), more: make(chan struct{}, 1), gone: make(chan struct{})}
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Now().Before(f.banned[l.addr]) {
		return nil, http.StatusForbidden, "this address was refused for a while, for what it sent or was late with"
	}
	left := maxSlots
	for o := range f.lenders {
		if o.addr == l.addr {
			left -= o.all
		}
	}
	if left <= 0 {
		return nil, http.StatusTooManyRequests, "this address lends as much as one may"
	}
	l.all = min(n, left)
	l.slots = l.all
	f.lenders[l] = true
	f.changed.Broadcast()
	return l, 0, ""
}

// offers streams, a line each, the ids of jobs for a lender, "-" and the id of one no longer wanted, and
// "!" and why if it is thrown out. Once the stream ends, what it had not answered is made here.
func (f *Farm) offers(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("slots"))
	if err != nil || n < 1 {
		http.Error(w, "slots: want 1 or more", http.StatusBadRequest)
		return
	}
	l, code, why := f.admit(r, n)
	if l == nil {
		http.Error(w, why, code)
		return
	}
	defer func() {
		f.mu.Lock()
		delete(f.lenders, l)
		f.mu.Unlock()
		l.leave()
	}()
	out := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/plain")
	send := func() bool {
		f.mu.Lock()
		lines := l.lines
		l.lines = nil
		f.mu.Unlock()
		out.SetWriteDeadline(time.Now().Add(10 * time.Second)) // one that reads nothing is gone
		for _, s := range append(lines, "") {
			if _, err := io.WriteString(w, s+"\n"); err != nil {
				return false
			}
		}
		return out.Flush() == nil
	}
	beat := time.NewTicker(10 * time.Second) // finds a lender that left without a word
	defer beat.Stop()
	for send() {
		select {
		case <-l.more:
		case <-beat.C:
		case <-l.gone:
			send()
			return
		case <-r.Context().Done():
			return
		}
	}
}

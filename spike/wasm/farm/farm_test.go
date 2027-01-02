package farm

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	hdp "github.com/W-Floyd/go-reassemble/internal/hdiffpatch"
)

func noise(seed uint64, n int) []byte {
	r, b := rand.New(rand.NewPCG(seed, 2)), make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func diffOf(b, t []byte) []byte { p, _ := hdp.Diff(b, t, 1); return p }

// lent is one lender of f's, over HTTP.
type lent struct {
	url    string
	offers io.ReadCloser
	lines  *bufio.Scanner
}

func join(t *testing.T, f *Farm, slots string) *lent {
	t.Helper()
	srv := httptest.NewServer(f.Web())
	t.Cleanup(srv.Close)
	was := f.Stats().Lenders
	res, err := http.Get(srv.URL + WebPath + "offers?slots=" + slots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	if res.StatusCode != 200 || f.Stats().Lenders != was+1 {
		t.Fatalf("%s, %d lenders", res.Status, f.Stats().Lenders)
	}
	return &lent{srv.URL + WebPath + "job/", res.Body, bufio.NewScanner(res.Body)}
}

// next is the next line that says anything, or "" at the end.
func (l *lent) next() string {
	for l.lines.Scan() {
		if l.lines.Text() != "" {
			return l.lines.Text()
		}
	}
	return ""
}

func (l *lent) get(t *testing.T, id string) (base, target []byte) {
	res, err := http.Get(l.url + id)
	if err != nil {
		t.Error(err)
		return nil, nil
	}
	defer res.Body.Close()
	job, _ := io.ReadAll(res.Body)
	d, _ := zstd.NewReader(nil)
	both, err := d.DecodeAll(job[8:], nil)
	if err != nil {
		t.Error(err)
	}
	n := binary.LittleEndian.Uint32(job)
	return both[:n], both[n:]
}

func (l *lent) post(id string, patch []byte, failed bool) int {
	req, _ := http.NewRequest("POST", l.url+id, bytes.NewReader(patch))
	if failed {
		req.Header.Set("X-Failed", "1")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

func makes(t *testing.T, base, target, patch []byte) {
	t.Helper()
	var got bytes.Buffer
	if _, err := hdp.Patch(bytes.NewReader(base), int64(len(base)), bytes.NewReader(patch), int64(len(patch)), int64(len(target)), &got); err != nil || !bytes.Equal(got.Bytes(), target) {
		t.Errorf("the patch does not make the target: %v", err)
	}
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in 10 s: %s", what)
		}
	}
}

func (f *Farm) see(ok func() bool) func() bool {
	return func() bool { f.mu.Lock(); defer f.mu.Unlock(); return ok() }
}

func setLateBy(t *testing.T, d time.Duration) {
	was := lateBy
	t.Cleanup(func() { lateBy = was })
	lateBy = d
}

// TestLenders: whatever a lender does while the one core here is taken, the patch makes the target, and it
// is the next thing made here if the lender's is no use.
func TestLenders(t *testing.T) {
	base := noise(1, 300<<10)
	target := bytes.Clone(base)
	copy(target[100<<10:], "changed")
	for _, c := range []struct {
		name            string
		answer          func(base, target []byte) []byte // nil: none
		failed          bool                             // says it failed
		leaves          bool
		lent, bad, late int
		thrown          string // why
	}{
		{name: "right", answer: diffOf, lent: 1},
		{name: "a patch of another target", answer: func(b, t []byte) []byte { t = bytes.Clone(t); t[5]++; return diffOf(b, t) }, bad: 1, thrown: "!it sent a wrong delta"},
		{name: "a patch of a shorter target", answer: func(b, t []byte) []byte { return diffOf(b, t[:len(t)-1]) }, bad: 1, thrown: "!it sent a wrong delta"},
		{name: "a patch of another base's size", answer: func(b, t []byte) []byte { return diffOf(b[:1000], t) }, bad: 1, thrown: "!it sent a wrong delta"},
		{name: "a patch cut short", answer: func(b, t []byte) []byte { p := diffOf(b, t); return p[:len(p)-3] }, bad: 1, thrown: "!it sent a wrong delta"},
		{name: "a patch and more", answer: func(b, t []byte) []byte { return append(diffOf(b, t), "more"...) }, bad: 1, thrown: "!it sent a wrong delta"},
		{name: "nothing", answer: func(_, _ []byte) []byte { return []byte{} }, bad: 1, thrown: "!it sent a wrong delta"},
		{name: "no patch", answer: func(_, _ []byte) []byte { return bytes.Repeat([]byte("HDIFFSF20&zstd\x00"), 9) }, bad: 1, thrown: "!it sent a wrong delta"},
		{name: "a large right patch", answer: func(b, t []byte) []byte { return diffOf(noise(9, len(b)), t) }, lent: 1, thrown: "!its deltas are larger than need be"},
		{name: "failure", failed: true, bad: 1},
		{name: "silence", late: 1},
		{name: "leaving", leaves: true, bad: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			setLateBy(t, time.Hour)
			if c.late > 0 {
				setLateBy(t, 50*time.Millisecond)
			}
			f := New(t.TempDir(), 1)
			l := join(t, f, "1")
			if f.slot(false) != nil {
				t.Fatal("no core here")
			}
			patched := make(chan []byte, 1)
			go func() {
				p, _, err := f.DiffThreads(base, target, 1)
				if err != nil {
					t.Error(err)
				}
				patched <- p
			}()
			id := l.next()
			switch {
			case c.leaves:
				l.offers.Close()
			case c.failed:
				l.post(id, nil, true)
			case c.answer != nil:
				l.post(id, c.answer(l.get(t, id)), false)
			}
			free := func() { f.mu.Lock(); f.local++; f.changed.Broadcast(); f.mu.Unlock() }
			if c.lent == 0 {
				until(t, "it is to be made here next", f.see(func() bool { return f.urgent == 1 }))
				select {
				case <-patched:
					t.Error("made with no core free")
				default:
				}
				free()
			}
			makes(t, base, target, <-patched)
			if c.lent == 1 {
				free() // for the audit
			}
			s := f.Stats()
			if s.Lent != c.lent || s.Failed != c.bad || s.Late != c.late || s.Taken != c.late || s.Local != 0 {
				t.Errorf("%+v", s)
			}
			if c.late > 0 {
				if got := l.next(); got != "-"+id {
					t.Errorf("told %q, not that it is no longer wanted", got)
				}
				if code := l.post(id, diffOf(base, target), false); code != http.StatusGone {
					t.Errorf("an answer after: %d", code)
				}
			}
			if c.thrown != "" {
				if got := l.next(); got != c.thrown {
					t.Errorf("told %q, want %q", got, c.thrown)
				}
				res, err := http.Get(strings.TrimSuffix(l.url, "job/") + "offers?slots=1")
				if err != nil {
					t.Fatal(err)
				}
				if res.Body.Close(); res.StatusCode != http.StatusForbidden {
					t.Errorf("coming back: %s", res.Status)
				}
			} else if !c.leaves {
				until(t, "its slot is free", f.see(func() bool {
					for l := range f.lenders {
						return l.slots == 1
					}
					return false
				}))
			}
			until(t, "all is at rest", f.see(func() bool {
				return f.local == 1 && f.races == 0 && f.urgent == 0 && f.waiting == 0 && len(f.jobs) == 0
			}))
		})
	}
}

// TestNeverWaits: lenders that never answer hold nothing up once a core here is idle, and none are late.
func TestNeverWaits(t *testing.T) {
	setLateBy(t, time.Hour)
	f := New(t.TempDir(), 2)
	join(t, f, "64")
	base, target := noise(1, 100<<10), noise(1, 110<<10)
	const n = 40
	done := make(chan bool)
	for range n {
		go func() {
			p, _, err := f.DiffThreads(base, target, 1)
			if err != nil {
				t.Error(err)
			}
			makes(t, base, target, p)
			done <- true
		}()
	}
	for i := range n {
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("waiting after %d of %d: %+v", i, n, f.Stats())
		}
	}
	if s := f.Stats(); s.Lent != 0 || s.Local+s.Taken != n || s.Taken == 0 || s.Late != 0 {
		t.Errorf("%+v", s)
	}
}

// TestRaceHoldsNothing: a diff racing a lender leaves its core to new work, which starts at once.
func TestRaceHoldsNothing(t *testing.T) {
	setLateBy(t, time.Hour)
	f := New(t.TempDir(), 1)
	join(t, f, "1")
	racing, end := make(chan bool), make(chan bool)
	if f.slot(false) != nil {
		t.Fatal("no core here")
	}
	finished := make(chan bool)
	go func() {
		f.diff([]byte("base"), []byte("target"), func(_, _ []byte) ([]byte, any, error) { close(racing); <-end; return nil, nil, nil })
		close(finished)
	}()
	until(t, "it is lent", f.see(func() bool { return len(f.jobs) == 1 }))
	f.mu.Lock()
	f.local++
	f.changed.Broadcast()
	f.mu.Unlock()
	<-racing
	new := make(chan bool)
	go func() {
		f.diff(make([]byte, maxJob), []byte("x"), func(_, _ []byte) ([]byte, any, error) { return nil, nil, nil })
		close(new)
	}()
	select {
	case <-new:
	case <-time.After(5 * time.Second):
		t.Error("new work waits for a race")
	}
	close(end)
	<-finished
}

// TestLimits: an address has so many slots, over all its streams, and one always late gets no more.
func TestLimits(t *testing.T) {
	setLateBy(t, 20*time.Millisecond)
	f := New(t.TempDir(), 1)
	a := join(t, f, "50")
	join(t, f, "5000")
	if s := f.Stats(); s.Slots != maxSlots {
		t.Errorf("%d slots, want %d", s.Slots, maxSlots)
	}
	res, err := http.Get(strings.TrimSuffix(a.url, "job/") + "offers?slots=1")
	if err != nil {
		t.Fatal(err)
	}
	if res.Body.Close(); res.StatusCode != http.StatusTooManyRequests {
		t.Errorf("one more: %s", res.Status)
	}

	f = New(t.TempDir(), 1)
	l := join(t, f, "10")
	f.slot(false)
	for range maxLate {
		go f.DiffThreads([]byte("base"), []byte("target"), 1)
	}
	until(t, "it is thrown out", func() bool { return f.Stats().Thrown == 1 })
	f.mu.Lock()
	f.local++
	f.changed.Broadcast()
	f.mu.Unlock()
	for got := ""; got != "!it is too slow"; {
		if got = l.next(); got == "" {
			t.Fatal("not told why")
		}
	}
	for addr, want := range map[string]string{"10.0.0.1:5": "10.0.0.1", "[::ffff:10.0.0.1]:5": "10.0.0.1", "[2001:db8::1]:5": "2001:db8::/64", "[2001:db8::2:1]:6": "2001:db8::/64"} {
		if got := addressOf(&http.Request{RemoteAddr: addr}); got != want {
			t.Errorf("%s is %s, want %s", addr, got, want)
		}
	}
}

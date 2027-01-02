//go:build linux || darwin

package mount

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	cryptoaes "crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/aes"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

func TestWeb(t *testing.T) {
	store, dir := newStore(t), t.TempDir()
	var mu sync.Mutex
	base, readBase := "", ""
	st, stop := mounted(t, store, dir, Options{Prefix: "in", Settle: time.Hour, HTTP: "127.0.0.1:0", HTTPReadOnly: "127.0.0.1:0", Logf: func(format string, args ...any) {
		what, u, _ := strings.Cut(strings.TrimSuffix(fmt.Sprintf(format, args...), "/"), " at ")
		mu.Lock()
		defer mu.Unlock()
		switch what {
		case "admin page":
			base = u
		case "read-only page":
			readBase = u
		}
	}})
	mu.Lock()
	admin, read := base, readBase
	mu.Unlock()
	askAt := func(base, method, path, body string, header ...string) (int, string, http.Header) {
		t.Helper()
		r, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(header); i += 2 {
			if r.Header.Set(header[i], header[i+1]); header[i] == "Host" {
				r.Host = header[i+1]
			}
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, string(b), res.Header
	}
	ask := func(method, path, body string, header ...string) (int, string, http.Header) {
		t.Helper()
		return askAt(admin, method, path, body, header...)
	}
	post := func(path string, in request) {
		t.Helper()
		b, _ := json.Marshal(in)
		if code, body, _ := ask("POST", "/api/mount/"+path, string(b)); code != 200 {
			t.Fatalf("%s: %d %s", path, code, body)
		}
	}
	status := func() (s webStatus) {
		t.Helper()
		code, body, _ := ask("GET", "/api/mount", "")
		if err := json.Unmarshal([]byte(body), &s); code != 200 || err != nil {
			t.Fatalf("status: %d %s", code, body)
		}
		return s
	}
	p, name := filepath.Join(dir, "a.html"), "in/a.html"
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		// Close returns before the mount hears of it.
		for status().Files[0].State != "waiting" {
			time.Sleep(time.Millisecond)
		}
	}

	write("<script>1</script>")
	for _, tt := range []struct {
		base, path string
		code       int
		want       string
	}{
		{admin, "/api/refs", 200, `"dirs":["in"],"refs":[]}`},
		{admin, "/api/refs?prefix=in", 200, `"dirs":[],"refs":[],"pending":[{"name":"in/a.html","size":18,"state":"waiting"}]}`},
		{admin, "/api/pending?name=in/a.html", 200, "<script>1</script>"},
		{admin, "/api/pending?name=in", 404, "no such file\n"},
		{admin, "/api/pending?name=", 404, "no such file\n"},
		{admin, "/api/pending?name=in/../in/a.html", 404, "no such file\n"},
		{admin, "/api/pending?name=/in/a.html", 404, "no such file\n"},
		{admin, "/api/pending?name=../../store.db", 404, "no such file\n"},
		{read, "/api/refs?prefix=in", 200, `"dirs":[],"refs":[]}`},
		{read, "/api/refs", 200, `"dirs":[],"refs":[]}`},
		{read, "/api/pending?name=in/a.html", 404, "404 page not found\n"},
	} {
		code, body, h := askAt(tt.base, "GET", tt.path, "")
		if code != tt.code || !strings.HasSuffix(strings.TrimSuffix(body, "\n"), strings.TrimSuffix(tt.want, "\n")) {
			t.Errorf("%s: %d %s", tt.path, code, body)
		}
		if got := h.Get("Content-Disposition"); tt.want == "<script>1</script>" && (got != "attachment; filename*=UTF-8''a.html" || h.Get("Content-Type") != "application/octet-stream") {
			t.Errorf("%s: shown, not saved: %q", tt.path, h)
		}
	}
	post("pause", request{})
	post("store", request{Name: name})
	time.Sleep(50 * time.Millisecond)
	if s := status(); !s.Paused || s.Waiting != 1 {
		t.Errorf("paused: %+v", s)
	}
	post("resume", request{})
	settled(t, store)
	one, err := st.Ref(name)
	if err != nil {
		t.Fatal(err)
	}
	if code, body, _ := ask("GET", "/api/pending?name="+name, ""); code != 200 || body != "<script>1</script>" {
		t.Errorf("stored since it was listed: %d %s", code, body)
	}

	// What must be turned away, though it names a real file.
	restore := fmt.Sprintf(`{"name":%q,"id":%q}`, name, one)
	for _, tt := range []struct {
		what   string
		method string
		path   string
		body   string
		header []string
		code   int
	}{
		{"another site's page", "POST", "/api/mount/pause", "{}", []string{"Origin", "http://evil.example"}, 403},
		{"another site's page, by the browser's word", "POST", "/api/mount/pause", "{}", []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{"a sandboxed page", "POST", "/api/mount/pause", "{}", []string{"Origin", "null"}, 403},
		{"a site whose name was pointed here", "POST", "/api/mount/pause", "{}", []string{"Host", "evil.example", "Origin", "http://evil.example"}, 403},
		{"the same, reading", "GET", "/api/refs", "", []string{"Host", "evil.example:8080"}, 403},
		{"a name that starts as an address", "GET", "/", "", []string{"Host", "127.0.0.1.evil.example"}, 403},
		{"an action by GET", "GET", "/api/mount/pause", "", nil, 404},
		{"a version the file never had", "POST", "/api/mount/restore", fmt.Sprintf(`{"name":%q,"id":%q}`, name, reassemble.Hash{1}), nil, 404},
		{"a file that is what it would be restored to", "POST", "/api/mount/restore", restore, nil, 404},
		{"a purge of what is yet to be deleted", "POST", "/api/mount/purge", `{"older":-1}`, nil, 409},
		{"a gc of what is yet to be deleted", "POST", "/api/mount/gc", `{"older":-1}`, nil, 409},
		{"a purge of no age", "POST", "/api/mount/purge", `{"older":"0"}`, nil, 400},
		{"a purge past any age", "POST", "/api/mount/purge", `{"older":1e300}`, nil, 409},
		{"another name for a version", "POST", "/api/mount/restore", strings.Replace(restore, "in/", "out/", 1), nil, 404},
	} {
		if code, body, _ := ask(tt.method, tt.path, tt.body, tt.header...); code != tt.code {
			t.Errorf("%s: %d %.80s, want %d", tt.what, code, body, tt.code)
		}
	}
	if status().Paused {
		t.Error("paused by one of them")
	}
	for _, h := range []string{"localhost:1", "127.0.0.1", "[::1]:8080"} {
		if code, _, _ := ask("GET", "/browse", "", "Host", h); code != 200 {
			t.Errorf("host %s: %d", h, code)
		}
	}
	// The docs refuse to be framed, as this page is.
	if _, body, _ := ask("GET", "/browse", ""); !strings.Contains(body, `href="/docs" target="_blank"`) {
		t.Error("the link to the API's docs opens in the frame")
	}
	if code, body, h := ask("GET", "/api/objects/"+one.String()+"/content?name=a.html", ""); code != 200 || body != "<script>1</script>" || !strings.Contains(h.Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("a stored page: %d %q, %v", code, body, h)
	}

	// The read-only page: the store and its totals, and no way to anything else.
	restore = fmt.Sprintf(`{"name":%q,"id":%q}`, name, one)
	for _, tt := range []struct {
		method, path, body string
		code               int
	}{
		{"GET", "/", "", 200},
		{"GET", "/browse", "", 200},
		{"GET", "/api/refs", "", 200},
		{"GET", "/api/stats", "", 200},
		{"GET", "/api/objects/" + one.String() + "/content", "", 200},
		{"GET", "/api/mount", "", 404},
		{"GET", "/api/mount/history", "", 404},
		{"GET", "/api/mount/chunks", "", 404},
		{"POST", "/api/mount/pause", "{}", 405},
		{"POST", "/api/mount/pack", "{}", 405},
		{"POST", "/api/mount/rescan", "{}", 405},
		{"POST", "/api/mount/gc", "{}", 405},
		{"POST", "/api/mount/sweep", "{}", 405},
		{"POST", "/api/mount/purge", "{}", 405},
		{"POST", "/api/mount/restore", restore, 405},
		{"POST", "/api/refs", "{}", 405},
		{"DELETE", "/api/objects/" + one.String(), "", 405},
	} {
		if code, body, _ := askAt(read, tt.method, tt.path, tt.body); code != tt.code {
			t.Errorf("read-only: %s %s: %d %.80s, want %d", tt.method, tt.path, code, body, tt.code)
		}
	}
	if code, _, _ := askAt(read, "GET", "/api/refs", "", "Host", "evil.example"); code != 403 {
		t.Errorf("read-only, a site whose name was pointed here: %d", code)
	}
	if _, body, _ := askAt(read, "GET", "/", ""); !strings.Contains(body, `<html lang="en" data-page="readonly">`) {
		t.Error("read-only: the admin page")
	}
	_, body, _ := askAt(read, "GET", "/api/stats", "")
	if want := `{"files":1,"fileBytes":18,`; !strings.HasPrefix(body, want) {
		t.Errorf("stats %s, want %s…", body, want)
	}

	// Replaced, deleted, collected; then each version brought back.
	write("two")
	post("store", request{Name: name})
	settled(t, store)
	// Not once the walk of the recipes is due again.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		_, body, _ := ask("GET", "/api/stats", "")
		if want := `{"files":1,"fileBytes":3,`; strings.HasPrefix(body, want) {
			break
		} else if time.Now().After(end) {
			t.Fatalf("stats %s, want %s…", body, want)
		}
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := st.TrashBlob(one, reassemble.ReasonGC); err != nil {
		t.Fatal(err)
	}
	var h []change
	_, body, _ = ask("GET", "/api/mount/history", "")
	if err := json.Unmarshal([]byte(body), &h); err != nil || len(h) != 2 || h[0].Now != "" {
		t.Fatalf("history: %s", body)
	}
	for i, want := range []string{"two", "<script>1</script>"} {
		post("restore", request{Name: name, ID: h[i].ID})
		time.Sleep(1100 * time.Millisecond) // the kernel's word for what is there
		if got, err := os.ReadFile(p); err != nil || string(got) != want {
			t.Errorf("restored: %q, want %q: %v", got, want, err)
		}
	}
	post("pack", request{})
	for end := time.Now().Add(20 * time.Second); status().Unpacked; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("asked to pack, did not")
		}
	}
	stop()
}

func TestWebTasks(t *testing.T) {
	op := func(name string, done, total int64) reassemble.OpStatus {
		return reassemble.OpStatus{Op: "pack", Object: name, Unit: "bytes", Done: done, Total: total}
	}
	many := []reassemble.OpStatus{op("not begun", 0, 5), op("nor this", 0, 6)}
	for i := range 10 {
		many = append(many, op(fmt.Sprint(i), 1, 100))
	}
	stepped := op("only its step", 0, 7)
	stepped.Step = &reassemble.Step{Kind: "diff", Name: "base", Unit: "bytes"}
	joining := func(total int64, parts ...reassemble.OpStatus) []reassemble.OpStatus {
		for i := range parts {
			parts[i].Op = "object"
		}
		return []reassemble.OpStatus{{Op: "joining", Unit: "bytes", Done: 1, Total: total, Parts: parts}}
	}
	aliases := func(done int64) []reassemble.OpStatus {
		o := op("beside", done, 5)
		o.Op = "aliases"
		return []reassemble.OpStatus{o}
	}
	for _, tt := range []struct {
		name       string
		ops        []reassemble.OpStatus
		want       string
		more, idle webRest
	}{
		{"none", nil, "", webRest{}, webRest{}},
		{"aliases waiting", aliases(0), "", webRest{}, webRest{}},
		{"aliases at it", aliases(4), "beside", webRest{}, webRest{}},
		{"aliases caught up", aliases(5), "", webRest{}, webRest{}},
		{"more than are listed", many, "0 1 2 3 4 5 6 7", webRest{2, 200}, webRest{2, 11}},
		{"no progress but its step's", []reassemble.OpStatus{stepped}, "only its step", webRest{}, webRest{}},
		{"counted, not bytes", []reassemble.OpStatus{{Op: "plan", Object: "recipes", Unit: "recipes", Total: 9}}, "", webRest{}, webRest{1, 0}},
		{"a pass over one object", joining(9, op("super.img", 1, 9)), "joining super.img", webRest{}, webRest{}},
		{"a pass's last object", joining(20, op("super.img", 1, 9)), "joining ", webRest{}, webRest{}},
		{"two of a pass's", joining(9, op("a", 1, 9), op("empty", 1, 0)), "joining ", webRest{}, webRest{}},
		{"aliases waiting on their ingest", []reassemble.OpStatus{{Op: "aliases", Object: "x", Unit: "bytes"}}, "", webRest{}, webRest{}},
	} {
		// Beside the walk for the totals, which is not one of them.
		beside, counting := splitCounting(append([]reassemble.OpStatus{{Op: "stats", Object: "store", Unit: "recipes", Done: 3, Total: 4}}, tt.ops...))
		if counting == nil || counting.Done != 3 || counting.Total != 4 {
			t.Errorf("%s: the walk for the totals: %+v", tt.name, counting)
		}
		// As the parts of a pass, too.
		ts, more, idle := webTasks(beside, true)
		pass, _, _ := webTasks([]reassemble.OpStatus{{Op: "packing", Unit: "bytes", Done: 1, Total: 2, BlobsDone: 3, Blobs: 40, Parts: tt.ops}}, true)
		if pass[0].BlobsDone != 3 || pass[0].Blobs != 40 {
			t.Errorf("%s: %d of %d blobs, want 3 of 40", tt.name, pass[0].BlobsDone, pass[0].Blobs)
		}
		for _, got := range []webTask{{Parts: ts, More: more, Idle: idle}, pass[0]} {
			var names []string
			for _, p := range got.Parts {
				if p.Op == "joining" {
					p.Object = "joining " + p.Object
				}
				names = append(names, p.Object)
			}
			if s := strings.Join(names, " "); s != tt.want || got.More != tt.more || got.Idle != tt.idle {
				t.Errorf("%s: %q, more %v, idle %v, want %q, %v, %v", tt.name, s, got.More, got.Idle, tt.want, tt.more, tt.idle)
			}
		}
	}
	// Between two steps a task has nothing to show: a top one is listed all the same, once it is no new one.
	for _, tt := range []struct {
		elapsed time.Duration
		top     bool
		listed  int
	}{{2 * time.Second, true, 0}, {3 * time.Second, true, 1}, {time.Hour, false, 0}} {
		o := op("super.img", 0, 9)
		o.Elapsed = tt.elapsed
		if ts, _, idle := webTasks([]reassemble.OpStatus{o}, tt.top); len(ts) != tt.listed || idle.N != 1-tt.listed {
			t.Errorf("after %v, top %v: %d listed, %d idle", tt.elapsed, tt.top, len(ts), idle.N)
		}
	}
}

// TestRescanAsked asks for a rescan of a file stored whole: a pause holds it, an ingest stops
// it until all is quiet, and then the file is decomposed.
func TestRescanAsked(t *testing.T) {
	st, err := fsstore.Open(newStore(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	whole := reassemble.New(st, builtin.Registry(), reassemble.WithEffort(reassemble.EffortStore))
	want := tarOf(t, map[string][]byte{"a": bytes.Repeat([]byte("some text "), 5000)})
	dg, err := whole.Ingest(t.Context(), bytes.NewReader(want), reassemble.Hint{Path: "x.tar"})
	if err != nil {
		t.Fatal(err)
	}
	whole.Close()
	if err := st.SetRef("x.tar", dg.ID); err != nil {
		t.Fatal(err)
	}
	a := reassemble.New(st, builtin.Registry())
	defer a.Close()
	d, err := openDrops(st, a, Options{Settle: time.Hour, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer d.lock.Close()
	h := d.admin(t.Context(), "")
	post := func(path string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/api/mount/"+path, strings.NewReader("{}")))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	is := func(when, want string) {
		t.Helper()
		if s, err := d.status(""); err != nil || s.Rescan != want {
			t.Errorf("%s: rescan %q, want %q: %v", when, s.Rescan, want, err)
		}
	}
	claim := func(when string, want bool) func() {
		t.Helper()
		run, _ := d.nextPack(t.Context())
		if (run != nil) != want {
			t.Fatalf("%s: something to run: %v, want %v", when, run != nil, want)
		}
		return run
	}
	claim("not asked", false)
	post("pause")
	post("rescan")
	is("paused", "due")
	claim("paused", false)
	post("resume")
	post("rescan/stop")
	is("stopped before it ran", "")
	claim("stopped before it ran", false)

	post("rescan")
	run := claim("asked", true)
	is("claimed", "running")
	if err := os.WriteFile(d.file("new"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	d.waiting["new"] = &drop{name: "new"}
	ingest, _ := d.next(t.Context())
	run()
	is("stopped by an ingest", "due")
	claim("while it runs", false)
	ingest()
	claim("just after it", false)
	d.changed = time.Now().Add(-2 * time.Hour)
	d.unpacked = false // the ingest's
	claim("all quiet", true)()
	is("done", "")
	claim("done", false)
	if !d.unpacked {
		t.Error("what was decomposed is not owed a pack")
	}
	if ok, err := st.StoredBlob(dg.ID); err != nil || ok {
		t.Errorf("still stored whole: %v, %v", ok, err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/stats", nil))
	if want := `{"op":"splice@1","does":"Put together from parts: archives, disk images, joined files","objects":1,`; !strings.Contains(w.Body.String(), want) {
		t.Errorf("stats %s, want %s…", w.Body, want)
	}
	var got bytes.Buffer
	if err := a.Build(t.Context(), dg.ID, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
		t.Errorf("built %d bytes, want %d: %v", got.Len(), len(want), err)
	}
}

// TestIgnored: a file whose name is ignored is not ingested and puts nothing off, until it is renamed or
// asked for; one with a name like it is as any other.
func TestIgnored(t *testing.T) {
	const alone, comes = "ignored", "waiting"
	for _, tt := range []struct {
		name, to string // to: renamed, once written
		ask      bool   // to have it stored now
		ignore   []string
		state    string // then
	}{
		{"x.zip", "", false, DefaultIgnore, comes},
		{"x.zip.aria2", "", false, DefaultIgnore, alone},
		{"x.zip.aria2__temp", "", false, DefaultIgnore, alone},
		{"x.zip.aria2__temp", "x.zip.aria2", false, DefaultIgnore, alone},
		{"in/it/x.crdownload", "", false, DefaultIgnore, alone},
		{".part", "", false, DefaultIgnore, alone},
		{"x.zip.part", "x.zip", false, DefaultIgnore, comes},
		{"x.zip", "x.zip.part", false, DefaultIgnore, alone},
		{"x.zip.part", "", true, DefaultIgnore, comes},
		{"x.part.zip", "", false, DefaultIgnore, comes},
		{"x.part1", "", false, DefaultIgnore, comes},
		{"xpart", "", false, DefaultIgnore, comes},
		{"in.part/x", "", false, DefaultIgnore, comes},
		{"x.zip.part", "", false, nil, comes},
		{"x1.tmp", "", false, []string{"y", "x?.tmp"}, alone},
		{"x.part", "", false, []string{"y", "x?.tmp"}, comes},
	} {
		t.Run(fmt.Sprint(tt.name, " ", tt.to, " ", tt.ask, " ", len(tt.ignore)), func(t *testing.T) {
			st, err := fsstore.Open(newStore(t))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			a := reassemble.New(st, builtin.Registry())
			defer a.Close()
			d, err := openDrops(st, a, Options{Logf: t.Logf, Ignore: tt.ignore})
			if err != nil {
				t.Fatal(err)
			}
			defer d.lock.Close()
			long := time.Now().Add(-time.Hour)
			d.changed = long
			h, err := d.create(tt.name, true, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.f.WriteString("some text"); err != nil {
				t.Fatal(err)
			}
			if err := h.close(); err != nil {
				t.Fatal(err)
			}
			now := tt.name
			if tt.to != "" {
				if err := d.rename(tt.name, tt.to, false); err != nil {
					t.Fatal(err)
				}
				now = tt.to
			}
			if tt.ask {
				if err := d.storeNow(now); err != nil {
					t.Fatal(err)
				}
			}
			s, err := d.status("")
			if err != nil || len(s.Files) != 1 || s.Files[0].Name != now || s.Files[0].State != tt.state {
				t.Fatalf("listed as %+v, want %s: %v", s.Files, tt.state, err)
			}
			if tt.name == now && !tt.ask && d.changed.Equal(long) != (tt.state == alone) {
				t.Errorf("put off what waits for quiet: %v", !d.changed.Equal(long))
			}
			stopped := false
			d.rescanning = func() { stopped = true }
			run, _ := d.next(t.Context())
			if want := tt.state == comes; (run != nil) != want || stopped != want || d.coming() != map[bool]int{true: 1}[want] {
				t.Fatalf("ingested: %v, stopping a rescan: %v, %d to come; want %v", run != nil, stopped, d.coming(), want)
			}
			if run == nil {
				if b, err := os.ReadFile(d.file(now)); err != nil || string(b) != "some text" {
					t.Errorf("kept as %q, %v", b, err)
				}
				return
			}
			run()
			if _, err := st.Ref(now); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestChoresAsked asks for a gc, a sweep and a purge: a pause holds any, an ingest stops it until all is
// quiet, and then it takes what it should and nothing else.
func TestChoresAsked(t *testing.T) {
	file := tarOf(t, map[string][]byte{"a": bytes.Repeat([]byte("some text "), 5000)})
	for _, tt := range []struct {
		what, name      string
		keep            time.Duration
		says            string // the log's, but for the time it took
		stored, trashed bool   // what no ref reaches, after
		body            string
		deleted         bool // a file just deleted
	}{
		{"gc", "gc", time.Hour, "gc: 1 objects no ref reaches, 5 bytes, moved to trash, in ", false, true, "{}", false},
		{"gc after a file was deleted", "gc", time.Hour, "gc: 0 objects no ref reaches, 0 bytes, moved to trash, in ", true, false, "{}", true},
		{"gc of a file just deleted", "gc", time.Hour, "gc: 1 objects no ref reaches, 5 bytes, moved to trash, in ", false, true, `{"older":0}`, true},
		{"gc of a file deleted longer ago", "gc", 0, "gc: 0 objects no ref reaches, 0 bytes, moved to trash, in ", true, false, `{"older":3600}`, true},
		{"purge of a file just deleted", "purge", time.Hour, "purged: 1 blobs and 0 recipes, 5 bytes on disk, destroyed, in ", false, false, `{"older":0}`, true},
		{"sweep", "sweep", time.Hour, "swept: 1 files, 51.7 KB (51,712 bytes), destroyed; kept 1, 9 bytes, which their objects do not build without, in ", true, false, "{}", false},
		{"purge", "purge", 0, "purged: 1 blobs and 0 recipes, 5 bytes on disk, destroyed, in ", false, false, "{}", false},
		{"purge of all, within the retention", "purge", time.Hour, "purged: 1 blobs and 0 recipes, 5 bytes on disk, destroyed, in ", false, false, `{"older":0}`, false},
		{"purge of older than the retention", "purge", 0, "purged: 0 blobs and 0 recipes, 0 bytes on disk, destroyed, in ", false, true, `{"older":3600}`, false},
		{"purge within the retention", "purge", time.Hour, "purged: 0 blobs and 0 recipes, 0 bytes on disk, destroyed, in ", false, true, "{}", false},
	} {
		t.Run(tt.what, func(t *testing.T) {
			store := newStore(t)
			st, err := fsstore.Open(store)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			a := reassemble.New(st, builtin.Registry())
			ingest := func(b []byte) reassemble.Hash {
				t.Helper()
				dg, err := a.Ingest(t.Context(), bytes.NewReader(b), reassemble.Hint{})
				if err != nil {
					t.Fatal(err)
				}
				return dg.ID
			}
			named, stray := ingest(file), ingest([]byte("stray"))
			a.Close()
			if err := st.DropPins(time.Now().Add(time.Hour)); err != nil { // the ingests', as once they expire
				t.Fatal(err)
			}
			if err := st.SetRef("x.tar", named); err != nil {
				t.Fatal(err)
			}
			if tt.deleted {
				if err := errors.Join(st.SetRef("stray", stray), st.DeleteRef("stray")); err != nil {
					t.Fatal(err)
				}
			}
			if tt.name == "purge" {
				if err := st.TrashBlob(stray, reassemble.ReasonGC); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.SetRetention(tt.keep); err != nil {
				t.Fatal(err)
			}
			strayIs := func(when string, stored, trashed bool) {
				t.Helper()
				ok, err := st.StoredBlob(stray)
				if err != nil {
					t.Fatal(err)
				}
				tot, err := st.TrashTotals()
				if err != nil {
					t.Fatal(err)
				}
				if ok != stored || (tot.Blobs == 1) != trashed {
					t.Errorf("%s: what no ref reaches is stored: %v, in trash: %v, want %v, %v", when, ok, tot.Blobs == 1, stored, trashed)
				}
			}
			leave := func(b []byte) string {
				t.Helper()
				id := reassemble.DefaultHash.Sum(b).String()
				p := filepath.Join(store, "blobs", id[:2], id)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, b, 0o444); err != nil {
					t.Fatal(err)
				}
				return p
			}
			spare, last := leave(file), leave([]byte("last copy"))

			a = reassemble.New(st, builtin.Registry())
			defer a.Close()
			d, err := openDrops(st, a, Options{Settle: time.Hour, Logf: t.Logf})
			if err != nil {
				t.Fatal(err)
			}
			defer d.lock.Close()
			h := d.admin(t.Context(), "")
			post := func(path string) {
				t.Helper()
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("POST", "/api/mount/"+path, strings.NewReader(tt.body)))
				if w.Code != 200 {
					t.Fatalf("%s: %d %s", path, w.Code, w.Body)
				}
			}
			is := func(when, want string) {
				t.Helper()
				s, err := d.status("")
				if err != nil {
					t.Fatal(err)
				}
				got := map[string]string{"gc": s.GC, "sweep": s.Sweep, "purge": s.Purge}
				if got[tt.name] != want || got["gc"]+got["sweep"]+got["purge"] != want {
					t.Errorf("%s: %v, want %s %q alone", when, got, tt.name, want)
				}
			}
			claim := func(when string, want bool) func() {
				t.Helper()
				run, _ := d.nextPack(t.Context())
				if (run != nil) != want {
					t.Fatalf("%s: something to run: %v, want %v", when, run != nil, want)
				}
				return run
			}
			untouched := func(when string) {
				t.Helper()
				for _, p := range []string{spare, last} {
					if _, err := os.Stat(p); err != nil {
						t.Errorf("%s: %v", when, err)
					}
				}
				strayIs(when, tt.name != "purge", tt.name == "purge")
			}
			claim("not asked", false)
			post("pause")
			post(tt.name)
			is("paused", "due")
			claim("paused", false)
			post("resume")
			post(tt.name + "/stop")
			is("stopped before it ran", "")
			claim("stopped before it ran", false)

			post(tt.name)
			run := claim("asked", true)
			is("claimed", "running")
			post(tt.name + "/stop")
			run()
			is("stopped", "")
			claim("stopped", false)
			untouched("stopped")

			post(tt.name)
			run = claim("asked again", true)
			if err := os.WriteFile(d.file("new"), []byte("new"), 0o644); err != nil {
				t.Fatal(err)
			}
			d.waiting["new"] = &drop{name: "new"}
			storing, _ := d.next(t.Context())
			run()
			is("stopped by an ingest", "due")
			claim("while it runs", false)
			storing()
			claim("just after it", false)
			untouched("stopped by an ingest")
			d.changed = time.Now().Add(-2 * time.Hour)
			d.unjoined = false // the ingest's
			claim("all quiet", true)()
			is("done", "")
			claim("done", false)

			if got := d.log[len(d.log)-1].Text; !strings.HasPrefix(got, tt.says) {
				t.Errorf("logged %q, want %q…", got, tt.says)
			}
			strayIs("done", tt.stored, tt.trashed)
			if _, err := os.Stat(spare); os.IsNotExist(err) != (tt.name == "sweep") {
				t.Errorf("the file of what builds without it: %v", err)
			}
			if _, err := os.Stat(last); err != nil {
				t.Errorf("the last copy: %v", err)
			}
			refs, err := st.Refs()
			if err != nil || len(refs) != 2 {
				t.Fatalf("refs %v: %v", refs, err)
			}
			for name, id := range refs {
				if _, err := a.Verify(t.Context(), id, false); err != nil {
					t.Errorf("%s: %v", name, err)
				}
			}
		})
	}
}

// TestRescanAtMount has the mount decompose what was stored whole, and the next not try again.
func TestRescanAtMount(t *testing.T) {
	store, dir := newStore(t), t.TempDir()
	st, err := fsstore.Open(store)
	if err != nil {
		t.Fatal(err)
	}
	whole := reassemble.New(st, builtin.Registry(), reassemble.WithEffort(reassemble.EffortStore))
	want := tarOf(t, map[string][]byte{"a": bytes.Repeat([]byte("some text "), 5000)})
	dg, err := whole.Ingest(t.Context(), bytes.NewReader(want), reassemble.Hint{Path: "x.tar"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetRef("x.tar", dg.ID); err != nil {
		t.Fatal(err)
	}
	whole.Close()
	st.Close()
	for _, tt := range []struct {
		name  string
		on    bool
		says  int // that it rescans
		whole bool
	}{
		{"turned off", false, 0, true},
		{"never rescanned", true, 1, false},
		{"again", true, 0, false},
	} {
		says, done := 0, make(chan struct{}, 1)
		st, stop := mounted(t, store, dir, Options{Rescan: tt.on, Logf: func(format string, args ...any) {
			if s := fmt.Sprintf(format, args...); strings.HasSuffix(s, ": rescanning") {
				says++
			} else if strings.HasPrefix(s, "rescanned: ") {
				done <- struct{}{}
			}
		}})
		if tt.says > 0 {
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: no rescan", tt.name)
			}
		}
		if got, err := os.ReadFile(filepath.Join(dir, "x.tar")); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: read %d bytes, want %d: %v", tt.name, len(got), len(want), err)
		}
		if ok, err := st.StoredBlob(dg.ID); err != nil || ok != tt.whole {
			t.Errorf("%s: stored whole %v, want %v: %v", tt.name, ok, tt.whole, err)
		}
		stop()
		if says != tt.says {
			t.Errorf("%s: said %d times that it rescans, want %d", tt.name, says, tt.says)
		}
	}
}

// TestReadOnlyKeepsKeys looks for the key of a decrypted file in all the read-only page says of it.
func TestReadOnlyKeepsKeys(t *testing.T) {
	st, err := fsstore.Open(newStore(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, iv := []byte("0123456789abcdef"), make([]byte, 16)
	var plain bytes.Buffer
	zw := gzip.NewWriter(&plain)
	io.WriteString(zw, strings.Repeat("some text ", 5000))
	zw.Close()
	padded := append(plain.Bytes(), bytes.Repeat([]byte{byte(16 - plain.Len()%16)}, 16-plain.Len()%16)...)
	b, err := cryptoaes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	enc := make([]byte, len(padded))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(enc, padded)
	secrets := t.TempDir()
	for n, v := range map[string][]byte{"key.dat": key, "iv.dat": iv} {
		if err := os.WriteFile(filepath.Join(secrets, n), []byte(hex.EncodeToString(v)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ss, err := aes.LoadSecrets(secrets)
	if err != nil {
		t.Fatal(err)
	}
	reg := builtin.Registry()
	if err := reg.RegisterAnalyzer(aes.New(reg, ss), 10); err != nil {
		t.Fatal(err)
	}
	a := reassemble.New(st, reg)
	defer a.Close()
	dg, err := a.Ingest(t.Context(), bytes.NewReader(enc), reassemble.Hint{Path: "x.enc"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetRef("x.enc", dg.ID); err != nil {
		t.Fatal(err)
	}
	d := &drops{st: st, a: a}
	get := func(h http.Handler, path string) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	// In any form: base64 or hex, either case.
	leaks := func(s string) bool {
		return strings.Contains(s, base64.StdEncoding.EncodeToString(key)[:20]) || strings.Contains(strings.ToLower(s), hex.EncodeToString(key))
	}
	object := "/api/objects/" + dg.ID.String()
	if !leaks(get(d.admin(t.Context(), ""), object+"/plan?depth=64")) {
		t.Fatal("the key is not in the plan at all: this tests nothing")
	}
	for _, p := range []string{object + "/plan?depth=64", object + "/plan", object, "/api/refs", "/api/search?q=x", "/api/stats"} {
		if s := get(d.readOnly(t.Context()), p); leaks(s) {
			t.Errorf("%s has the key: %s", p, s)
		}
	}
	if s := get(d.readOnly(t.Context()), object+"/plan"); !strings.Contains(s, `"op":"aes-cbc@1"`) {
		t.Errorf("the plan lost more than its params: %s", s)
	}
}

// TestPartial asks what is found in a file as each container in it is stored, its ingest under way.
func TestPartial(t *testing.T) {
	tarOf := func(files ...string) string {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for i := 0; i < len(files); i += 2 {
			w.WriteHeader(&tar.Header{Name: files[i], Mode: 0o644, Size: int64(len(files[i+1]))})
			io.WriteString(w, files[i+1])
		}
		w.Close()
		return b.String()
	}
	id := func(s string) string { return reassemble.DefaultHash.Sum([]byte(s)).String() }
	b, c := strings.Repeat("b", 3000), strings.Repeat("c", 4000)
	inner := tarOf("b/b", b, "c", c)
	outer := tarOf("in.tar", inner, "z", b)
	const at = "/api/pending/members?name=r/x.tar"
	tests := []struct {
		as, path string // asked as the container as is stored; "": once all is
		code     int
		want     string
	}{
		{"in.tar", at + "&at=in.tar", 200, `"path":"in.tar","size":SIZE,"state":"storing","found":2,"members":[{"path":"b/b","size":3000,"id":"` + id(b) + `"},{"path":"c","size":4000,"id":"` + id(c) + `"}]}`},
		{"in.tar", at + "&at=in.tar&limit=1", 200, `"state":"storing","found":2,"members":[{"path":"b/b","size":3000,"id":"` + id(b) + `"}]}`},
		{"in.tar", at + "&at=in.tar&at=c", 200, `"id":"` + id(c) + `","path":"c","size":4000,"state":"stored","found":0,"members":[]}`},
		{"in.tar", at + "&at=c", 404, `"detail":"no such file found in it yet"}`},
		{"in.tar", at + "2", 404, `}`},
		{"x.tar", at + "&at=in.tar&at=c", 200, `"id":"` + id(inner) + `","path":"in.tar","size":SIZE,"state":"stored","found":0,"members":[]}`},
		{"", at, 200, `"id":"` + id(outer) + `","size":SIZE,"state":"stored","found":0,"members":[]}`},
	}
	st, err := fsstore.Open(newStore(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	asked := map[string]bool{}
	var h http.Handler
	ask := func(as string) {
		asked[as] = true
		for _, tt := range tests {
			if tt.as != as {
				continue
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", tt.path, nil))
			size := len(inner)
			if as == "" {
				size = len(outer)
			}
			if want := strings.ReplaceAll(tt.want, "SIZE", fmt.Sprint(size)); w.Code != tt.code || !strings.HasSuffix(strings.TrimSpace(w.Body.String()), want) {
				t.Errorf("as %q was stored, %s: %d %s, want %d %s", as, tt.path, w.Code, w.Body, tt.code, want)
			}
		}
	}
	a := reassemble.New(st, builtin.Registry(), reassemble.WithObserver(func(e reassemble.Event) {
		if s, ok := e.(reassemble.Stored); ok && s.Recipe != "" {
			ask(s.Path)
		}
	}))
	defer a.Close()
	ctx, p := reassemble.TrackPartial(t.Context())
	d := &drops{st: st, a: a, waiting: map[string]*drop{"r/x.tar": {name: "r/x.tar", partial: p}}}
	h = d.admin(t.Context(), "")
	if _, err := a.Ingest(ctx, strings.NewReader(outer), reassemble.Hint{Path: "x.tar"}); err != nil {
		t.Fatal(err)
	}
	ask("")
	if !asked["in.tar"] || !asked["x.tar"] {
		t.Errorf("asked only as %v were stored", asked)
	}
	w := httptest.NewRecorder()
	if d.readOnly(t.Context()).ServeHTTP(w, httptest.NewRequest("GET", at, nil)); w.Code != 404 {
		t.Errorf("the read-only page lists what is not stored: %s", w.Body)
	}
}

type lentDiffer struct{ reassemble.Differ }

func (lentDiffer) Web() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Method+" "+r.URL.Path) })
}

// TestLending: both pages have the routes of a differ with work to lend, and neither has any without.
func TestLending(t *testing.T) {
	for _, lent := range []bool{true, false} {
		st, err := fsstore.Open(newStore(t))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		reg := builtin.Registry()
		if lent {
			reg.SetDiffer(lentDiffer{reg.Differ()})
		}
		a := reassemble.New(st, reg)
		defer a.Close()
		d, err := openDrops(st, a, Options{Logf: t.Logf})
		if err != nil {
			t.Fatal(err)
		}
		defer d.lock.Close()
		for page, h := range map[string]http.Handler{"admin": d.admin(t.Context(), ""), "read-only": d.readOnly(t.Context())} {
			for _, ask := range []string{"GET /api/workers/lend.js", "POST /api/workers/job/1"} {
				method, path, _ := strings.Cut(ask, " ")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
				if got := w.Code == 200 && w.Body.String() == ask; got != lent {
					t.Errorf("%s, work to lend %v: %s: %d %q", page, lent, ask, w.Code, w.Body)
				}
			}
		}
	}
}

// Command serve is a spike's stand-in for a mount's web API: a made-up store with one big file being
// stored, its map changing every 100 ms, to run a frontend against and measure it. It changes nothing.
//
//	go run ./spike/frontend/serve -dir spike/frontend/vue/dist
//	go run ./spike/frontend/serve -page mount/web.html
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

var (
	addr  = flag.String("addr", "127.0.0.1:8190", "where to listen")
	dir   = flag.String("dir", "", "a built frontend")
	page  = flag.String("page", "", "or one page")
	files = flag.Int("files", 300, "files in the one being stored, each with a strip and one under it")
	cells = flag.Int("cells", 500, "chunks of each")
	refs  = flag.Int("refs", 5000, "files in the folder listed")
	api   = flag.String("api", "", "a real mount to show in place of the made-up one: only read, never told anything")
	coi   = flag.Bool("coi", false, "send the headers threads in WebAssembly need")
)

const each = 1 << 20

type obj = map[string]any

type strip struct {
	id, under     uint64
	op, name      string
	at, n         int64
	cells, active int
}

func lens(n int, size int64) []int64 {
	out := make([]int64, n)
	for i := range out {
		out[i] = size
	}
	return out
}

func strips() []strip {
	n := int64(*cells) * each
	all := []strip{{id: 1, op: "object", name: "backup.tar", n: n * int64(*files), cells: *files}}
	for i := range *files {
		id := uint64(2 + 2*i)
		all = append(all,
			strip{id: id, under: 1, op: "analyze", name: fmt.Sprintf("part-%03d.img", i), at: n * int64(i), n: n, cells: *cells},
			strip{id: id + 1, under: id, op: "build", name: "splice@1", at: 0, n: n, cells: *cells})
	}
	return all
}

// changes sends all strips, and then every 100 ms moves 40 of them on by a few chunks.
func changes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	send := func(ev obj) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		return http.NewResponseController(w).Flush() == nil
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	all := strips()
	event := func(s *strip, runs [][3]int, first bool) obj {
		t := obj{"id": s.id, "row": 1, "op": s.op, "name": s.name, "under": s.under, "at": s.at, "len": s.n, "total": s.n, "state": 2, "per": 1, "from": s.cells, "lens": []int64{}, "runs": runs}
		if s.under == 0 {
			t["len"] = 0
		}
		if first {
			t["reset"], t["from"], t["lens"] = true, 0, lens(s.cells, s.n/int64(s.cells))
		}
		return t
	}
	var tasks []obj
	for i := range all {
		s := &all[i]
		s.active = rnd.IntN(s.cells)
		tasks = append(tasks, event(s, [][3]int{{0, s.active, 3 + rnd.IntN(2)}, {s.active, 1, 2}}, true))
	}
	if !send(obj{"gone": nil, "tasks": tasks}) {
		return
	}
	for tick := time.Tick(100 * time.Millisecond); ; {
		select {
		case <-r.Context().Done():
			return
		case <-tick:
		}
		tasks, fronts := []obj{}, [][2]int64{}
		for range 40 {
			s := &all[rnd.IntN(len(all))]
			by := 1 + rnd.IntN(3)
			runs := [][3]int{{s.active, by, 3 + rnd.IntN(2)}, {s.active + by, 1, 2}}
			if s.active+by >= s.cells {
				by, runs = -s.active, [][3]int{{0, 1, 2}, {1, s.cells - 1, 0}}
			}
			s.active += by
			tasks = append(tasks, event(s, runs, false))
			fronts = append(fronts, [2]int64{int64(s.id), int64(s.active) * s.n / int64(s.cells)})
		}
		if !send(obj{"gone": nil, "tasks": tasks, "fronts": fronts}) {
			return
		}
	}
}

func main() {
	flag.Parse()
	if *api != "" {
		http.HandleFunc("/api/", readOnly(*api))
	} else {
		madeUp()
	}
	static := http.FileServer(http.Dir(*dir))
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if *coi {
			w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
			w.Header().Set("Cross-Origin-Embedder-Policy", "require-corp")
		}
		if *page != "" {
			http.ServeFile(w, r, *page)
			return
		}
		static.ServeHTTP(w, r)
	})
	log.Println("http://" + *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}

// readOnly passes on what reads, and refuses the rest.
func readOnly(to string) http.HandlerFunc {
	u, err := url.Parse(to)
	if err != nil {
		log.Fatal(err)
	}
	p := &httputil.ReverseProxy{FlushInterval: -1, Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(u) }}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "read-only: this is a test page on a real mount", http.StatusMethodNotAllowed)
			return
		}
		p.ServeHTTP(w, r)
	}
}

func madeUp() {
	start := time.Now()
	reply := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(v)
		}
	}
	rest := obj{"n": 0, "bytes": 0}
	http.HandleFunc("GET /api/mount", func(w http.ResponseWriter, r *http.Request) {
		s := time.Since(start).Seconds()
		total := int64(*files) * int64(*cells) * each
		reply(obj{"store": "/store", "dir": "/mnt", "prefix": "", "paused": false, "waiting": 3, "trash": 161 << 30, "trashAge": 9000, "keep": 2592000, "free": 366 << 30, "total": 19 << 40,
			"files": []obj{{"name": "backup.tar", "size": total, "state": "storing", "due": 0}, {"name": "photos/2024.zip", "size": 7 << 30, "state": "waiting", "due": 40}, {"name": "日本語.iso", "size": 4 << 30, "state": "waiting", "due": 0}},
			"tasks": []obj{{"id": 1, "op": "storing", "object": "backup.tar", "unit": "bytes", "done": int64(s*2e8) % total, "total": total, "seconds": s, "left": 1200, "expected": 0, "more": rest, "idle": rest}},
			"more":  rest, "idle": rest, "ended": []obj{}, "log": []obj{{"time": start, "text": "started"}}})(w, r)
	})
	http.HandleFunc("GET /api/mount/chunks", changes)
	http.HandleFunc("GET /api/stats", reply(obj{"files": 5000, "fileBytes": 9 << 40, "stored": 2 << 40, "saved": .77, "objects": 4_200_000, "waiting": 3, "ops": []obj{{"op": "splice@1", "does": "Pieces put together", "objects": 91234, "bytes": 3 << 40}}}))
	list := []obj{}
	for i := range *refs {
		list = append(list, obj{"name": fmt.Sprintf("backups/set-%05d.tar", i), "id": fmt.Sprintf("%064x", i+1), "size": int64(i+1) * 7_654_321})
	}
	http.HandleFunc("GET /api/refs", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("prefix") == "" {
			reply(obj{"dirs": []string{"backups"}, "refs": []obj{}})(w, r)
			return
		}
		reply(obj{"dirs": []string{}, "refs": list})(w, r)
	})
}

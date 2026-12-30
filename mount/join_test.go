package mount

import (
	"archive/zip"
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// TestJoinParts has files stored cut into parts joined once all is quiet, unasked.
func TestJoinParts(t *testing.T) {
	noise := make([]byte, 200_000)
	rand.NewChaCha8([32]byte{1}).Read(noise)
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "a", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(noise)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	whole := zb.Bytes()
	one, two := whole[:120_000], whole[120_000:]
	type files map[string][]byte
	for _, tt := range []struct {
		name    string
		batches []files // each stored, then all quiet
		joined  []int   // files joined after each
		cut     string  // what stops the first join after the last batch: an ingest, or the mount's end
	}{
		{name: "at once", batches: []files{{"x.zip.001": one, "x.zip.002": two}}, joined: []int{1}},
		{name: "last part later", batches: []files{{"x.zip.001": one}, {"x.zip.002": two}}, joined: []int{0, 1}},
		{name: "first part later", batches: []files{{"x.zip.002": two}, {"x.zip.001": one}}, joined: []int{0, 1}},
		{name: "in an archive", batches: []files{{"p.tar": tarOf(t, map[string][]byte{"d/x.zip.001": one, "d/x.zip.002": two})}}, joined: []int{1}},
		{name: "another file after", batches: []files{{"x.zip.001": one, "x.zip.002": two}, {"b": []byte("b")}}, joined: []int{1, 1}},
		{name: "a part never there", batches: []files{{"x.zip.002": two, "x.zip.003": one}}, joined: []int{0}},
		{name: "stopped by an ingest", batches: []files{{"x.zip.001": one, "x.zip.002": two}}, joined: []int{1}, cut: "ingest"},
		{name: "stopped by the end of the mount", batches: []files{{"x.zip.001": one, "x.zip.002": two}}, joined: []int{1}, cut: "end"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, err := fsstore.Open(newStore(t))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			a := reassemble.New(st, builtin.Registry())
			defer a.Close()
			var d *drops
			open := func() {
				t.Helper()
				if d, err = openDrops(st, a, Options{Settle: time.Hour, Pack: 2 * time.Hour, Logf: t.Logf}); err != nil {
					t.Fatal(err)
				}
			}
			open()
			defer func() { d.lock.Close() }()
			put := func(name string, b []byte) (ingest func()) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(d.spool, name), b, 0o644); err != nil {
					t.Fatal(err)
				}
				d.waiting[name] = &drop{name: name}
				run, _ := d.next(t.Context())
				if run == nil {
					t.Fatalf("%s is not stored", name)
				}
				return func() { run(func() {}) }
			}
			quiet := func() { d.changed = time.Now().Add(-90 * time.Minute) } // past Settle, not Pack
			joined := func() (n int) {
				t.Helper()
				if err := st.ViewRows(func(v reassemble.View) error {
					if v.By == "join@1" {
						n++
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				return n
			}
			for i, fs := range tt.batches {
				for name, b := range fs {
					put(name, b)()
				}
				if run, _ := d.nextPack(t.Context()); run != nil {
					t.Fatal("something runs before all is quiet")
				}
				quiet()
				run, _ := d.nextPack(t.Context())
				if run == nil {
					t.Fatal("no parts are looked for")
				}
				switch {
				case i < len(tt.batches)-1 || tt.cut == "":
				case tt.cut == "ingest":
					ingest := put("new", []byte("new"))
					run()
					ingest()
				case tt.cut == "end":
					d.joining()
					run()
					d.lock.Close()
					open()
				}
				if tt.cut != "" {
					if n := joined(); n != 0 {
						t.Fatalf("stopped, and %d files joined", n)
					}
					quiet()
					if run, _ = d.nextPack(t.Context()); run == nil {
						t.Fatal("stopped, and not gone on with")
					}
				}
				run()
				if n := joined(); n != tt.joined[i] {
					t.Errorf("%d files joined after batch %d, want %d", n, i, tt.joined[i])
				}
				if run, _ := d.nextPack(t.Context()); run != nil {
					t.Error("parts are looked for again, with nothing stored since")
				}
			}
			for _, fs := range tt.batches {
				for name, want := range fs {
					h, err := st.Ref(name)
					if err != nil {
						t.Fatal(err)
					}
					var got bytes.Buffer
					if err := a.Build(t.Context(), h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
						t.Errorf("%s: built %d bytes, want %d: %v", name, got.Len(), len(want), err)
					}
				}
			}
			if tt.joined[len(tt.joined)-1] == 1 {
				var got bytes.Buffer
				if err := a.Build(t.Context(), reassemble.DefaultHash.Sum(whole), &got); err != nil || !bytes.Equal(got.Bytes(), whole) {
					t.Errorf("the file joined: built %d bytes, want %d: %v", got.Len(), len(whole), err)
				}
			}
		})
	}
}

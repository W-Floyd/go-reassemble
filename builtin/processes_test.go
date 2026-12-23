package builtin

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// processFile is the ith file a process of TestTwoProcesses ingests: a gzip of text, so its
// deflate stream is analyzed for a while.
func processFile(t testing.TB, i int) []byte { return zlibGzipped(t, text(uint64(100+i), 12<<20)) }

const (
	helperEnv  = "REASSEMBLE_TEST_PROCESS"
	helperRefs = 6 // files the ingest process ingests
)

// TestTwoProcesses runs a store as go-nudl-browser does: this process serves, reading
// 16 KiB ranges and collecting garbage, while another process, this test binary run again,
// ingests files one ref each and collects garbage between them. Nothing either uses may be
// swept, no read may fail, and no write may give up for the lock.
func TestTwoProcesses(t *testing.T) {
	if dir := os.Getenv(helperEnv); dir != "" {
		ingestProcess(t, dir)
		return
	}
	if testing.Short() {
		t.Skip("runs a second process")
	}
	ctx := context.Background()
	dir := t.TempDir()
	st, err := fsstore.InitWith(dir, fsstore.Settings{Hash: reassemble.HashBLAKE3, Aliases: []reassemble.DigestKind{reassemble.KindCRC32, reassemble.KindSHA256}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() }) // after the archives
	a := newArchive(t, st, Registry())
	want := map[string][]byte{}
	for i := range 2 {
		b := processFile(t, -1-i)
		d, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: "f.gz"})
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("pkg/1/f%d.gz", i)
		if err := st.SetRef(name, d.ID); err != nil {
			t.Fatal(err)
		}
		want[name] = b
	}
	for i := range helperRefs {
		want[fmt.Sprintf("pkg/2/f%d.gz", i)] = processFile(t, i)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestTwoProcesses$", "-test.v")
	cmd.Env = append(os.Environ(), helperEnv+"="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	refs := []string{"pkg/1/f0.gz", "pkg/1/f1.gz"} // those to read
	var childLog strings.Builder
	exited := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			line := sc.Text()
			childLog.WriteString(line + "\n")
			if name, ok := strings.CutPrefix(line, "REF "); ok {
				mu.Lock()
				refs = append(refs, name)
				mu.Unlock()
			}
		}
		exited <- cmd.Wait()
	}()

	rnd := rand.New(rand.NewPCG(1, 2))
	reads, gcs := 0, 0
	lastGC := time.Now()
	var childErr error
serve:
	for {
		select {
		case childErr = <-exited:
			break serve
		default:
		}
		mu.Lock()
		name := refs[rnd.IntN(len(refs))]
		mu.Unlock()
		h, err := st.Ref(name)
		if err != nil {
			t.Fatalf("ref %s: %v", name, err)
		}
		b := want[name]
		off := rnd.Int64N(int64(len(b)))
		r, err := a.OpenRange(ctx, h, off, 16<<10)
		if err != nil {
			t.Fatalf("%s [%d, +16 KiB): %v", name, off, err)
		}
		got, err := io.ReadAll(r)
		r.Close()
		if err != nil || !bytes.Equal(got, b[off:min(off+16<<10, int64(len(b)))]) {
			t.Fatalf("%s [%d, +16 KiB): %d bytes, %v", name, off, len(got), err)
		}
		reads++
		if time.Since(lastGC) > 100*time.Millisecond {
			if _, err := a.GC(ctx, reassemble.GCOptions{}); err != nil {
				t.Fatalf("gc beside the ingest: %v", err)
			}
			gcs++
			lastGC = time.Now()
		}
	}
	if childErr != nil {
		t.Fatalf("ingest process: %v\n%s%s", childErr, childLog.String(), stderr.String())
	}
	t.Logf("%d reads and %d collections beside the ingest process", reads, gcs)
	if gcs < 2 {
		t.Errorf("%d collections beside the ingest: the processes did not overlap", gcs)
	}
	if _, err := a.GC(ctx, reassemble.GCOptions{}); err != nil {
		t.Fatal(err)
	}
	for name, b := range want {
		h, err := st.Ref(name)
		if err != nil {
			t.Fatalf("ref %s: %v", name, err)
		}
		if d, err := a.Verify(ctx, h, true); err != nil || d.Size != int64(len(b)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ingestProcess is TestTwoProcesses's ingest process: it ingests its files into the store
// in dir, setting each one's ref, collects garbage between them, and says what it set.
func ingestProcess(t *testing.T, dir string) {
	ctx := context.Background()
	st, err := fsstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() }) // after the archives
	a := newArchive(t, st, Registry())
	for i := range helperRefs {
		d, err := a.Ingest(ctx, bytes.NewReader(processFile(t, i)), reassemble.Hint{Path: "f.gz"})
		if err != nil {
			t.Fatalf("ingest %d: %v", i, err)
		}
		name := fmt.Sprintf("pkg/2/f%d.gz", i)
		if err := st.SetRef(name, d.ID); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("REF %s\n", name)
		if _, err := a.GC(ctx, reassemble.GCOptions{}); err != nil {
			t.Fatalf("gc between ingests: %v", err)
		}
	}
}

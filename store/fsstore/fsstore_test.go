package fsstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/internal/listtest"
)

func stream(seed byte, n int) []byte {
	b := make([]byte, 0, n+32)
	for i := 0; len(b) < n; i++ {
		h := sha256.Sum256([]byte{seed, byte(i), byte(i >> 8), byte(i >> 16)})
		b = append(b, h[:]...)
	}
	return b[:n]
}

// TestBlobs adopts each row's bytes from a plain temp file and from a blob temp, which
// compresses as it is written: both store them the same, and a blob temp writes them once
// unless its guess from the first frames is wrong for the whole (twice).
func TestBlobs(t *testing.T) {
	text := func(n int) []byte { return bytes.Repeat([]byte("archive blocks "), n/15+1)[:n] }
	// tenth saves a tenth of each frame: enough in the window, not over many random frames.
	tenth := func(frames int) []byte {
		var b []byte
		for i := range frames {
			b = append(b, text(chunkSize/10)...)
			b = append(b, stream(byte(20+i), chunkSize-chunkSize/10)...)
		}
		return b
	}
	tests := []struct {
		name       string
		data       []byte
		compressed bool
		twice      bool
	}{
		{"empty", nil, false, false},
		{"one byte", []byte{7}, false, false},
		{"small text", text(LargeBlob - 1), true, false},
		{"small random", stream(3, LargeBlob-1), false, false},
		{"large text", text(LargeBlob), true, false},
		{"text under a frame", text(chunkSize - 1), true, false},
		{"text one frame", text(chunkSize), true, false},
		{"text frames and a tail", text(2*chunkSize + chunkSize/2), true, false},
		{"random", stream(1, chunkSize+100), false, false},
		{"half random", append(stream(2, chunkSize), text(chunkSize)...), true, false},
		// Past 2*sampleFrames frames: judged from samples before compressing.
		{"large random", stream(4, 20*chunkSize), false, false},
		{"large text", text(20 * chunkSize), true, false},
		// A blob temp's window is random, the whole compresses.
		{"random window, then text", append(stream(5, windowFrames*chunkSize), text(20*chunkSize)...), true, true},
		// Its window saves enough, the whole does not.
		{"compressible window, then random", append(tenth(windowFrames), stream(6, 20*chunkSize)...), false, true},
	}
	for _, kind := range []string{"temp", "blob temp"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			sizes := map[reassemble.Hash]int64{}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					create := s.CreateTemp
					if kind == "blob temp" {
						create = s.CreateBlobTemp
					}
					tf, err := create()
					if err != nil {
						t.Fatal(err)
					}
					written := s.Written()
					dg := reassemble.NewDigester(reassemble.DefaultHash)
					// In pieces, so a blob over LargeBlob moves from memory to a file partway.
					for p := tt.data; len(p) > 0; p = p[min(len(p), 1000):] {
						if _, err := io.MultiWriter(tf, dg).Write(p[:min(len(p), 1000)]); err != nil {
							t.Fatal(err)
						}
					}
					d := dg.Sum()
					checkRead(t, tf, tt.data)
					if err := s.AdoptBlob(tf, d); err != nil {
						t.Fatal(err)
					}
					sizes[d.ID] = d.Size
					checkTotals(t, s, sizes)
					if got := compressed(t, s, d.ID); got != tt.compressed {
						t.Errorf("stored compressed: %v, want %v", got, tt.compressed)
					}
					fi, err := os.Stat(s.blobPath(d.ID) + map[bool]string{true: zstSuffix}[tt.compressed])
					if (err == nil) != (len(tt.data) >= LargeBlob) {
						t.Errorf("stored as a file: %v, want %v", err == nil, len(tt.data) >= LargeBlob)
					}
					var onDisk int64
					if err == nil {
						onDisk = fi.Size()
					}
					if n := s.Written() - written; kind == "blob temp" && (n == onDisk) == tt.twice {
						t.Errorf("wrote %d bytes for a blob of %d on disk, twice: %v", n, onDisk, tt.twice)
					}
					b, err := s.OpenBlob(d.ID)
					if err != nil {
						t.Fatal(err)
					}
					defer b.Close()
					if b.Size() != int64(len(tt.data)) {
						t.Fatalf("size %d, want %d", b.Size(), len(tt.data))
					}
					all, err := io.ReadAll(b)
					if err != nil || !bytes.Equal(all, tt.data) {
						t.Fatalf("sequential read differs (%v)", err)
					}
					checkRead(t, b, tt.data)
					if tt.compressed && len(tt.data) >= LargeBlob {
						if _, err := exec.LookPath("zstd"); err == nil {
							out, err := exec.Command("zstd", "-d", "-c", s.blobPath(d.ID)+zstSuffix).Output()
							if err != nil || !bytes.Equal(out, tt.data) {
								t.Errorf("zstd -d does not read the blob back (%v)", err)
							}
						}
					}
				})
			}
			if left, _ := filepath.Glob(filepath.Join(s.TempDir(), "*")); len(left) != 0 {
				t.Errorf("temporary files left behind: %v", left)
			}
			checkSizes(t, s, sizes)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if s, err = Open(dir); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			checkSizes(t, s, sizes)
			for h := range sizes {
				if err := s.TrashBlob(h, "test"); err != nil {
					t.Fatal(err)
				}
				delete(sizes, h)
				checkSizes(t, s, sizes)
				if _, err := s.BlobSize(h); !errors.Is(err, reassemble.ErrNotFound) {
					t.Errorf("deleted blob's size: %v", err)
				}
			}
		})
	}
}

// checkRead reads ra at offsets that start, end and straddle frame boundaries, and all of it
// from several goroutines at once, each its own part in small reads, as a container's
// members are hashed concurrently from its scratch copy.
func checkRead(t *testing.T, ra io.ReaderAt, data []byte) {
	t.Helper()
	for _, off := range []int64{0, 1, chunkSize - 3, chunkSize, chunkSize + 7, int64(len(data)) - 2} {
		if off < 0 || off >= int64(len(data)) {
			continue
		}
		p := make([]byte, 10)
		n, err := ra.ReadAt(p, off)
		want := data[off:min(off+10, int64(len(data)))]
		if !bytes.Equal(p[:n], want) || (n < len(p) && err != io.EOF) {
			t.Errorf("ReadAt(%d) = %d bytes, %v", off, n, err)
		}
	}
	const readers = 4
	part := (len(data) + readers - 1) / readers
	errs := make(chan error, readers)
	for i := range readers {
		go func() {
			lo, hi := min(i*part, len(data)), min((i+1)*part, len(data))
			got, err := io.ReadAll(io.NewSectionReader(ra, int64(lo), int64(hi-lo)))
			if err == nil && !bytes.Equal(got, data[lo:hi]) {
				err = fmt.Errorf("bytes [%d, %d) differ", lo, hi)
			}
			errs <- err
		}()
	}
	for range readers {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// checkSizes checks that s holds exactly the blobs in want, of those sizes.
// checkSizes checks the blobs s lists are want, and that every blob read agrees, for want's
// hashes and also of, which may be absent: in a batch, reads of what it wrote see its writes.
// statWalk sums the blobs by statting each file: the totals' invariant, taken the slow way,
// not from the stored sizes the table keeps.
func statWalk(t *testing.T, s *Store) (n, stored int64) {
	t.Helper()
	type row struct {
		id     []byte
		zstd   bool
		inline int64
	}
	var rows []row
	if err := s.db.rows(`SELECT id, zstd, CASE WHEN data IS NULL THEN -1 ELSE length(data) END FROM blobs`, nil, func(r *sql.Rows) error {
		var x row
		err := r.Scan(&x.id, &x.zstd, &x.inline)
		rows = append(rows, x)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, x := range rows {
		n++
		if x.inline >= 0 {
			stored += x.inline
			continue
		}
		h, _ := hashOf(x.id)
		p := s.blobPath(h)
		if x.zstd {
			p += zstSuffix
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		stored += fi.Size()
	}
	return n, stored
}

// checkTotals checks Totals against want's blobs and a stat walk.
func checkTotals(t *testing.T, s *Store, want map[reassemble.Hash]int64) {
	t.Helper()
	var bytes int64
	for _, n := range want {
		bytes += n
	}
	n, stored := statWalk(t, s)
	got, err := s.Totals()
	if err != nil {
		t.Fatal(err)
	}
	if w := (reassemble.Totals{Blobs: int64(len(want)), Bytes: bytes, Stored: stored}); got != w || n != w.Blobs {
		t.Errorf("Totals %+v, want %+v (walk: %d blobs)", got, w, n)
	}
}

func checkSizes(t *testing.T, s *Store, want map[reassemble.Hash]int64, of ...reassemble.Hash) {
	t.Helper()
	got := map[reassemble.Hash]int64{}
	if err := s.Blobs(func(h reassemble.Hash, size int64) error { got[h] = size; return nil }); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Errorf("Blobs listed %v, want %v", got, want)
	}
	checkTotals(t, s, want)
	hs := slices.Collect(maps.Keys(want))
	for _, h := range of {
		if _, ok := want[h]; !ok {
			hs = append(hs, h)
		}
	}
	sizes, _, err := s.LookupForPlan(hs)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		size, ok := want[h]
		if n, err := s.BlobSize(h); ok && (n != size || err != nil) || !ok && !errors.Is(err, reassemble.ErrNotFound) {
			t.Errorf("BlobSize(%s) = %d, %v; want %d, present %v", h, n, err, size, ok)
		}
		if n, found := sizes[h]; found != ok || n != size {
			t.Errorf("LookupForPlan(%s) = %d, %v; want %d, %v", h, n, found, size, ok)
		}
		b, err := s.OpenBlob(h)
		if err == nil {
			b.Close()
		}
		if (err == nil) != ok {
			t.Errorf("OpenBlob(%s): %v; want present %v", h, err, ok)
		}
	}
}

func compressed(t *testing.T, s *Store, h reassemble.Hash) bool {
	var z bool
	if err := s.db.QueryRow(`SELECT zstd FROM blobs WHERE id = ?`, h[:]).Scan(&z); err == nil {
		return z
	}
	_, err := os.Stat(s.blobPath(h) + zstSuffix)
	return err == nil
}

// TestBatch checks that a large blob's row and file follow the batch that wrote them,
// raw or compressed, also once the store is reopened.
func TestBatch(t *testing.T) {
	errFail := errors.New("fail")
	tests := []struct {
		name     string
		del      bool // stored before the batch, which deletes it
		adopt    bool // adopted in the batch
		other    bool // adopted beside the batch, by another handle, once a checkpoint commits the delete
		fail     bool
		wantBlob bool
	}{
		{"deleted, committed", true, false, false, false, false},
		{"deleted, rolled back", true, false, false, true, true},
		{"deleted then adopted again", true, true, false, false, true},
		{"deleted then adopted again, rolled back", true, true, false, true, true},
		{"deleted then adopted by another", true, false, true, false, true},
		{"deleted then adopted by another, rolled back", true, false, true, true, true},
		{"adopted, committed", false, true, false, false, true},
		{"adopted, rolled back", false, true, false, true, false},
	}
	for _, data := range [][]byte{stream(9, LargeBlob+1), bytes.Repeat([]byte("archive "), LargeBlob)} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s/%d", tt.name, len(data)), func(t *testing.T) {
				dir := t.TempDir()
				s, err := Init(dir)
				if err != nil {
					t.Fatal(err)
				}
				dg := reassemble.NewDigester(reassemble.DefaultHash)
				dg.Write(data)
				d := dg.Sum()
				adopt := func(s *Store) {
					tf, _ := s.CreateTemp()
					tf.Write(data)
					if err := s.AdoptBlob(tf, d); err != nil {
						t.Fatal(err)
					}
				}
				if tt.del {
					adopt(s)
				}
				err = s.Batch(func() error {
					if tt.del {
						if err := s.TrashBlob(d.ID, "test"); err != nil {
							return err
						}
						checkSizes(t, s, map[reassemble.Hash]int64{}, d.ID)
					}
					if tt.adopt {
						adopt(s)
						checkSizes(t, s, map[reassemble.Hash]int64{d.ID: d.Size}, d.ID)
					}
					if tt.other {
						if err := s.Checkpoint(); err != nil {
							return err
						}
						o, err := Open(dir)
						if err != nil {
							return err
						}
						adopt(o)
						if err := o.Close(); err != nil {
							return err
						}
					}
					if tt.fail {
						return errFail
					}
					return nil
				})
				if tt.fail != errors.Is(err, errFail) {
					t.Fatal(err)
				}
				want := map[reassemble.Hash]int64{}
				if tt.wantBlob {
					want[d.ID] = d.Size
				}
				for range 2 {
					checkSizes(t, s, want, d.ID)
					if b, err := s.OpenBlob(d.ID); err == nil {
						all, err := io.ReadAll(b)
						b.Close()
						if err != nil || !bytes.Equal(all, data) {
							t.Errorf("blob reads back wrong (%v)", err)
						}
					} else if tt.wantBlob || !errors.Is(err, reassemble.ErrNotFound) {
						t.Errorf("OpenBlob: %v", err)
					}
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					if s, err = Open(dir); err != nil {
						t.Fatal(err)
					}
				}
				s.Close()
			})
		}
	}
}

// TestCheckpoint checks that a failed batch keeps what a checkpoint committed of it, row
// and file, and loses only what came after, also once the store is reopened.
func TestCheckpoint(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	blob := func(seed byte) reassemble.Digests {
		data := stream(seed, LargeBlob+1)
		dg := reassemble.NewDigester(reassemble.DefaultHash)
		dg.Write(data)
		d := dg.Sum()
		tf, _ := s.CreateTemp()
		tf.Write(data)
		if err := s.AdoptBlob(tf, d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	errFail := errors.New("fail")
	var kept, lost reassemble.Digests
	err = s.Batch(func() error {
		kept = blob(1)
		if err := s.Checkpoint(); err != nil {
			return err
		}
		lost = blob(2)
		return errFail
	})
	if !errors.Is(err, errFail) {
		t.Fatal(err)
	}
	if err := s.Checkpoint(); err != nil { // outside a batch: nothing to do
		t.Fatal(err)
	}
	for range 2 {
		checkSizes(t, s, map[reassemble.Hash]int64{kept.ID: kept.Size})
		if _, err := s.OpenBlob(lost.ID); !errors.Is(err, reassemble.ErrNotFound) {
			t.Errorf("blob after the checkpoint: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err = Open(dir); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
}

// TestLookupForPlanMany looks up more objects than SQLite takes variables, as a zip's members.
func TestLookupForPlanMany(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	hs := make([]reassemble.Hash, 40_000)
	for i := range hs {
		hs[i] = reassemble.Hash(sha256.Sum256([]byte{byte(i), byte(i >> 8)}))
	}
	if err := s.Batch(func() error { // the first, one past the limit, and the last
		for _, i := range []int{0, 32_766, 39_999} {
			if err := s.exec(`INSERT INTO blobs (id, size, zstd, data) VALUES (?, ?, 0, x'00')`, hs[i][:], i+1); err != nil {
				return err
			}
		}
		_, err := s.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.Target{ID: hs[35_000], Size: 1}, Op: "cat@1", Params: []byte("{}"), Inputs: []reassemble.InputSpec{}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sizes, recipes, err := s.LookupForPlan(hs)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[reassemble.Hash]int64{hs[0]: 1, hs[32_766]: 32_767, hs[39_999]: 40_000}; !maps.Equal(sizes, want) {
		t.Errorf("sizes of %d, want 3", len(sizes))
	}
	if len(recipes) != 1 || len(recipes[hs[35_000]]) != 1 {
		t.Errorf("recipes of %d, want 1", len(recipes))
	}
}

// TestWALCheckpoints: no commit folds the write-ahead log into store.db, which takes the
// write lock through an fsync of store.db; the background checkpoint does.
func TestWALCheckpoints(t *testing.T) {
	defer func(e time.Duration) { checkpointEvery = e }(checkpointEvery)
	for _, tt := range []struct {
		name   string
		every  time.Duration
		folded bool
	}{
		{"background checkpoint", 20 * time.Millisecond, true},
		{"commits alone", time.Hour, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkpointEvery = tt.every
			dir := t.TempDir()
			s, err := Init(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			size := func() int64 {
				fi, err := os.Stat(filepath.Join(dir, "store.db"))
				if err != nil {
					t.Fatal(err)
				}
				return fi.Size()
			}
			time.Sleep(100 * time.Millisecond) // Init's own writes are folded, or not
			before := size()
			for i := range 2000 {
				h := reassemble.Hash(sha256.Sum256([]byte{byte(i), byte(i >> 8)}))
				if err := s.Pin("test", []reassemble.Hash{h}, time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(200 * time.Millisecond)
			if folded := size() > before; folded != tt.folded {
				t.Errorf("store.db folded: %v, want %v", folded, tt.folded)
			}
		})
	}
}

// TestWALCut: writes that never pause do not have the log grow on and on, though there is
// always some reader, and one that stays holds up no write for long.
func TestWALCut(t *testing.T) {
	defer func(m int64, e time.Duration) { walMax, walEvery = m, e }(walMax, walEvery)
	walMax, walEvery = 1<<20, 5*time.Millisecond
	for _, reader := range []string{"none", "one after another", "stays"} {
		t.Run("reader: "+reader, func(t *testing.T) {
			s, err := Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			hold := func() *sql.Tx {
				tx, err := s.db.rd.Begin()
				if err != nil {
					t.Fatal(err)
				}
				var n int
				if err := tx.QueryRow(`SELECT count(*) FROM notes`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return tx
			}
			switch reader {
			case "stays":
				defer hold().Rollback()
			case "one after another": // overlapping
				stop := make(chan struct{})
				var wg sync.WaitGroup
				defer wg.Wait()
				defer close(stop)
				for range 3 {
					wg.Go(func() {
						for {
							select {
							case <-stop:
								return
							default:
							}
							tx, err := s.db.rd.Begin()
							if err != nil {
								t.Error(err)
								return
							}
							var n int
							if err := tx.QueryRow(`SELECT count(*) FROM settings`).Scan(&n); err != nil {
								t.Error(err)
							}
							time.Sleep(3 * time.Millisecond)
							tx.Rollback()
						}
					})
				}
			}
			var written, peak int64
			var slowest time.Duration
			val := strings.Repeat("x", 100<<10)
			for i := 0; written < 64<<20; i++ {
				start := time.Now()
				if err := s.AddNote("test", []string{fmt.Sprint(i, val)}); err != nil {
					t.Fatal(err)
				}
				slowest = max(slowest, time.Since(start))
				written += int64(len(val))
				if fi, err := os.Stat(s.db.wal); err == nil {
					peak = max(peak, fi.Size())
				}
			}
			t.Logf("log's peak %d MB, slowest write %v", peak>>20, slowest)
			if reader != "stays" && peak > 32<<20 {
				t.Errorf("the log grew to %d MB of %d written", peak>>20, written>>20)
			}
			if slowest > 5*time.Second {
				t.Errorf("a write took %v", slowest)
			}
			var n int
			if err := s.db.row(`SELECT count(*) FROM notes WHERE ns = 'test'`, nil, &n); err != nil || n != int(written/int64(len(val))) {
				t.Errorf("%d notes, %v", n, err)
			}
		})
	}
}

// TestSmallBlobsScale reads and compresses many small blobs (an ext4 image's files) from
// several goroutines at once: the process's zstd coders must not take them in turn.
func TestSmallBlobsScale(t *testing.T) {
	procs := runtime.GOMAXPROCS(0)
	if testing.Short() || procs < 4 {
		t.Skip("needs 4 CPUs")
	}
	const n = 512
	blobs := make([][]byte, n)
	ds := make([]reassemble.Digests, n)
	for i := range blobs {
		var b []byte
		for j := 0; len(b) < LargeBlob-1024; j++ {
			b = fmt.Appendf(b, "file %d line %d: %x\n", i, j, sha256.Sum256([]byte{byte(i), byte(j)}))
		}
		blobs[i] = b
		dg := reassemble.NewDigester(reassemble.DefaultHash)
		dg.Write(b)
		ds[i] = dg.Sum()
	}
	timed := func(each func(i int) error) time.Duration {
		start := time.Now()
		var g errgroup.Group
		g.SetLimit(procs)
		for i := range n {
			g.Go(func() error { return each(i) })
		}
		if err := g.Wait(); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	timed(func(i int) error {
		tf, _ := s.CreateTemp()
		tf.Write(blobs[i])
		return s.AdoptBlob(tf, ds[i])
	})
	// The encoder alone: storing is mostly SQLite and file writes, as slow with one encoder.
	encode := func(i int) error {
		zenc.EncodeAll(blobs[i], nil)
		return nil
	}
	read := func(i int) error {
		b, err := s.OpenBlob(ds[i].ID)
		if err != nil {
			return err
		}
		defer b.Close()
		got, err := io.ReadAll(b)
		if err == nil && !bytes.Equal(got, blobs[i]) {
			err = fmt.Errorf("blob %d: wrong bytes", i)
		}
		return err
	}

	// Against one coder at the same number of goroutines, not against one goroutine: other
	// programs' load then slows both sides.
	enc, dec := zenc, zdec
	defer func() { zenc, zdec = enc, dec }()
	enc1, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBetterCompression), zstd.WithWindowSize(1<<20), zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	dec1, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer dec1.Close()
	var one, own [2]time.Duration // encode, read; the fastest of the rounds
	for round := range 5 {
		for _, r := range []struct {
			enc  *zstd.Encoder
			dec  *zstd.Decoder
			best *[2]time.Duration
		}{{enc1, dec1, &one}, {enc, dec, &own}} {
			zenc, zdec = r.enc, r.dec
			for i, each := range []func(int) error{encode, read} {
				if d := timed(each); round == 0 || d < r.best[i] {
					r.best[i] = d
				}
			}
		}
	}
	for i, name := range []string{"encode", "read"} {
		speedup := float64(one[i]) / float64(own[i])
		t.Logf("%s: %.1fx as fast as with one coder", name, speedup)
		if speedup < 1.5 {
			t.Errorf("%s: %d goroutines go %.1fx as fast as with one coder", name, procs, speedup)
		}
	}
}

// TestSettings checks a store keeps the hash it was created with and its alias kinds.
func TestSettings(t *testing.T) {
	dir := t.TempDir()
	kinds := []reassemble.DigestKind{reassemble.KindCRC32, reassemble.KindMD5}
	s, err := InitWith(dir, Settings{Hash: reassemble.HashSHA256, Aliases: kinds})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err := Init(dir); err == nil {
		s.Close()
		t.Fatal("opened a SHA-256 store as a BLAKE3 one")
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.AliasKinds()
	if s.Identity() != reassemble.HashSHA256 || err != nil || !slices.Equal(got, kinds) {
		t.Errorf("identity %s, kinds %v, %v", s.Identity(), got, err)
	}
	if err := s.SetAliasKinds([]reassemble.DigestKind{"tiger"}); err == nil {
		t.Error("set an unknown alias kind")
	}
	fresh, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	got, _ = fresh.AliasKinds()
	opt, _ := fresh.OptionalAliasKinds()
	if fresh.Identity() != reassemble.DefaultHash || !slices.Equal(got, reassemble.DefaultAliasKinds()) || !slices.Equal(opt, reassemble.DefaultOptionalAliasKinds()) {
		t.Errorf("default store: %s, %v, optional %v", fresh.Identity(), got, opt)
	}
	if len(got)+len(opt) != len(reassemble.AllAliasKinds()) {
		t.Errorf("default kinds %v and optional %v are not every kind", got, opt)
	}
}

// Opening a store removes the temporary files of dead processes, and so does RemoveOrphans on
// one already open; read-only, a store removes nothing. Ends of a scratch lock's file stand for
// deaths: the kernel lets go of either alike.
func TestOrphans(t *testing.T) {
	flat := func(t *testing.T, dir string) (string, io.Closer) { // as versions before scratchDir
		f, err := createTemp(filepath.Join(dir, "tmp"), "blob-*")
		if err != nil {
			t.Fatal(err)
		}
		return f.Name(), f
	}
	scratch := func(t *testing.T, dir string) (string, io.Closer) { // not locked itself
		d, err := openScratch(dir)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(d.path, "reassemble-op-1")
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p, d.lock
	}
	journaled := func(t *testing.T, dir string) (string, io.Closer) {
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		j, err := s.Journal("k")
		if err != nil || j == nil {
			t.Fatal(j, err)
		}
		return j.(*journal).f.Name(), j
	}
	for _, tt := range []struct {
		name       string
		make       func(t *testing.T, dir string) (string, io.Closer)
		held       bool
		aged       time.Duration
		opening    bool // kept if a store is opened
		removing   bool // or RemoveOrphans called
		alsoRemove string
	}{
		{"orphan of an old version", flat, false, 2 * staleAfter, false, false, ""},
		{"held by an old version", flat, true, 2 * staleAfter, true, true, ""},
		{"new, not yet locked by an old version", flat, false, 0, true, true, ""},
		{"of a process just killed", scratch, false, 0, false, false, ""},
		{"of one killed long ago", scratch, false, 2 * staleAfter, false, false, ""},
		{"of a live one, not locked", scratch, true, 0, true, true, ""},
		{"of a live one, long unwritten", scratch, true, 2 * staleAfter, true, true, ""},
		{"of one killed as its directory went", scratch, false, 0, false, false, "lock"},
		{"of one killed as it opened", scratch, false, 0, false, false, "dir"},
		{"journal unused for long", journaled, false, 2 * journalTTL, false, true, ""},
		{"journal in use", journaled, true, 2 * journalTTL, true, true, ""},
		{"journal of a process gone", journaled, false, 0, true, true, ""},
	} {
		for _, how := range []string{"opening", "removing", "read-only"} {
			t.Run(tt.name+"/"+how, func(t *testing.T) {
				dir := t.TempDir()
				s, err := InitWith(dir, Settings{})
				if err != nil {
					t.Fatal(err)
				}
				if how != "removing" {
					s.Close()
				}
				name, closer := tt.make(t, dir)
				if tt.held {
					defer closer.Close()
				} else {
					closer.Close()
				}
				if tt.aged > 0 {
					old := time.Now().Add(-tt.aged)
					if err := os.Chtimes(name, old, old); err != nil {
						t.Fatal(err)
					}
				}
				run := filepath.Dir(name)
				switch tt.alsoRemove {
				case "lock":
					err = os.Remove(run + ".lock")
				case "dir":
					err = os.RemoveAll(run)
					name = run + ".lock"
				}
				if err != nil {
					t.Fatal(err)
				}
				kept := true
				switch how {
				case "opening":
					kept = tt.opening
					s, err = Open(dir)
				case "removing":
					kept = tt.removing
					err = s.RemoveOrphans()
				case "read-only":
					if s, err = OpenReadOnly(dir); err == nil {
						err = s.RemoveOrphans()
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				if _, err := os.Stat(name); (err == nil) != kept {
					t.Errorf("kept %v, want %v (%v)", err == nil, kept, err)
				}
				if strings.HasPrefix(filepath.Base(run), "run-") && !kept {
					if left, _ := filepath.Glob(run + "*"); len(left) > 0 {
						t.Errorf("left: %v", left)
					}
				}
			})
		}
	}
}

// Closed, a store leaves nothing in tmp, but for files a caller has yet to discard: those stay,
// whoever opens the store.
func TestCloseScratch(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	tf, err := s.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tf.Write(stream(7, LargeBlob)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	runtime.GC() // which closes a file nothing holds
	runtime.GC()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tf.(*tempFile).f.Name()); err != nil {
		t.Errorf("a file not discarded: %v", err)
	}
	if err := errors.Join(tf.Discard(), s.Close()); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	if s, err = Init(dir); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if left := files(t, filepath.Join(dir, "tmp")); len(left) > 0 {
		t.Errorf("left once closed: %v", left)
	}
}

// TestScratchMade makes scratch directories, several at once, each removing the dead's: none
// is taken for one between its lock's creation and its locking.
func TestScratchMade(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	var g errgroup.Group
	for range 8 {
		g.Go(func() error {
			for range 300 {
				d, err := openScratch(dir)
				if err != nil {
					return err
				}
				_, err = os.Stat(d.path)
				_, lerr := os.Stat(d.lock.Name())
				if err := errors.Join(err, lerr, d.close()); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		t.Error(err)
	}
	if left := files(t, filepath.Join(dir, "tmp")); len(left) > 0 {
		t.Errorf("left: %v", left)
	}
}

const scratchChild = "FSSTORE_TEST_SCRATCH_DIR"

// TestScratchKept has one process make files all the while, in every state they pass through,
// and this one open and close the store over and over, several at once: none is lost.
func TestScratchKept(t *testing.T) {
	if dir := os.Getenv(scratchChild); dir != "" {
		makeScratch(t, dir)
		return
	}
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestScratchKept$", "-test.v")
	cmd.Env = append(os.Environ(), scratchChild+"="+dir)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var opens atomic.Int64
	var g errgroup.Group
	stop := make(chan struct{})
	for range 4 {
		g.Go(func() error {
			for {
				select {
				case <-stop:
					return nil
				default:
				}
				o, err := Open(dir)
				if err != nil {
					return err
				}
				opens.Add(1)
				p := filepath.Join(o.TempDir(), "x")
				err = os.WriteFile(p, nil, 0o600)
				if err == nil {
					err = o.RemoveOrphans()
				}
				if err := errors.Join(err, os.Remove(p), o.Close()); err != nil {
					return err
				}
			}
		})
	}
	err = <-done
	close(stop)
	if gerr := g.Wait(); gerr != nil {
		t.Error(gerr)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out.Bytes())
	}
	if n := opens.Load(); n < 20 {
		t.Errorf("opened only %d times beside it", n)
	} else {
		t.Logf("opened %d times beside it", n)
	}
}

// makeScratch is TestScratchKept's other process.
func makeScratch(t *testing.T, dir string) {
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old := time.Now().Add(-time.Hour)
	for i, end := 0, time.Now().Add(3*time.Second); time.Now().Before(end); i++ {
		// Closed, and unwritten for long, as one about to be renamed into place may be.
		p := filepath.Join(s.TempDir(), "closed")
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
		data := binary.LittleEndian.AppendUint64(stream(8, LargeBlob), uint64(i))
		tf, err := s.CreateTemp()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tf.Write(data); err != nil {
			t.Fatal(err)
		}
		d := reassemble.DefaultHash.Digests(data)
		if err := s.AdoptBlob(tf, d); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(s.blobPath(d.ID)); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}

// A journal reads back what was appended, in order, up to a record a crash tore; Keep drops
// what follows the records kept, and another use cannot open it meanwhile.
func TestJournal(t *testing.T) {
	for _, tt := range []struct {
		name string
		// steps act on the journal opened afresh for each, in turn: "+x" appends x after
		// what was read, "keep:n" reads n and keeps them, "torn" writes half a record,
		// "remove" removes it.
		steps []string
		want  []string // what a last open reads
	}{
		{"appended across opens", []string{"+a", "+b", "+c"}, []string{"a", "b", "c"}},
		{"a torn record dropped", []string{"+a", "torn", "+b"}, []string{"a", "b"}},
		{"kept, the rest dropped", []string{"+a", "+b", "+c", "keep:1", "+d"}, []string{"a", "d"}},
		{"removed", []string{"+a", "remove"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := InitWith(t.TempDir(), Settings{})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			open := func() reassemble.Journal {
				j, err := s.Journal("rankflate-x")
				if err != nil || j == nil {
					t.Fatal(j, err)
				}
				return j
			}
			readAll := func(j reassemble.Journal) []string {
				var got []string
				for {
					rec, err := j.Next()
					if err != nil {
						return got
					}
					got = append(got, string(rec))
				}
			}
			for _, step := range tt.steps {
				j := open()
				if again, err := s.Journal("rankflate-x"); again != nil || err != nil {
					t.Fatalf("%s: opened twice (%v)", step, err)
				}
				switch {
				case step == "torn":
					readAll(j)
					jj := j.(*journal)
					jj.f.Seek(0, io.SeekEnd)
					jj.f.Write([]byte{9, 'x'})
				case step == "remove":
					if err := j.Remove(); err != nil {
						t.Fatal(err)
					}
					continue
				case strings.HasPrefix(step, "keep:"):
					var n int
					fmt.Sscan(step[5:], &n)
					for range n {
						j.Next()
					}
					if err := j.Keep(n); err != nil {
						t.Fatal(err)
					}
				default:
					readAll(j)
					if err := j.Append([]byte(step[1:])); err != nil {
						t.Fatal(err)
					}
				}
				j.Close()
			}
			j := open()
			defer j.Close()
			if got := readAll(j); !slices.Equal(got, tt.want) {
				t.Errorf("read %q, want %q", got, tt.want)
			}
		})
	}
}

// TestWritesBesideBatches writes outside any batch while batches begin, write and commit on
// other goroutines: a write that took the one connection's turn as a batch began must not
// leave the two waiting on each other.
func TestWritesBesideBatches(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const writers = 8
	done := make(chan error, writers+1)
	deadline := time.Now().Add(2 * time.Second)
	for w := range writers {
		go func() {
			var err error
			for i := 0; err == nil && time.Now().Before(deadline); i++ {
				err = s.Pin(fmt.Sprint("plain", w), []reassemble.Hash{{byte(i), byte(i >> 8)}}, time.Now().Add(time.Hour))
			}
			done <- err
		}()
	}
	go func() {
		var err error
		for i := 0; err == nil && time.Now().Before(deadline); i++ {
			err = s.Batch(func() error {
				for j := range 4 {
					if err := s.AddNote("batch", []string{fmt.Sprint(i, j)}); err != nil {
						return err
					}
					if err := s.Checkpoint(); err != nil {
						return err
					}
				}
				return nil
			})
		}
		done <- err
	}()
	for range writers + 1 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("writes and batches waiting on each other")
		}
	}
}

// TestTotalsLegacy opens a store made before stored sizes were kept: its totals say they are
// incomplete, not a wrong number; StoredSizes still stats; and a backfill makes them equal
// the stat walk, after which new blobs and deletes keep them so.
func TestTotalsLegacy(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[reassemble.Hash]int64{}
	var big reassemble.Hash
	for i, data := range [][]byte{[]byte("small"), stream(1, LargeBlob+5), bytes.Repeat([]byte("archive "), LargeBlob)} {
		tf, _ := s.CreateTemp()
		tf.Write(data)
		dg := reassemble.NewDigester(reassemble.DefaultHash)
		dg.Write(data)
		d := dg.Sum()
		if err := s.AdoptBlob(tf, d); err != nil {
			t.Fatal(err)
		}
		want[d.ID] = d.Size
		if i == 1 {
			big = d.ID
		}
	}
	// Back to the old layout: no column, no totals, every anchor key indexed.
	for _, q := range []string{`DROP TRIGGER totals_insert`, `DROP TRIGGER totals_delete`, `DROP TRIGGER totals_update`, `DROP TABLE totals`, `DROP INDEX blobs_sizes; DROP INDEX blobs_files; ALTER TABLE blobs DROP COLUMN stored`,
		`CREATE TABLE anchors (key INTEGER NOT NULL, id BLOB NOT NULL, PRIMARY KEY (key, id)) WITHOUT ROWID`, `CREATE INDEX anchors_id ON anchors (id)`, `INSERT INTO anchors VALUES (1, x'00')`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var old int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name IN ('anchors', 'anchors_id')`).Scan(&old); err != nil || old != 0 {
		t.Errorf("the full anchor index is left: %d, %v", old, err)
	}
	got, err := s.Totals()
	if err != nil || got.Blobs != 3 || got.Unknown != 3 || !got.Incomplete() || got.Stored != 0 {
		t.Fatalf("legacy totals %+v, %v", got, err)
	}
	var walked int64
	if err := s.StoredSizes(func(_ reassemble.Hash, n int64) error { walked += n; return nil }); err != nil {
		t.Fatal(err)
	}
	// CountStats and StoredSizesOf stat what they lack too.
	var of int64
	hs := slices.Collect(maps.Keys(want))
	if err := s.StoredSizesOf(context.Background(), hs, func(_ reassemble.Hash, n int64) error { of += n; return nil }); err != nil || of != walked {
		t.Errorf("stored sizes of all: %d (%v); stat walk %d", of, err, walked)
	}
	if c, err := s.CountStats(context.Background(), reassemble.StatsQuery{}); err != nil || c.Stored != walked || c.Blobs != 3 {
		t.Errorf("counted %+v (%v); stat walk %d", c, err, walked)
	}
	if err := s.BackfillTotals(); err != nil {
		t.Fatal(err)
	}
	checkTotals(t, s, want)
	if got, _ := s.Totals(); got.Stored != walked || got.Incomplete() {
		t.Errorf("after backfill %+v, stat walk %d", got, walked)
	}
	if err := s.TrashBlob(big, "test"); err != nil {
		t.Fatal(err)
	}
	delete(want, big)
	checkTotals(t, s, want)
}

// TestCountStats counts blobs at the ends of eachRange's ranges, in a file and in the row, in a
// store with sizesSchema's indexes, one from before them, and that one once BackfillTotals has
// made them. Only there do the counts not read the rows.
func TestCountStats(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const syn, real = "syn", "real"
	ends := []reassemble.Hash{{}, {0x03}, {0x04}, {0x7f}, {0x80}, {0xfb}, {0xfc}, {0xff}}
	for i := range ends {
		if i%2 == 1 {
			for j := 1; j < len(ends[i]); j++ {
				ends[i][j] = 0xff
			}
		}
	}
	for i, h := range ends { // of 100 bytes, 10 stored
		data := any([]byte("0123456789"))
		if i < 3 {
			data = nil
		}
		if err := s.exec(`INSERT INTO blobs (id, size, zstd, data, stored) VALUES (?, 100, 0, ?, 10)`, h[:], data); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(s.AddPath("a", h), s.AddPath("b", h)); err != nil {
			t.Fatal(err)
		}
	}
	first, last := ends[0], ends[len(ends)-1]
	if err := errors.Join(
		s.AddNote(syn, []string{first.String(), last.String(), ends[3].String()}),
		s.AddNote(real, []string{ends[3].String()}),
		s.AddAliases(ends[1], 100, []reassemble.Alias{{Kind: reassemble.KindMD5, Digest: []byte("a")}}),
		s.AddTried(ends[2], "#delta", []string{""}),
	); err != nil {
		t.Fatal(err)
	}
	q := reassemble.StatsQuery{Synthetic: syn, Real: real, TriedKind: "#delta", MinSize: 4, MaxSize: 100}
	want := reassemble.StatsCounts{Objects: 8, Blobs: 8, BlobBytes: 800, Stored: 80, Synthetic: 2, SyntheticBlobs: 2, SyntheticStored: 20, NoAliases: 5, Unpacked: 7}
	for _, tt := range []struct {
		name  string
		do    func() error
		sized bool
	}{
		{"new", func() error { return nil }, true},
		{"from before", func() error { return s.exec(`DROP INDEX blobs_sizes; DROP INDEX blobs_files`) }, false},
		{"backfilled", s.BackfillTotals, true},
		{"backfilled again", s.BackfillTotals, true},
	} {
		if err := tt.do(); err != nil {
			t.Fatal(tt.name, err)
		}
		if sized, err := s.sized(t.Context()); err != nil || sized != tt.sized {
			t.Errorf("%s: sized %v (%v)", tt.name, sized, err)
		}
		if got, err := s.CountStats(t.Context(), q); err != nil || got != want {
			t.Errorf("%s: counted %+v (%v)\nwant %+v", tt.name, got, err, want)
		}
		var of int64
		if err := s.StoredSizesOf(t.Context(), ends, func(_ reassemble.Hash, n int64) error { of += n; return nil }); err != nil || of != 80 {
			t.Errorf("%s: stored sizes of all: %d (%v)", tt.name, of, err)
		}
	}
}

// TestMembers keeps the member index at each container's first recipe with entries, by ID,
// through recipes added and deleted, objects forgotten, and a store from before the index.
func TestMembers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a#b%41c") // what a URI would cut or decode
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	h := func(b byte) reassemble.Hash { return reassemble.Hash{b, 0xab, 0xcd} }
	ct, a, b, c := h(1), h(2), h(3), h(4)
	recipe := func(params string, entries map[string]reassemble.Hash) *reassemble.Recipe {
		r := &reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: ct, Size: 10}, Op: "splice@1", Params: []byte(params), Meta: &reassemble.Meta{}}
		for _, p := range slices.Sorted(maps.Keys(entries)) {
			r.Meta.Entries = append(r.Meta.Entries, reassemble.Entry{Input: len(r.Inputs), Path: p})
			r.Inputs = append(r.Inputs, reassemble.RefTo(entries[p], int64(len(p)))) // sizes apart
		}
		return r
	}
	rA := recipe(`{"a":1}`, map[string]reassemble.Hash{"Dir/Alpha.txt": a, "beta": b})
	rB := recipe(`{"b":2}`, map[string]reassemble.Hash{"gamma": c})
	idA, _ := rA.ID()
	idB, _ := rB.ID()
	first, second := rA, rB
	firstID := idA
	if bytes.Compare(idB[:], idA[:]) < 0 {
		first, second, firstID = rB, rA, idB
	}
	listed := func(r *reassemble.Recipe) []string {
		var out []string
		for _, m := range reassemble.FirstMembers([]*reassemble.Recipe{r}) {
			out = append(out, m.Path)
		}
		return out
	}
	put := func(r *reassemble.Recipe) func() error { return func() error { _, err := s.PutRecipe(r); return err } }
	if err := s.SetRef("Release/One", ct); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		do   func() error
		want []string // paths listed, sorted
	}{
		{"a recipe", put(rA), listed(rA)},
		{"another of it: the first by ID", put(rB), listed(first)},
		{"the first deleted", func() error { return s.TrashRecipe(ct, firstID, "test") }, listed(second)},
		{"a recipe with no entries", put(&reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: h(9), Size: 1}, Op: "splice@1", Params: []byte(`{}`), Inputs: []reassemble.InputSpec{reassemble.RefTo(a, 5)}}), listed(second)},
		{"forgotten", func() error { return s.Forget([]reassemble.Hash{ct}) }, nil},
		{"both again", func() error {
			s.TrashRecipe(ct, idA, "test")
			s.TrashRecipe(ct, idB, "test")
			return errors.Join(put(rA)(), put(rB)())
		}, listed(first)},
		// As made before the index: filled from the recipes on opening.
		{"from before the index", func() error {
			for _, q := range []string{`DROP TABLE listings`, `DROP TRIGGER listings_recipe_insert`, `DROP TRIGGER listings_recipe_delete`, `DROP TRIGGER listings_recipe_update`, `DROP TRIGGER members_insert`, `DROP TRIGGER members_delete`, `DROP TABLE member_paths`, `DROP TABLE members`,
				`DROP TRIGGER refs_name_insert`, `DROP TRIGGER refs_name_delete`, `DROP TRIGGER ref_names_insert`, `DROP TRIGGER ref_names_delete`, `DROP TABLE ref_name_trigrams`, `DROP TABLE ref_names`} {
				if _, err := s.db.Exec(q); err != nil {
					return err
				}
			}
			if err := s.Close(); err != nil {
				return err
			}
			s, err = Open(dir)
			return err
		}, listed(first)},
		{"from before listings", func() error {
			// Reopened above, it makes this index in the background.
			for n, end := 0, time.Now().Add(20*time.Second); n == 0; time.Sleep(time.Millisecond) {
				if err := s.db.row(`SELECT count(*) FROM sqlite_master WHERE name = 'members_path'`, nil, &n); err != nil {
					return err
				}
				if n == 0 && time.Now().After(end) {
					return errors.New("members_path is not made")
				}
			}
			for _, q := range beforeListings {
				if _, err := s.db.Exec(q); err != nil {
					return fmt.Errorf("%s: %w", q, err)
				}
			}
			if err := s.Close(); err != nil {
				return err
			}
			s, err = Open(dir)
			return err
		}, listed(first)},
		// As SetRef once left it, moving a ref.
		{"a stale ref name indexed", func() error {
			if _, err := s.db.Exec(`INSERT INTO ref_name_trigrams (rowid, name) VALUES (1000, 'Release/One')`); err != nil {
				return err
			}
			if err := s.Close(); err != nil {
				return err
			}
			s, err = Open(dir)
			return err
		}, listed(first)},
	}
	for _, tt := range tests {
		if err := tt.do(); err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if _, err := s.db.Exec(`INSERT INTO ref_name_trigrams (ref_name_trigrams, rank) VALUES ('integrity-check', 1)`); err != nil {
			t.Errorf("%s: ref names' index: %v", tt.name, err)
		}
		var got []string
		if err := s.MembersMatching(reassemble.MemberQuery{MaxSize: -1}, func(m reassemble.Membership) bool { got = append(got, m.Path); return true }); err != nil {
			t.Fatal(err)
		}
		slices.Sort(got)
		if !slices.Equal(got, tt.want) {
			t.Fatalf("%s: listed %q, want %q", tt.name, got, tt.want)
		}
		listtest.Check(t, s)
	}

	// Queries, on what the last step left: rA's or rB's members, and refs: one from before the
	// migration, one set after it twice.
	for _, n := range []string{"Release/Two", "Release/Two", "Été"} {
		if err := s.SetRef(n, ct); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO ref_name_trigrams (ref_name_trigrams, rank) VALUES ('integrity-check', 1)`); err != nil {
		t.Errorf("ref names' index, a ref set twice: %v", err)
	}
	member, path := c, "gamma"
	if first == rA {
		member, path = a, "Dir/Alpha.txt"
	}
	matches := func(sub string) (n int) {
		s.MembersMatching(reassemble.MemberQuery{Sub: sub, MaxSize: -1}, func(reassemble.Membership) bool { n++; return true })
		return n
	}
	// Sizes are path lengths: in a range, and largest first with no substring.
	sized := func(sub string, min, max int64) (paths []string) {
		s.MembersMatching(reassemble.MemberQuery{Sub: sub, MinSize: min, MaxSize: max}, func(m reassemble.Membership) bool {
			if m.Size != int64(len(m.Path)) {
				t.Errorf("%s: size %d", m.Path, m.Size)
			}
			paths = append(paths, m.Path)
			return true
		})
		return paths
	}
	all := listed(first)
	slices.SortFunc(all, func(a, b string) int { return len(b) - len(a) })
	refs := func(sub string) (n int) {
		s.RefsMatching(sub, func(string, reassemble.Hash) bool { n++; return true })
		return n
	}
	ms, err := s.MembershipsOf(member)
	ids, ierr := s.IDsWithPrefix(member.String()[:7], 10)
	refIDs, rerr := s.IDsWithPrefix(ct.String()[:8], 10)
	switch {
	case err != nil || len(ms) != 1 || ms[0].Container != ct || ms[0].Path != path:
		t.Errorf("memberships of %s: %+v, %v", path, ms, err)
	case matches(strings.ToUpper(path[1:5])) != 1 || matches(path[:2]) != 1 || matches("zzz") != 0:
		t.Errorf("matching %q: case ignored, trigram and short", path)
	case !slices.Equal(sized("", 0, -1), all) || len(sized("", int64(len(path)), int64(len(path)))) != 1 || len(sized(path[1:5], int64(len(path))+1, -1)) != 0 || len(sized(path[:2], 0, int64(len(path)))) != 1:
		t.Errorf("by size: %q", sized("", 0, -1))
	case refs("release/o") != 1 || refs("ELEASE") != 2 || refs("/t") != 1 || refs("nope") != 0 || refs("ét") != 1 || refs("ÉTÉ") != 1 || refs("è") != 0:
		t.Error("refs matching")
	case ierr != nil || !slices.Equal(ids, []reassemble.Hash{member}) || rerr != nil || !slices.Equal(refIDs, []reassemble.Hash{ct}):
		t.Errorf("ids with a member's prefix %v (%v), a ref's %v (%v)", ids, ierr, refIDs, rerr)
	}
}

// TestReadsBesideBegin checks that a read of rows a batch has not written does not queue
// behind a begin waiting for the batch's statements to drain.
func TestReadsBesideBegin(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	data := []byte("small blob")
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(data)
	d := dg.Sum()
	tf, _ := s.CreateTemp()
	tf.Write(data)
	if err := s.AdoptBlob(tf, d); err != nil {
		t.Fatal(err)
	}
	err = s.Batch(func() error {
		b := s.db.ambient.Load()
		b.stmtMu.RLock() // a read running inside SQLite
		begun := make(chan error, 1)
		go func() { begun <- s.db.begin(b) }()
		time.Sleep(50 * time.Millisecond) // begin waits for stmtMu.Lock
		read := make(chan error, 1)
		go func() {
			bl, err := s.OpenBlob(d.ID)
			if err == nil {
				bl.Close()
			}
			read <- err
		}()
		select {
		case err = <-read:
		case <-time.After(5 * time.Second):
			err = errors.New("read waited behind begin")
		}
		b.stmtMu.RUnlock()
		if berr := <-begun; err == nil {
			err = berr
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRecipesDecodedOnce checks a recipe read again, through another handle on the store, is
// the one decoded before, not decoded again.
func TestRecipesDecodedOnce(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write([]byte("xy"))
	r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()), Op: "cat@1",
		Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{{Data: []byte("x")}, {Data: []byte("y")}}}
	if _, err := s.PutRecipe(r); err != nil {
		t.Fatal(err)
	}
	first, err := s.Recipes(r.Target.ID)
	if err != nil || len(first) != 1 {
		t.Fatal(first, err)
	}
	again, err := other.Recipes(r.Target.ID)
	if err != nil || len(again) != 1 {
		t.Fatal(again, err)
	}
	if first[0] != again[0] {
		t.Error("the recipe was decoded again")
	}
	// The same recipe in another store, with Meta of its own (which its ID leaves out).
	third, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	m := *r
	m.Meta = &reassemble.Meta{Analyzer: "other@1"}
	if _, err := third.PutRecipe(&m); err != nil {
		t.Fatal(err)
	}
	got, err := third.Recipes(r.Target.ID)
	if err != nil || len(got) != 1 || got[0].Meta == nil || got[0].Meta.Analyzer != "other@1" {
		t.Errorf("another store's row reads as %v (%v)", got, err)
	}
}

// TestRecipeSummaries checks the summaries are what decoding each recipe whole gives, in
// AllRecipes' order, over chunks decoded apart, and that an error from fn ends the walk.
func TestRecipeSummaries(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := range 700 {
		content := fmt.Appendf(nil, "object %d", i)
		dg := reassemble.NewDigester(reassemble.DefaultHash)
		dg.Write(content)
		ref := reassemble.NewDigester(reassemble.DefaultHash)
		ref.Write(content[1:])
		r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(dg.Sum()), Op: "cat@1",
			Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{{Data: content[:1]}, reassemble.RefTo(ref.Sum().ID, int64(len(content)-1))}}
		if i%3 == 0 {
			r.Meta = &reassemble.Meta{Analyzer: "pkg@1", Entries: []reassemble.Entry{{Input: 1, Path: fmt.Sprint("p", i), Kind: "k"}}}
		}
		if _, err := s.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
	}
	// Before AllRecipes, which leaves them decoded whole.
	var got []*reassemble.RecipeSummary
	var total int64
	if err := s.RecipeSummaries(t.Context(), func(n int64) { total = n }, func(r *reassemble.RecipeSummary) error { got = append(got, r); return nil }); err != nil {
		t.Fatal(err)
	}
	var want []*reassemble.RecipeSummary
	if err := s.AllRecipes(func(r *reassemble.Recipe) error {
		id, err := r.ID()
		want = append(want, r.Summary(id))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if total != int64(len(want)) || !reflect.DeepEqual(got, want) {
		t.Errorf("summaries (%d of total %d) differ from the recipes' (%d)", len(got), total, len(want))
	}
	errStop := errors.New("stop")
	n := 0
	err = s.RecipeSummaries(t.Context(), func(int64) {}, func(*reassemble.RecipeSummary) error {
		if n++; n == 300 {
			return errStop
		}
		return nil
	})
	if !errors.Is(err, errStop) || n != 300 {
		t.Errorf("stopped at %d with %v", n, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n = 0
	err = s.RecipeSummaries(ctx, func(int64) {}, func(*reassemble.RecipeSummary) error { n++; cancel(); return nil })
	if !errors.Is(err, context.Canceled) || n > 256 {
		t.Errorf("cancelled, ended after %d with %v", n, err)
	}
}

// TestBesideAnother runs two handles on one store at once, as two processes are: a lookup
// never misses an object that is a blob or a recipe's target at every commit, and neither
// handle's tried keys are lost to the other's.
func TestBesideAnother(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	o, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	data := []byte("x")
	d := s.Identity().Digests(data)
	r := &reassemble.Recipe{Schema: 1, Target: reassemble.Target{ID: d.ID, Size: d.Size}, Op: "splice@1", Params: []byte(`{}`), Inputs: []reassemble.InputSpec{reassemble.RefTo(reassemble.Hash{1}, 1)}}
	id, err := r.ID()
	if err != nil {
		t.Fatal(err)
	}
	adopt := func() error {
		tf, _ := o.CreateTemp()
		tf.Write(data)
		return o.AdoptBlob(tf, d)
	}
	if err := adopt(); err != nil {
		t.Fatal(err)
	}
	const n = 300
	var want []string
	for i := range n {
		want = append(want, fmt.Sprintf("o%03d", i), fmt.Sprintf("s%03d", i))
	}
	slices.Sort(want)
	var wg sync.WaitGroup
	var done atomic.Bool
	wg.Go(func() {
		defer done.Store(true)
		for i := range n {
			if err := errors.Join(
				o.Batch(func() error { _, err := o.PutRecipe(r); return errors.Join(err, o.TrashBlob(d.ID, "test")) }),
				o.Batch(func() error { return errors.Join(adopt(), o.TrashRecipe(d.ID, id, "test")) }),
				o.AddTried(d.ID, "k", []string{fmt.Sprintf("o%03d", i)})); err != nil {
				t.Error(err)
				return
			}
		}
	})
	wg.Go(func() {
		for i := range n {
			if err := s.AddTried(d.ID, "k", []string{fmt.Sprintf("s%03d", i)}); err != nil {
				t.Error(err)
				return
			}
		}
	})
	lookups, missed := 0, 0
	for ; !done.Load(); lookups++ {
		sizes, recipes, err := s.LookupForPlan([]reassemble.Hash{d.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(sizes)+len(recipes) == 0 {
			missed++
		}
	}
	wg.Wait()
	if missed > 0 {
		t.Errorf("%d of %d lookups found neither blob nor recipe", missed, lookups)
	}
	if got, err := s.Tried(d.ID, "k"); err != nil || !slices.Equal(got, want) {
		t.Errorf("%d tried keys (%v), want %d", len(got), err, len(want))
	}
}

// Tests hold a read open beside others, which on one core has the only connection.
func init() { readConns = max(readConns, 4) }

// TestCloseBesideReader checks that another process's open read does not hold up Close.
func TestCloseBesideReader(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	o, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	tx, err := o.db.rd.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM refs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	h := reassemble.Hash{1}
	if err := s.SetRef("a", h); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Close waits for the reader")
	}
	if got, err := o.Ref("a"); err != nil || got != h {
		t.Errorf("ref after Close: %v, %v", got, err)
	}
}

// PlanChanges names what commits of this process changed between two generations, and says
// it does not know if another process's, or a rollback, is among them.
func TestPlanChanges(t *testing.T) {
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	put := func(st reassemble.Store, b string) reassemble.Hash {
		t.Helper()
		f, err := st.CreateTemp()
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte(b))
		d := st.Identity().Digests([]byte(b))
		if err := st.AdoptBlob(f, d); err != nil {
			t.Fatal(err)
		}
		return d.ID
	}
	first := put(s, "first")
	errBack := errors.New("back")
	for _, tt := range []struct {
		name   string
		change func() []reassemble.Hash // what it changed
		known  bool
	}{
		{"nothing", func() []reassemble.Hash { return nil }, true},
		{"a note", func() []reassemble.Hash { s.AddNote("ns", []string{"v"}); return nil }, true},
		{"a blob stored again", func() []reassemble.Hash { put(s, "first"); return nil }, true},
		{"two blobs, one deleted", func() []reassemble.Hash {
			hs := []reassemble.Hash{put(s, "a"), put(s, "b"), first}
			s.TrashBlob(first, "test")
			return hs
		}, true},
		{"a batch, checkpointed", func() (hs []reassemble.Hash) {
			if err := s.BatchScope(func(v reassemble.Store) error {
				before, _ := s.Generation()
				hs = append(hs, put(v, "c"))
				if g, _ := s.Generation(); g != before || s.Uncommitted() || !v.(*Store).Uncommitted() {
					t.Errorf("uncommitted: the store at %v from %v", g, before)
				}
				if err := v.(*Store).Checkpoint(); err != nil {
					return err
				}
				hs = append(hs, put(v, "d"))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			return hs
		}, true},
		{"a batch rolled back", func() []reassemble.Hash {
			s.BatchScope(func(v reassemble.Store) error { put(v, "e"); return errBack })
			return nil
		}, false},
		{"another process's", func() []reassemble.Hash { put(s, "f"); put(other, "g"); put(s, "h"); return nil }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			from, err := s.Generation()
			if err != nil {
				t.Fatal(err)
			}
			want := map[reassemble.Hash]bool{}
			for _, h := range tt.change() {
				want[h] = true
			}
			to, err := s.Generation()
			if err != nil {
				t.Fatal(err)
			}
			hs, ok := s.PlanChanges(from, to)
			got := map[reassemble.Hash]bool{}
			for _, h := range hs {
				got[h] = true
			}
			if ok != tt.known || ok && !maps.Equal(got, want) {
				t.Errorf("%v, known %v; want %v, %v", got, ok, want, tt.known)
			}
		})
	}
}

// TestWanted: an open batch is told when it holds up another writer,
// and not again of one its commit let in.
func TestWanted(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	told := func(v *Store) bool {
		select {
		case <-v.Wanted():
			return true
		case <-time.After(100 * time.Millisecond):
			return false
		}
	}
	add := func(v reassemble.Store, key string) {
		if err := v.AddPath(key, reassemble.Hash{1}); err != nil {
			t.Error(err)
		}
	}
	if err := s.BatchScope(func(v reassemble.Store) error {
		b := v.(*Store)
		if held, _ := b.Turn(); held != 0 {
			t.Errorf("held for %v before it wrote", held)
		}
		add(b, "a")
		if told(b) { // 100 ms on
			t.Error("told with no one waiting")
		}
		if held, idle := b.Turn(); idle < 100*time.Millisecond || held < idle {
			t.Errorf("held for %v, idle for %v", held, idle)
		}
		done := make(chan struct{})
		go func() { add(s, "b"); close(done) }()
		if !told(b) {
			t.Error("not told of a writer that waits")
		}
		if err := b.Checkpoint(); err != nil {
			return err
		}
		if held, _ := b.Turn(); held != 0 {
			t.Errorf("held for %v once committed", held)
		}
		<-done
		add(b, "c")
		if held, _ := b.Turn(); held == 0 || held >= 100*time.Millisecond {
			t.Errorf("held for %v since it wrote again", held)
		}
		if told(b) {
			t.Error("told of a writer that is done")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

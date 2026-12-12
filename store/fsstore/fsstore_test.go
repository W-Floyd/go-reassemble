package fsstore

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func stream(seed byte, n int) []byte {
	b := make([]byte, 0, n+32)
	for i := 0; len(b) < n; i++ {
		h := sha256.Sum256([]byte{seed, byte(i), byte(i >> 8), byte(i >> 16)})
		b = append(b, h[:]...)
	}
	return b[:n]
}

func TestBlobs(t *testing.T) {
	text := func(n int) []byte { return bytes.Repeat([]byte("firmware block "), n/15+1)[:n] }
	tests := []struct {
		name       string
		data       []byte
		compressed bool
	}{
		{"empty", nil, false},
		{"one byte", []byte{7}, false},
		{"small text", text(LargeBlob - 1), true},
		{"small random", stream(3, LargeBlob-1), false},
		{"large text", text(LargeBlob), true},
		{"text under a frame", text(chunkSize - 1), true},
		{"text one frame", text(chunkSize), true},
		{"text frames and a tail", text(2*chunkSize + chunkSize/2), true},
		{"random", stream(1, chunkSize+100), false},
		{"half random", append(stream(2, chunkSize), text(chunkSize)...), true},
		// Past 2*sampleFrames frames: judged from samples before compressing.
		{"large random", stream(4, 20*chunkSize), false},
		{"large text", text(20 * chunkSize), true},
	}
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tf, err := s.CreateTemp()
			if err != nil {
				t.Fatal(err)
			}
			dg := reassemble.NewDigester()
			// In pieces, so a blob over LargeBlob moves from memory to a file partway.
			for p := tt.data; len(p) > 0; p = p[min(len(p), 1000):] {
				if _, err := io.MultiWriter(tf, dg).Write(p[:min(len(p), 1000)]); err != nil {
					t.Fatal(err)
				}
			}
			d := dg.Sum()
			if err := s.AdoptBlob(tf, d); err != nil {
				t.Fatal(err)
			}
			if got := compressed(t, s, d.SHA256); got != tt.compressed {
				t.Errorf("stored compressed: %v, want %v", got, tt.compressed)
			}
			if _, err := os.Stat(s.blobPath(d.SHA256) + map[bool]string{true: zstSuffix}[tt.compressed]); (err == nil) != (len(tt.data) >= LargeBlob) {
				t.Errorf("stored as a file: %v, want %v", err == nil, len(tt.data) >= LargeBlob)
			}
			b, err := s.OpenBlob(d.SHA256)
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
			// Reads that start, end and straddle frame boundaries.
			for _, off := range []int64{0, 1, chunkSize - 3, chunkSize, chunkSize + 7, int64(len(tt.data)) - 2} {
				if off < 0 || off >= int64(len(tt.data)) {
					continue
				}
				p := make([]byte, 10)
				n, err := b.ReadAt(p, off)
				want := tt.data[off:min(off+10, int64(len(tt.data)))]
				if !bytes.Equal(p[:n], want) || (n < len(p) && err != io.EOF) {
					t.Errorf("ReadAt(%d) = %d bytes, %v", off, n, err)
				}
			}
			if tt.compressed && len(tt.data) >= LargeBlob {
				if _, err := exec.LookPath("zstd"); err == nil {
					out, err := exec.Command("zstd", "-d", "-c", s.blobPath(d.SHA256)+zstSuffix).Output()
					if err != nil || !bytes.Equal(out, tt.data) {
						t.Errorf("zstd -d does not read the blob back (%v)", err)
					}
				}
			}
		})
	}
	var n int
	if err := s.Blobs(func(reassemble.Hash, int64) error { n++; return nil }); err != nil || n != len(tests) {
		t.Errorf("Blobs listed %d, want %d (%v)", n, len(tests), err)
	}
	if left, _ := filepath.Glob(filepath.Join(s.TempDir(), "*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

func compressed(t *testing.T, s *Store, h reassemble.Hash) bool {
	var z bool
	if err := s.db.QueryRow(`SELECT zstd FROM blobs WHERE sha256 = ?`, h[:]).Scan(&z); err == nil {
		return z
	}
	_, err := os.Stat(s.blobPath(h) + zstSuffix)
	return err == nil
}

// TestBatch checks that a large blob's file follows the batch it was deleted in.
func TestBatch(t *testing.T) {
	data := stream(9, LargeBlob+1)
	errFail := errors.New("fail")
	tests := []struct {
		name     string
		readopt  bool
		fail     bool
		wantBlob bool
	}{
		{"deleted, committed", false, false, false},
		{"deleted, rolled back", false, true, true},
		{"deleted then adopted again", true, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			adopt := func() reassemble.Hash {
				tf, _ := s.CreateTemp()
				dg := reassemble.NewDigester()
				io.MultiWriter(tf, dg).Write(data)
				d := dg.Sum()
				if err := s.AdoptBlob(tf, d); err != nil {
					t.Fatal(err)
				}
				return d.SHA256
			}
			h := adopt()
			err = s.Batch(func() error {
				if err := s.DeleteBlob(h); err != nil {
					return err
				}
				if _, err := s.BlobSize(h); !errors.Is(err, reassemble.ErrNotFound) {
					t.Errorf("deleted blob still readable in its batch: %v", err)
				}
				if tt.readopt {
					adopt()
				}
				if tt.fail {
					return errFail
				}
				return nil
			})
			if tt.fail != errors.Is(err, errFail) {
				t.Fatal(err)
			}
			if _, err := s.BlobSize(h); (err == nil) != tt.wantBlob {
				t.Errorf("blob present: %v, want %v", err == nil, tt.wantBlob)
			}
		})
	}
}

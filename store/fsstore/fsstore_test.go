package fsstore

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	dir := t.TempDir()
	s, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[reassemble.Hash]int64{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tf, err := s.CreateTemp()
			if err != nil {
				t.Fatal(err)
			}
			dg := reassemble.NewDigester(reassemble.DefaultHash)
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
			sizes[d.ID] = d.Size
			if got := compressed(t, s, d.ID); got != tt.compressed {
				t.Errorf("stored compressed: %v, want %v", got, tt.compressed)
			}
			if _, err := os.Stat(s.blobPath(d.ID) + map[bool]string{true: zstSuffix}[tt.compressed]); (err == nil) != (len(tt.data) >= LargeBlob) {
				t.Errorf("stored as a file: %v, want %v", err == nil, len(tt.data) >= LargeBlob)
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
		if err := s.DeleteBlob(h); err != nil {
			t.Fatal(err)
		}
		delete(sizes, h)
		checkSizes(t, s, sizes)
		if _, err := s.BlobSize(h); !errors.Is(err, reassemble.ErrNotFound) {
			t.Errorf("deleted blob's size: %v", err)
		}
	}
}

// checkSizes checks that s holds exactly the blobs in want, of those sizes.
func checkSizes(t *testing.T, s *Store, want map[reassemble.Hash]int64) {
	t.Helper()
	got := map[reassemble.Hash]int64{}
	if err := s.Blobs(func(h reassemble.Hash, size int64) error { got[h] = size; return nil }); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Errorf("Blobs listed %v, want %v", got, want)
	}
	for h, size := range want {
		if n, err := s.BlobSize(h); n != size || err != nil {
			t.Errorf("BlobSize(%s) = %d, %v; want %d", h, n, err, size)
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
		fail     bool
		wantBlob bool
	}{
		{"deleted, committed", true, false, false, false},
		{"deleted, rolled back", true, false, true, true},
		{"deleted then adopted again", true, true, false, true},
		{"deleted then adopted again, rolled back", true, true, true, true},
		{"adopted, committed", false, true, false, true},
		{"adopted, rolled back", false, true, true, false},
	}
	for _, data := range [][]byte{stream(9, LargeBlob+1), bytes.Repeat([]byte("firmware "), LargeBlob)} {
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
				adopt := func() {
					tf, _ := s.CreateTemp()
					tf.Write(data)
					if err := s.AdoptBlob(tf, d); err != nil {
						t.Fatal(err)
					}
				}
				if tt.del {
					adopt()
				}
				err = s.Batch(func() error {
					if tt.del {
						if err := s.DeleteBlob(d.ID); err != nil {
							return err
						}
						checkSizes(t, s, map[reassemble.Hash]int64{})
					}
					if tt.adopt {
						adopt()
						checkSizes(t, s, map[reassemble.Hash]int64{d.ID: d.Size})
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
					checkSizes(t, s, want)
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
	if got, _ := fresh.AliasKinds(); fresh.Identity() != reassemble.DefaultHash || !slices.Equal(got, reassemble.AllAliasKinds()) {
		t.Errorf("default store: %s, %v", fresh.Identity(), got)
	}
}

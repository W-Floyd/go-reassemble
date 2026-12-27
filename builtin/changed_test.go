package builtin

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// writtenFile is a file another program writes to once byte at has been read.
type writtenFile struct {
	*os.File
	at    int64
	write func()
	done  chan struct{}
}

func (f *writtenFile) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.File.ReadAt(p, off)
	if off <= f.at && f.at < off+int64(n) {
		select {
		case f.done <- struct{}{}:
			f.write()
		default:
		}
	}
	return n, err
}

// TestChangedDuringIngest has a file written to between two reads of it: the ingest fails,
// and leaves no recipe that would pass for the file as it was, which is then stored whole.
func TestChangedDuringIngest(t *testing.T) {
	ctx := context.Background()
	payload := make([]byte, 300<<10)
	rand.New(rand.NewSource(1)).Read(payload)
	image := make([]byte, 64) // its payload's checksum is not checked, so no analyzer notices
	binary.BigEndian.PutUint32(image, 0x27051956)
	binary.BigEndian.PutUint32(image[12:], uint32(len(payload)))
	binary.BigEndian.PutUint32(image[4:], crc32.ChecksumIEEE(image))
	image = append(image, payload...)
	const at = 200 << 10
	for _, tt := range []struct {
		name string
		data []byte
		of   func(f *writtenFile) io.Reader
		grow bool // else a byte is changed
	}{
		{"an image", image, func(f *writtenFile) io.Reader { return f }, false},
		{"an image, grown", image, func(f *writtenFile) io.Reader { return f }, true},
		{"a section of an image", image, func(f *writtenFile) io.Reader { return io.NewSectionReader(f, 0, int64(len(image))) }, false},
		{"an image in a tar", tarred(t, file{"a", image}), func(f *writtenFile) io.Reader { return f }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			a := newArchive(t, st, Registry())
			p := filepath.Join(t.TempDir(), "f")
			if err := os.WriteFile(p, tt.data, 0o644); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(p, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			wf := &writtenFile{File: f, at: at, done: make(chan struct{}, 1)}
			wf.write = func() {
				b, off := []byte{tt.data[at] ^ 1}, int64(at)
				if tt.grow {
					off = int64(len(tt.data))
				}
				if _, err := f.WriteAt(b, off); err != nil {
					t.Error(err)
				}
			}
			if _, err := a.Ingest(ctx, tt.of(wf), reassemble.Hint{Path: "f"}); err == nil || !strings.Contains(err.Error(), "changed during ingest") {
				t.Errorf("ingest: %v; want it to say the file changed", err)
			}
			if err := st.AllRecipes(func(r *reassemble.Recipe) error {
				if _, err := a.Verify(ctx, r.Target.ID, false); err != nil {
					t.Errorf("%s stored, and does not build: %v", r.Op, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			id := mustIngest(t, a, tt.data)
			var got bytes.Buffer
			if err := a.Build(ctx, id, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Errorf("then ingested as it was: built wrong, %v", err)
			}
		})
	}
}

package preflate

import (
	"bytes"
	"compress/gzip"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/W-Floyd/go-reassemble/spike/recompress"
)

func text(n int) []byte {
	words := []string{"firmware", "update", "block", "the", "of", "kernel", "0x1f", "partition", "\n", "image", "boot"}
	rng := rand.New(rand.NewPCG(1, 0))
	var b bytes.Buffer
	for b.Len() < n {
		b.WriteString(words[rng.IntN(len(words))])
		b.WriteByte(' ')
	}
	return b.Bytes()[:n]
}

func TestRoundTrip(t *testing.T) {
	plain := text(300_000)
	sysGzip := func(level string) func() ([]byte, error) {
		return func() ([]byte, error) {
			in := filepath.Join(t.TempDir(), "in")
			if err := os.WriteFile(in, plain, 0o600); err != nil {
				return nil, err
			}
			return exec.Command("gzip", level, "-c", in).Output()
		}
	}
	tests := []struct {
		name    string
		make    func() ([]byte, error)
		tool    string
		maxCorr int // corrections budget, as a percentage of the compressed stream
	}{
		{"go gzip -9", func() ([]byte, error) {
			var b bytes.Buffer
			w, _ := gzip.NewWriterLevel(&b, 9)
			w.Write(plain)
			err := w.Close()
			return b.Bytes(), err
		}, "", 5},
		{"system gzip -1", sysGzip("-1"), "gzip", 5},
		{"system gzip -6", sysGzip("-6"), "gzip", 5},
		{"system gzip -9", sysGzip("-9"), "gzip", 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.tool != "" {
				if _, err := exec.LookPath(tt.tool); err != nil {
					t.Skip(tt.tool, "not on PATH")
				}
			}
			data, err := tt.make()
			if err != nil {
				t.Fatal(err)
			}
			streams, err := recompress.Streams(data)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range streams {
				got, corr, n, err := Analyze(s.Compressed)
				if err != nil {
					t.Fatal(err)
				}
				if n != len(s.Compressed) || !bytes.Equal(got, s.Plain) {
					t.Fatalf("analyze: consumed %d of %d bytes; plain content matches: %v", n, len(s.Compressed), bytes.Equal(got, s.Plain))
				}
				rebuilt, err := Recreate(got, corr)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(rebuilt, s.Compressed) {
					t.Fatal("rebuild is not byte-exact")
				}
				if 100*len(corr) > tt.maxCorr*len(s.Compressed) {
					t.Errorf("corrections are %d B for a %d B stream, over %d%%", len(corr), len(s.Compressed), tt.maxCorr)
				}
				t.Logf("%d B stream, %d B corrections", len(s.Compressed), len(corr))
			}
		})
	}
}

package recompress

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// text is compressible but not trivially: words drawn at random from a small vocabulary.
func text(seed uint64, n int) []byte {
	words := []string{"firmware", "update", "block", "the", "of", "kernel", "0x1f", "partition", "\n", "image", "boot"}
	rng := rand.New(rand.NewPCG(seed, 0))
	var b bytes.Buffer
	for b.Len() < n {
		b.WriteString(words[rng.IntN(len(words))])
		b.WriteByte(' ')
	}
	return b.Bytes()[:n]
}

func goGzip(p []byte) ([]byte, error) {
	var b bytes.Buffer
	w, _ := gzip.NewWriterLevel(&b, 9)
	w.Write(p)
	err := w.Close()
	return b.Bytes(), err
}

func goZip(p []byte) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i := range 3 {
		w, err := z.Create(fmt.Sprintf("f%d", i))
		if err != nil {
			return nil, err
		}
		w.Write(p[i*len(p)/3 : (i+1)*len(p)/3])
	}
	err := z.Close()
	return b.Bytes(), err
}

// tool compresses with an external program, which reads the file and writes stdout.
func tool(name string, args ...string) func([]byte) ([]byte, error) {
	return func(p []byte) ([]byte, error) {
		in := filepath.Join(os.TempDir(), fmt.Sprintf("recompress-%d", rand.Uint64()))
		if err := os.WriteFile(in, p, 0o600); err != nil {
			return nil, err
		}
		defer os.Remove(in)
		return exec.Command(name, append(args, in)...).Output()
	}
}

func TestAnalyze(t *testing.T) {
	plain := text(1, 300_000)
	tests := []struct {
		name  string
		make  func([]byte) ([]byte, error)
		tool  string // skip if not on PATH
		exact bool   // made by one of Encoders(), so the best delta must be an exact match
	}{
		{"go gzip -9", goGzip, "", true},
		{"go zip", goZip, "", true},
		{"go multi-member gzip", func(p []byte) ([]byte, error) {
			a, err := goGzip(p[:1000])
			b, err2 := goGzip(p[1000:])
			return append(a, b...), errorsJoin(err, err2)
		}, "", true},
		{"kp zstd default", func(p []byte) ([]byte, error) { return kpZstd(p, 2) }, "", true},
		{"gzip -6", tool("gzip", "-6", "-c"), "gzip", false},
		{"gzip -9", tool("gzip", "-9", "-c"), "gzip", false},
		{"zstd -3", tool("zstd", "-3", "-q", "-c"), "zstd", false},
		{"zstd -19", tool("zstd", "-19", "-q", "-c"), "zstd", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.tool != "" {
				if _, err := exec.LookPath(tt.tool); err != nil {
					t.Skip(tt.tool, "not on PATH")
				}
			}
			data, err := tt.make(plain)
			if err != nil {
				t.Fatal(err)
			}
			rs, err := Analyze(data, Encoders()) // verifies every rebuild byte-exact
			if err != nil {
				t.Fatal(err)
			}
			var got []byte
			for _, r := range rs {
				got = append(got, r.Plain...)
				best := r.Measures[0]
				if best.Exact != tt.exact && tt.exact {
					t.Errorf("%s: best encoder %s is not exact", r.Name, best.Encoder)
				}
				t.Logf("%s: %d B compressed, %d B stored whole, best %s delta %d B (exact %v)",
					r.Name, len(r.Compressed), r.Baseline, best.Encoder, len(best.Delta), best.Exact)
			}
			if !bytes.Equal(got, plain) {
				t.Error("streams' plain content is not the input")
			}
		})
	}
}

func errorsJoin(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

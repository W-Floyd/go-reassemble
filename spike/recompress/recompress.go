// Package recompress is a spike: rebuild a compressed stream from its decompressed content
// by re-encoding it with one pinned encoder and patching the difference with a zstd delta.
//
// When the original was made by the same encoder and settings, the delta is a few bytes.
// The spike measures how large it is when it was not.
package recompress

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"

	stdflate "compress/flate"

	kflate "github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/zstd"
)

// Format is what a stream's bytes are, and so which encoders can rebuild it.
type Format string

const (
	Deflate Format = "deflate" // raw, as in gzip and zip members
	Zstd    Format = "zstd"
)

// Encoder is one pinned compressor setting. Its output for a given input must never
// change, so a delta taken against it stays valid.
type Encoder struct {
	Name   string
	Format Format
	Encode func(plain []byte) ([]byte, error)
}

// Encoders are the candidates the spike tries: every level of Go's and klauspost's
// deflate, and klauspost's zstd levels.
func Encoders() []Encoder {
	var encs []Encoder
	for l := 1; l <= 9; l++ {
		encs = append(encs,
			Encoder{fmt.Sprintf("go-flate-%d", l), Deflate, func(p []byte) ([]byte, error) { return stdDeflate(p, l) }},
			Encoder{fmt.Sprintf("kp-flate-%d", l), Deflate, func(p []byte) ([]byte, error) { return kpDeflate(p, l) }},
		)
	}
	for _, l := range []zstd.EncoderLevel{zstd.SpeedFastest, zstd.SpeedDefault, zstd.SpeedBetterCompression, zstd.SpeedBestCompression} {
		encs = append(encs, Encoder{"kp-zstd-" + l.String(), Zstd, func(p []byte) ([]byte, error) { return kpZstd(p, l) }})
	}
	return encs
}

func stdDeflate(p []byte, level int) ([]byte, error) {
	var b bytes.Buffer
	w, err := stdflate.NewWriter(&b, level)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(p); err != nil {
		return nil, err
	}
	err = w.Close()
	return b.Bytes(), err
}

func kpDeflate(p []byte, level int) ([]byte, error) {
	var b bytes.Buffer
	w, err := kflate.NewWriter(&b, level)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(p); err != nil {
		return nil, err
	}
	err = w.Close()
	return b.Bytes(), err
}

func kpZstd(p []byte, level zstd.EncoderLevel) ([]byte, error) {
	e, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(level), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer e.Close()
	return e.EncodeAll(p, nil), nil
}

// window covers the reference and the target, so every match into the reference is in reach.
func window(n int) int {
	w := 1 << bits.Len(uint(max(n, zstd.MinWindowSize)-1))
	return min(w, zstd.MaxWindowSize)
}

// Delta encodes target as a zstd frame that uses ref as its history.
func Delta(ref, target []byte) ([]byte, error) {
	e, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.SpeedBestCompression),
		zstd.WithEncoderConcurrency(1),
		zstd.WithWindowSize(window(len(ref)+len(target))),
		zstd.WithEncoderDictRaw(1, ref))
	if err != nil {
		return nil, err
	}
	defer e.Close()
	return e.EncodeAll(target, nil), nil
}

// Patch inverts Delta.
func Patch(ref, delta []byte) ([]byte, error) {
	d, err := zstd.NewReader(nil,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(zstd.MaxWindowSize),
		zstd.WithDecoderDictRaw(1, ref))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.DecodeAll(delta, nil)
}

// Rebuild reproduces a stream from its decompressed content: re-encode, then patch.
func Rebuild(plain []byte, enc Encoder, delta []byte) ([]byte, error) {
	ref, err := enc.Encode(plain)
	if err != nil {
		return nil, err
	}
	return Patch(ref, delta)
}

// Stream is one compressed stream found in a file.
type Stream struct {
	Name       string // where it was found: "gzip member 0", a zip member's path, "zstd"
	Format     Format
	Offset     int64
	Compressed []byte
	Plain      []byte
}

// Measure is what one encoder costs for one stream.
type Measure struct {
	Encoder string
	Delta   []byte
	Exact   bool // the re-encoding is the original: the delta only says so
}

// Result is a stream with every encoder's measure, best (smallest delta) first.
type Result struct {
	Stream
	Measures []Measure
	Baseline int // the stream on its own, zstd-compressed: what storing it whole costs
}

// Analyze finds the compressed streams in data and measures each candidate encoder on each.
// Every measure is verified: Rebuild with it reproduces the stream byte-exact.
func Analyze(data []byte, encs []Encoder) ([]Result, error) {
	streams, err := Streams(data)
	if err != nil {
		return nil, err
	}
	results := make([]Result, 0, len(streams))
	for _, s := range streams {
		r := Result{Stream: s}
		base, err := kpZstd(s.Compressed, zstd.SpeedBestCompression)
		if err != nil {
			return nil, err
		}
		r.Baseline = len(base)
		for _, enc := range encs {
			if enc.Format != s.Format {
				continue
			}
			ref, err := enc.Encode(s.Plain)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", s.Name, enc.Name, err)
			}
			d, err := Delta(ref, s.Compressed)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", s.Name, enc.Name, err)
			}
			got, err := Rebuild(s.Plain, enc, d)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: rebuild: %w", s.Name, enc.Name, err)
			}
			if !bytes.Equal(got, s.Compressed) {
				return nil, fmt.Errorf("%s: %s: rebuild is not byte-exact", s.Name, enc.Name)
			}
			r.Measures = append(r.Measures, Measure{enc.Name, d, bytes.Equal(ref, s.Compressed)})
		}
		sortMeasures(r.Measures)
		results = append(results, r)
	}
	return results, nil
}

func sortMeasures(ms []Measure) {
	for i := 1; i < len(ms); i++ { // insertion sort: stable, and the lists are short
		for j := i; j > 0 && len(ms[j].Delta) < len(ms[j-1].Delta); j-- {
			ms[j], ms[j-1] = ms[j-1], ms[j]
		}
	}
}

// Streams finds the compressed streams in a gzip, zip or zstd file.
func Streams(data []byte) ([]Stream, error) {
	switch {
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		return gzipStreams(data)
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return zipStreams(data)
	case bytes.HasPrefix(data, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		d, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(zstd.MaxWindowSize))
		if err != nil {
			return nil, err
		}
		defer d.Close()
		plain, err := d.DecodeAll(data, nil)
		if err != nil {
			return nil, err
		}
		return []Stream{{Name: "zstd", Format: Zstd, Compressed: data, Plain: plain}}, nil
	}
	return nil, errors.New("not gzip, zip or zstd")
}

// gzipStreams returns the deflate body of each gzip member (RFC 1952).
func gzipStreams(data []byte) ([]Stream, error) {
	var out []Stream
	for off := 0; off < len(data); {
		h, err := gzipHeaderLen(data[off:])
		if err != nil {
			return nil, fmt.Errorf("gzip member %d: %w", len(out), err)
		}
		start := off + h
		s, n, err := inflate(data[start:])
		if err != nil {
			return nil, fmt.Errorf("gzip member %d: %w", len(out), err)
		}
		out = append(out, Stream{Name: fmt.Sprintf("gzip member %d", len(out)), Format: Deflate, Offset: int64(start), Compressed: data[start : start+n], Plain: s})
		off = start + n + 8                     // CRC32, ISIZE
		for off < len(data) && data[off] == 0 { // zero padding some tools append
			off++
		}
	}
	return out, nil
}

func gzipHeaderLen(b []byte) (int, error) {
	if len(b) < 10 || b[0] != 0x1f || b[1] != 0x8b || b[2] != 8 {
		return 0, errors.New("bad header")
	}
	flg, n := b[3], 10
	if flg&4 != 0 { // FEXTRA
		if len(b) < n+2 {
			return 0, io.ErrUnexpectedEOF
		}
		n += 2 + int(binary.LittleEndian.Uint16(b[n:]))
	}
	for _, f := range []byte{8, 16} { // FNAME, FCOMMENT: zero-terminated
		if flg&f != 0 {
			i := bytes.IndexByte(b[min(n, len(b)):], 0)
			if i < 0 {
				return 0, io.ErrUnexpectedEOF
			}
			n += i + 1
		}
	}
	if flg&2 != 0 { // FHCRC
		n += 2
	}
	if n > len(b) {
		return 0, io.ErrUnexpectedEOF
	}
	return n, nil
}

// inflate decodes the raw deflate stream at the start of b and says how many bytes it was.
// bytes.Reader is an io.ByteReader, so flate reads no further than the stream's end.
func inflate(b []byte) ([]byte, int, error) {
	r := bytes.NewReader(b)
	plain, err := io.ReadAll(stdflate.NewReader(r))
	if err != nil {
		return nil, 0, err
	}
	return plain, len(b) - r.Len(), nil
}

func zipStreams(data []byte) ([]Stream, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	var out []Stream
	for _, f := range z.File {
		if f.Method != zip.Deflate {
			continue
		}
		off, err := f.DataOffset()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		end := off + int64(f.CompressedSize64)
		if end > int64(len(data)) {
			return nil, fmt.Errorf("%s: past the end of the file", f.Name)
		}
		plain, n, err := inflate(data[off:end])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		if int64(n) != end-off {
			return nil, fmt.Errorf("%s: deflate stream is %d bytes, header says %d", f.Name, n, end-off)
		}
		out = append(out, Stream{Name: f.Name, Format: Deflate, Offset: off, Compressed: data[off:end], Plain: plain})
	}
	return out, nil
}

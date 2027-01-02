package adpcm5

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"testing"
)

// frames are n of SHA-256 in counter mode, each from a step index there is; every other one
// is of small magnitudes, which keep the index low.
func frames(seed uint64, n int) []byte {
	var b []byte
	for i := uint64(0); len(b) < n*FrameLen; i++ {
		h := sha256.Sum256(binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(nil, seed), i))
		b = append(b, h[:]...)
	}
	b = b[:n*FrameLen]
	for k := range n {
		f := b[k*FrameLen:][:FrameLen]
		f[0] %= 89
		for j := headLen; k%2 == 1 && j < FrameLen; j++ {
			if (j-headLen)%5 != 0 {
				f[j] &= 0x77
			}
		}
	}
	return b
}

// TestUnpack holds the samples to those a synthesizer's own decoder, emulated, gave for these
// frames.
func TestUnpack(t *testing.T) {
	pcm := make([]byte, 512*FrameSamples*2)
	Unpack(pcm, frames(50, 512))
	sum := sha256.Sum256(pcm)
	if got, want := hex.EncodeToString(sum[:]), "625b756f03a980123f526d518db5aa601c3c2eb430af36e8554e91e878b601d0"; got != want {
		t.Errorf("samples' sha256 = %s, want %s", got, want)
	}
}

func TestPack(t *testing.T) {
	with := func(b []byte, at int, v ...byte) []byte {
		copy(b[at:], v)
		return b
	}
	for _, tt := range []struct {
		name  string
		coded []byte
	}{
		{"frames that do not follow", frames(1, 64)},
		{"silence", make([]byte, 20*FrameLen)},
		{"one frame", frames(2, 1)},
		{"an index past the last", with(frames(3, 4), FrameLen, 0x7f)},
		{"a negative index", with(frames(3, 4), FrameLen, 0x80)},
		{"a first index past the last", with(frames(3, 4), 0, 0xff)},
		{"predictors out of range", with(with(frames(4, 4), 1, 0xff, 0x7f), FrameLen+1, 0x00, 0x80)},
		{"all ones", bytes.Repeat([]byte{0xff}, 3*FrameLen)},
		{"a whole group", frames(5, GroupFrames)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pcm := make([]byte, len(tt.coded)/FrameLen*FrameSamples*2)
			gs, err := Parse(Append(nil, []Group{Unpack(pcm, tt.coded)}), 1)
			if err != nil {
				t.Fatal(err)
			}
			got := bytes.Repeat([]byte{0xaa}, len(tt.coded))
			if err := Pack(got, pcm, gs[0]); err != nil || !bytes.Equal(got, tt.coded) {
				t.Fatalf("not the frames (%v)", err)
			}
		})
	}
}

func TestPackRejects(t *testing.T) {
	for _, tt := range []struct {
		name   string
		sample int16
	}{
		{"not a multiple of 4", 2},
		{"further than a code reaches", 32000},
	} {
		pcm := make([]byte, FrameSamples*2)
		binary.LittleEndian.PutUint16(pcm[20:], uint16(tt.sample))
		if err := Pack(make([]byte, FrameLen), pcm, Group{}); err == nil {
			t.Errorf("%s: packed", tt.name)
		}
	}
}

func TestCodes(t *testing.T) {
	decoded := func(coded []byte) []byte {
		pcm := make([]byte, len(coded)/FrameLen*FrameSamples*2)
		Unpack(pcm, coded)
		return pcm
	}
	for _, tt := range []struct {
		name  string
		pcm   []byte
		limit int
		ok    bool
	}{
		{"silence", make([]byte, 4000), 0, true},
		{"frames that do not follow", decoded(frames(6, 40)), 400, true},
		{"too many that do not", decoded(frames(6, 40)), 3, false},
		{"not of this codec", []byte{1, 0, 2, 0}, 400, false},
		{"its last sample alone out of reach", []byte{0, 0, 0, 0, 0, 0x7d}, 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			codes := make([]byte, len(tt.pcm)/2)
			g, _, err := ToCodes(codes, tt.pcm, State{}, tt.limit)
			if (err == nil) != tt.ok {
				t.Fatalf("ToCodes: %v, want ok %v", err, tt.ok)
			}
			if !tt.ok {
				return
			}
			got := make([]byte, len(tt.pcm))
			if FromCodes(got, codes, g); !bytes.Equal(got, tt.pcm) {
				t.Error("not the samples")
			}
		})
	}
}

func TestParse(t *testing.T) {
	gs := []Group{
		{Start: [3]byte{1, 2, 3}, Heads: []Note{{0, [3]byte{4, 5, 6}}, {300, [3]byte{7, 8, 9}}}},
		{Start: [3]byte{10, 11, 12}, Codes: []Note{{5, [3]byte{13}}}},
	}
	good := []byte{1, 2, 3, 10, 11, 12, 2, 0, 4, 5, 6, 0xac, 2, 7, 8, 9, 0, 0, 1, 5, 13}
	if b := Append(nil, gs); !bytes.Equal(b, good) {
		t.Fatalf("Append = %v, want %v", b, good)
	}
	if got, err := Parse(good, 2); err != nil || !reflect.DeepEqual(got, gs) {
		t.Fatalf("Parse = %v, %v", got, err)
	}
	for n := range good {
		if _, err := Parse(good[:n], 2); err == nil {
			t.Errorf("parsed the first %d bytes", n)
		}
	}
	for _, tt := range []struct {
		name string
		b    []byte
		n    int64
	}{
		{"bytes after", append(bytes.Clone(good), 0), 2},
		{"more groups than bytes", good, 1 << 60},
		{"a negative number of groups", good, -1},
		{"a count past the end", []byte{0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x0f, 0}, 1},
		{"two notes at one place", []byte{0, 0, 0, 0, 2, 5, 1, 0, 1}, 1},
		{"a note past the group", []byte{0, 0, 0, 0, 1, 0x80, 0x80, 0x20, 1}, 1},
		{"a gap that overflows", []byte{0, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 1}, 1},
	} {
		if _, err := Parse(tt.b, tt.n); err == nil {
			t.Errorf("%s: parsed", tt.name)
		}
	}
}

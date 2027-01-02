package rif4_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/internal/adpcm5"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// speech is n frames that follow from each other, of random codes as an encoder chooses them.
func speech(t *testing.T, n int) (coded, pcm []byte) {
	t.Helper()
	r := rand.New(rand.NewPCG(1, 2))
	pcm = make([]byte, 2*n*adpcm5.FrameSamples)
	groups := make([]adpcm5.Group, adpcm5.Groups(int64(len(pcm)), adpcm5.GroupPCM))
	var s adpcm5.State
	for i := range len(pcm) / 2 {
		if i%adpcm5.GroupSamples == 0 {
			groups[i/adpcm5.GroupSamples].Start = [3]byte{byte(s.Index), byte(s.Pred), byte(s.Pred >> 8)}
		}
		pred := s.Next(byte(r.IntN(32))).Pred
		c, _ := s.Code(pred)
		s = s.Next(c)
		binary.LittleEndian.PutUint16(pcm[2*i:], uint16(4*pred))
	}
	for i, g := range groups {
		out := make([]byte, min(n-i*adpcm5.GroupFrames, adpcm5.GroupFrames)*adpcm5.FrameLen)
		if err := adpcm5.Pack(out, pcm[i*adpcm5.GroupPCM:], g); err != nil {
			t.Fatal(err)
		}
		coded = append(coded, out...)
	}
	return coded, pcm
}

type chunk struct {
	name string
	body []byte
	text bool
}

func file(mask byte, chunks ...chunk) []byte {
	x := func(b []byte) []byte {
		b = bytes.Clone(b)
		for i := range b {
			b[i] ^= mask
		}
		return b
	}
	out := slices.Concat(x([]byte("RIF4")), make([]byte, 4), x([]byte("VFNT")))
	for _, c := range chunks {
		body := c.body
		if c.text {
			body = x(body)
		}
		out = append(out, x([]byte(c.name))...)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(body)))
		out = append(append(out, body...), make([]byte, -len(body)&3)...)
	}
	binary.LittleEndian.PutUint32(out[4:], uint32(len(out)-8))
	return out
}

func TestIngest(t *testing.T) {
	coded, pcm := speech(t, adpcm5.GroupFrames+9)
	wav := slices.Concat([]byte("RIFF"), binary.LittleEndian.AppendUint32(nil, uint32(len(pcm)+36)),
		[]byte("WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x22\x56\x00\x00\x44\xac\x00\x00\x02\x00\x10\x00data"),
		binary.LittleEndian.AppendUint32(nil, uint32(len(pcm))), pcm)
	info := chunk{"VINF", []byte("Lng\x00eng\x00Freq\x0022050\x00Coder\x00x\x00"), true}
	codr := chunk{"CODR", []byte{0x10, 0x27, 0x80, 0}, false}
	unit := chunk{"UNIT", []byte("where each sound is"), false}
	spch := chunk{"SPCH", coded, false}
	noise := make([]byte, len(coded))
	rand.NewChaCha8([32]byte{1}).Read(noise)
	cut := file(0xa9, info, codr, spch)
	binary.LittleEndian.PutUint32(cut[len(cut)-len(coded)-5:], uint32(len(coded)+5))
	for _, tt := range []struct {
		name string
		data []byte
		wav  bool
	}{
		{"masked", file(0xa9, info, codr, unit, spch), true},
		{"plain", file(0, info, codr, unit, spch), true},
		{"chunks after the speech", file(0xa9, codr, spch, unit, info), true},
		{"another codec", file(0xa9, info, chunk{"CODR", []byte{0xa5, 0x0f, 3, 0}, false}, unit, spch), false},
		{"no rate", file(0xa9, codr, spch), false},
		{"a rate of zero", file(0xa9, chunk{"VINF", []byte("Freq\x000\x00"), true}, codr, spch), false},
		{"no speech", file(0xa9, info, codr, unit), false},
		{"two speeches", file(0xa9, info, codr, spch, spch), false},
		{"part of a frame", file(0xa9, info, codr, chunk{"SPCH", coded[:len(coded)-1], false}), false},
		{"a chunk past the end", cut, false},
		{"speech that is noise", file(0xa9, info, codr, chunk{"SPCH", noise, false}), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			ar := reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
			defer ar.Close()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "voice.dat"})
			if err != nil {
				t.Fatal(err)
			}
			optest.RandomRanges(t, ar, d.ID, tt.data, 1, 20)
			h := reassemble.DefaultHash.Sum(wav)
			rs, err := st.Recipes(h)
			if err != nil || (len(rs) == 1) != tt.wav {
				t.Fatalf("%d recipes for the WAV file, %v; want it %v", len(rs), err, tt.wav)
			}
			if !tt.wav {
				return
			}
			if _, err := st.BlobSize(h); err == nil {
				t.Error("the WAV file's samples are stored")
			}
			if _, err := st.BlobSize(reassemble.DefaultHash.Sum(coded)); err == nil {
				t.Error("the frames are stored")
			}
			optest.RandomRanges(t, ar, h, wav, 2, 20)
			rs, err = st.Recipes(d.ID)
			l := reassemble.ListMembers(rs)
			if err != nil || l == nil || len(l.Members) != 1 || l.Members[0].Name != "speech.wav" {
				t.Fatalf("lists %+v, %v; want speech.wav", l, err)
			}
			// Browsing shows the WAV file as it, not the frames.
			if fs, err := st.MemberFiles(ctx, l.Members); err != nil || fs[0].Member != h {
				t.Errorf("speech.wav is %+v, %v; want the WAV file %s", fs, err, h)
			}
			if es, err := st.EncodingsOf(ctx, []reassemble.Hash{h}); err != nil || len(es[h]) != 1 || es[h][0].ID != l.Members[0].Member {
				t.Errorf("the WAV file is in %+v, %v; want the speech", es, err)
			}
			rs, err = st.Recipes(l.Members[0].Member)
			if err != nil || len(rs) != 1 || reassemble.ListMembers(rs) != nil {
				t.Fatalf("the speech has %d recipes, %v; want one that lists nothing", len(rs), err)
			}
			if e, ok := builtin.Registry().Encoded(rs[0]); !ok || e != h {
				t.Errorf("the speech encodes %s, want the WAV file %s", e, h)
			}
		})
	}
}

package zipcrypto

import (
	"bytes"
	"context"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"sync/atomic"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	zipana "github.com/W-Floyd/go-reassemble/analyze/zip"
	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
)

// member is a stored member encrypted with pw, counting the reads that reach its end.
type member struct {
	*bytes.Reader
	e    zipana.Encrypted
	ends *atomic.Int64
}

func (m member) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) >= m.Size() {
		m.ends.Add(1)
	}
	return m.Reader.ReadAt(p, off)
}
func (m member) Digests() reassemble.Digests { return reassemble.Digests{Size: m.Size()} }
func (m member) Hint() reassemble.Hint       { return reassemble.Hint{Kind: m.e.Kind()} }

func encrypt(plain []byte, pw string) member {
	e := zipana.Encrypted{Method: 0, CRC32: crc32.ChecksumIEEE(plain), Size: uint64(len(plain))}
	hdr := make([]byte, zipcrypto.HeaderLen)
	hdr[zipcrypto.HeaderLen-1] = byte(e.CRC32 >> 24)
	b := append(hdr, plain...)
	k := zipcrypto.NewKeys([]byte(pw))
	k.Encrypt(b)
	return member{bytes.NewReader(b), e, new(atomic.Int64)}
}

// emitter takes the opened member's plaintext and recalls passwords.
type emitter struct {
	reassemble.Emitter
	passwords []string
	got       []byte
}

func (e *emitter) Recall(string) ([]string, error) { return e.passwords, nil }
func (*emitter) Remember(string, ...string) error  { return nil }
func (e *emitter) Child(r io.Reader, _ reassemble.Hint) (reassemble.InputSpec, error) {
	var err error
	e.got, err = io.ReadAll(r)
	return reassemble.InputSpec{}, err
}

// TestStoredGate: a stored member's date must decrypt to a format an analyzer reads by its
// structure before the member is read whole for its CRC. Dates whose heads only look like
// ciphertext, a wrong one's as much as the right one's, are checked together in one read.
func TestStoredGate(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 256<<10)
	for i := range noise {
		noise[i] = byte(r.Uint32())
	}
	structured := append([]byte("STRUCT"), noise[6:]...)
	byStructure := func(head []byte, _ int64) bool { return bytes.HasPrefix(head, []byte("STRUCT")) }
	always := func([]byte, int64) bool { return true }
	for _, tt := range []struct {
		name   string
		plain  []byte
		pw     string
		noise  func([]byte, int64) bool
		open   bool
		checks int64 // whole reads to check a CRC, besides the opened member's own
	}{
		{"structure inside", structured, "260107", always, true, 1},
		{"ciphertext inside, read once", noise, "260107", always, true, 1},
		{"no date opens it, read once", noise, "not a date", always, false, 1},
		{"ciphertext inside, nothing takes noise", noise, "260107", nil, false, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := encrypt(tt.plain, tt.pw)
			a := Analyzer{Known: byStructure, Noise: tt.noise}
			em := &emitter{}
			_, err := a.Analyze(context.Background(), m, em)
			if (err == nil) != tt.open || tt.open && !bytes.Equal(em.got, tt.plain) {
				t.Errorf("opened: %v (%d bytes); want %v", err, len(em.got), tt.open)
			}
			want := tt.checks
			if tt.open {
				want++ // its plaintext, emitted
			}
			if n := m.ends.Load(); n != want {
				t.Errorf("read the member whole %d times; want %d", n, want)
			}
		})
	}
}

type sniffer struct {
	name  string
	sniff func([]byte, int64) bool
}

func (s sniffer) ID() reassemble.OpID { return reassemble.OpID{Name: s.name, Version: 1} }
func (s sniffer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return s.sniff(head, size)
}
func (sniffer) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, nil
}

type noiseSniffer struct{ sniffer }

func (noiseSniffer) SniffsNoise() {}

// TestSince: a member left opaque is read whole again only if an analyzer registered since
// knows what a date makes of its head, a password was remembered since, or one that sniffs
// noise was registered: then all of it is due.
func TestSince(t *testing.T) {
	begins := func(s string) func([]byte, int64) bool {
		return func(head []byte, _ int64) bool { return bytes.HasPrefix(head, []byte(s)) }
	}
	always := func([]byte, int64) bool { return true }
	plain := append([]byte("STRUCT"), bytes.Repeat([]byte("0123456789abcdef"), 16<<10)...)
	s, o, n := sniffer{"s", begins("STRUCT")}, sniffer{"o", begins("OTHER")}, noiseSniffer{sniffer{"n", always}}
	for _, tt := range []struct {
		name       string
		before     []reassemble.Analyzer
		now        []reassemble.Analyzer
		pw         string
		remembered []string // by the run's start, then since
		full, open bool
		checks     int64
	}{
		{"one that knows it", []reassemble.Analyzer{o}, []reassemble.Analyzer{o, s}, "260107", nil, false, true, 1},
		{"one that does not", []reassemble.Analyzer{n}, []reassemble.Analyzer{n, o}, "260107", nil, false, false, 0},
		{"one that knows what noise had it checked", []reassemble.Analyzer{n}, []reassemble.Analyzer{n, s}, "260107", nil, false, false, 0},
		{"one gone", []reassemble.Analyzer{o, s}, []reassemble.Analyzer{o}, "260107", nil, false, false, 0},
		{"one that sniffs noise", []reassemble.Analyzer{o}, []reassemble.Analyzer{o, n}, "260107", nil, true, true, 1},
		{"a password tried before", []reassemble.Analyzer{o}, []reassemble.Analyzer{o, s}, "pw", []string{"pw", ""}, false, false, 0},
		{"a password remembered since", []reassemble.Analyzer{o}, []reassemble.Analyzer{o, s}, "pw", []string{"", "pw"}, false, true, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reg := reassemble.NewRegistry()
			for _, an := range tt.now {
				if err := reg.RegisterAnalyzer(an, 1); err != nil {
					t.Fatal(err)
				}
			}
			a := New(reg, nil)
			em := &emitter{}
			if tt.remembered != nil {
				a.Recalled = []string{tt.remembered[0]}
				em.passwords = tt.remembered
			}
			m := encrypt(plain, tt.pw)
			if !a.Consults(m.Hint().Kind) {
				t.Error("consults none for a stored member")
			}
			if e := (zipana.Encrypted{Method: 8, Size: 1}); a.Consults(e.Kind()) || a.Consults("") {
				t.Error("consults some for a deflated member, or a file")
			}
			an, ok := a.Since(reassemble.SniffKeys(tt.before))
			if ok == tt.full {
				t.Fatalf("narrowed: %v", ok)
			}
			if !ok {
				an = a
			}
			_, err := an.Analyze(context.Background(), m, em)
			want := tt.checks
			if tt.open {
				want++ // its plaintext, emitted
			}
			if got := m.ends.Load(); (err == nil) != tt.open || got != want {
				t.Errorf("opened: %v, want %v; read whole %d times, want %d", err, tt.open, got, want)
			}
		})
	}
}

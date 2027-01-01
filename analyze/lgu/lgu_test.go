package lgu_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/analyze/lgu"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/ops/lguxor"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

func randBytes(seed uint64, n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{byte(seed)}).Read(b)
	return b
}

// TestPads pins each generated pad by the hash of its bytes, so a change to a
// generator is caught without the 1 KiB array in the test. The hashes are of the
// pads verified byte-for-byte against real containers.
func TestPads(t *testing.T) {
	for _, tt := range []struct{ magic, sum string }{
		{"LGU0", "96d06fb9236d1d800be6622e68979e088776a11074bcaeef82cb644535a74c47"},
		{"ULC2", "da5c898b03a4b8559186e7ce3b034e14aab00e7672966ce3032e2b2a2fd4574e"},
	} {
		pad := lgu.Pads[tt.magic]
		if len(pad) != lguxor.PadLen {
			t.Fatalf("%s pad is %d bytes, want %d", tt.magic, len(pad), lguxor.PadLen)
		}
		sum := sha256.Sum256(pad)
		if got := hex.EncodeToString(sum[:]); got != tt.sum {
			t.Errorf("%s pad sha256 = %s, want %s", tt.magic, got, tt.sum)
		}
	}
}

// zipBytes is a small ordinary zip holding one stored and one deflated file, so
// the de-XOR'd payload is a real archive the zip analyzer takes over.
func zipBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range []struct {
		name   string
		method uint16
		body   []byte
	}{
		{"stored.bin", zip.Store, randBytes(10, 4096)},
		{"text.txt", zip.Deflate, bytes.Repeat([]byte("the quick brown fox\n"), 200)},
	} {
		fw, err := w.CreateHeader(&zip.FileHeader{Name: f.name, Method: f.method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// container wraps payload as a magic container: a 1024-byte header (magic first)
// then payload XOR'd with the variant's pad.
func container(magic string, payload []byte) []byte {
	pad := lgu.Pads[magic]
	hdr := make([]byte, lguxor.HeaderLen)
	copy(hdr, magic)
	out := append(hdr, payload...)
	for i := lguxor.HeaderLen; i < len(out); i++ {
		out[i] ^= pad[(i-lguxor.HeaderLen)%lguxor.PadLen]
	}
	return out
}

// unlisted is lgu@1, which did not list the archive.
type unlisted struct{ lgu.Analyzer }

func (unlisted) ID() reassemble.OpID { return reassemble.OpID{Name: "lgu", Version: 1} }

func (u unlisted) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	p, err := u.Analyzer.Analyze(ctx, obj, emit)
	if p != nil {
		p.Entries = nil
	}
	return p, err
}

func TestIngestRebuild(t *testing.T) {
	payload := zipBytes(t)
	for _, tt := range []struct {
		name       string
		data       []byte
		decomposed bool // expect a lguxor@1 recipe over the inner zip
		rescanned  bool // stored by lgu@1, then rescanned
	}{
		{"lgu0 out of the box", container("LGU0", payload), true, false},
		{"ulc2 out of the box", container("ULC2", payload), true, false},
		{"stored before the archive was listed", container("LGU0", payload), true, true},
		{"wrong magic", append(bytes.Repeat([]byte{0}, lguxor.HeaderLen), payload...), false, false},
		{"only a header", container("LGU0", nil), false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			reg := builtin.Registry()
			if tt.rescanned {
				reg = reassemble.NewRegistry()
				for _, op := range builtin.Ops() {
					if err := reg.RegisterOp(op); err != nil {
						t.Fatal(err)
					}
				}
				if err := reg.RegisterAnalyzer(unlisted{}, 0); err != nil {
					t.Fatal(err)
				}
			}
			ar := reassemble.New(st, reg, reassemble.WithLog(t.Logf))
			defer func() { ar.Close() }()
			ctx := context.Background()
			d, err := ar.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "update.bin"})
			if err != nil {
				t.Fatal(err)
			}
			if tt.rescanned {
				if rs, err := st.Recipes(d.ID); err != nil || len(rs) != 1 || reassemble.ListMembers(rs) != nil {
					t.Fatalf("%d recipes, %v; want one that lists nothing", len(rs), err)
				}
				ar.Close()
				ar = reassemble.New(st, builtin.Registry(), reassemble.WithLog(t.Logf))
				if _, err := ar.Rescan(ctx); err != nil {
					t.Fatal(err)
				}
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			wrapped := false
			for _, r := range rs {
				wrapped = wrapped || r.Op == lguxor.ID.String()
			}
			if wrapped != tt.decomposed {
				t.Fatalf("lguxor@1 recipe = %v, want %v", wrapped, tt.decomposed)
			}
			l := reassemble.ListMembers(rs)
			if (l != nil) != tt.decomposed {
				t.Fatalf("listed: %+v, want %v", l, tt.decomposed)
			}
			if l != nil {
				if len(l.Members) != 1 || l.Members[0].Name != "payload.zip" || l.Members[0].Member != reassemble.DefaultHash.Sum(payload) {
					t.Fatalf("lists %+v, want the zip as payload.zip", l.Members)
				}
				in, err := st.Recipes(l.Members[0].Member)
				if z := reassemble.ListMembers(in); err != nil || z == nil || len(z.Members) != 2 || z.Members[0].Name != "stored.bin" {
					t.Fatalf("the zip lists %+v, %v; want its two files", z, err)
				}
			}
			// Either way, it rebuilds byte-for-byte.
			var got bytes.Buffer
			if err := ar.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Fatalf("rebuilt %d bytes, want %d (%v)", got.Len(), len(tt.data), err)
			}
		})
	}
}

func TestSniff(t *testing.T) {
	big := int64(lguxor.HeaderLen + 64)
	for _, tt := range []struct {
		name string
		head string
		size int64
		want bool
	}{
		{"LGU0", "LGU0....", big, true},
		{"ULC2", "ULC2....", big, true},
		{"unknown magic", "PK\x03\x04", big, false},
		{"too small", "ULC2....", lguxor.HeaderLen + 4, false},
		{"short head", "LG", big, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := (lgu.Analyzer{}).Sniff([]byte(tt.head), tt.size, reassemble.Hint{}); got != tt.want {
				t.Errorf("Sniff = %v, want %v", got, tt.want)
			}
		})
	}
}

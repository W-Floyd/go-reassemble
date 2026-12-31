package carve_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/elf"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"math/big"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/builtin"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// noisyImage is a 128x128 image of random pixels, so neither encoder shrinks it
// below the carver's minimum file size.
func noisyImage() image.Image {
	r := rand.New(rand.NewSource(1))
	m := image.NewRGBA(image.Rect(0, 0, 128, 128))
	for i := range m.Pix {
		m.Pix[i] = byte(r.Intn(256))
	}
	return m
}

func jpegBytes(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, noisyImage(), &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func pngBytes(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, noisyImage()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func exists(t *testing.T, a *reassemble.Archive, b []byte) bool {
	t.Helper()
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(b)
	ok, err := a.Exists(dg.Sum().ID)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type algorithm struct {
	OID  asn1.ObjectIdentifier
	Null asn1.RawValue `asn1:"optional"`
}

func pemOf(label string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
}

// keyFiles are a certificate and keys, in DER.
type keyFiles struct {
	cert, spki, pkcs8, encrypted, rsaPub, rsaKey, ecKey, edKey []byte
}

var keys = sync.OnceValue(func() (k keyFiles) {
	ec := must(ecdsa.GenerateKey(elliptic.P256(), crand.Reader))
	rk := must(rsa.GenerateKey(crand.Reader, 2048))
	_, ed, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		panic(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "carve"}, NotAfter: time.Unix(1<<31, 0)}
	k.cert = must(x509.CreateCertificate(crand.Reader, c, c, &rk.PublicKey, rk))
	k.spki = must(x509.MarshalPKIXPublicKey(&ec.PublicKey))
	k.pkcs8 = must(x509.MarshalPKCS8PrivateKey(rk))
	k.encrypted = must(asn1.Marshal(struct {
		Alg  algorithm
		Data []byte
	}{algorithm{OID: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}}, make([]byte, 64)}))
	k.rsaPub = x509.MarshalPKCS1PublicKey(&rk.PublicKey)
	k.rsaKey = x509.MarshalPKCS1PrivateKey(rk)
	k.ecKey = must(x509.MarshalECPrivateKey(ec))
	k.edKey = must(x509.MarshalPKCS8PrivateKey(ed))
	return k
})

type elfFile struct {
	order          binary.ByteOrder
	wide           bool
	segments       bool // program headers
	sections       bool
	extendedCounts bool // of the headers, in the first section's
}

// head is the ELF header and tables of a file whose last n bytes follow them.
func (f elfFile) head(n int) []byte {
	ident := [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS32), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)}
	head, prog, sect := 52, 32, 40
	if f.wide {
		ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
		head, prog, sect = 64, 56, 64
	}
	if f.order == binary.BigEndian {
		ident[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	}
	h := elf.Header64{Ident: ident, Type: uint16(elf.ET_DYN), Version: 1, Ehsize: uint16(head)}
	at := head
	if f.segments {
		h.Phoff, h.Phentsize, h.Phnum = uint64(at), uint16(prog), 1
		at += prog
	}
	if f.sections {
		h.Shoff, h.Shentsize, h.Shnum = uint64(at), uint16(sect), 3
		at += 3 * sect
	}
	var first elf.Section64
	if f.extendedCounts {
		first.Size, first.Info = uint64(h.Shnum), uint32(h.Phnum)
		h.Shnum, h.Phnum = 0, 0xffff
	}
	// The segment ends short of the sections' data, if there is any.
	segment := elf.Prog64{Type: uint32(elf.PT_LOAD), Off: uint64(at), Filesz: uint64(n), Memsz: 1 << 30}
	if f.sections {
		segment.Filesz /= 2
	}
	data := elf.Section64{Type: uint32(elf.SHT_PROGBITS), Off: uint64(at), Size: uint64(n)}
	bss := elf.Section64{Type: uint32(elf.SHT_NOBITS), Off: uint64(at + n), Size: 1 << 30}

	var b bytes.Buffer
	put := func(wide, narrow any) {
		v := narrow
		if f.wide {
			v = wide
		}
		if err := binary.Write(&b, f.order, v); err != nil {
			panic(err)
		}
	}
	put(h, elf.Header32{Ident: h.Ident, Type: h.Type, Version: h.Version, Phoff: uint32(h.Phoff), Shoff: uint32(h.Shoff),
		Ehsize: h.Ehsize, Phentsize: h.Phentsize, Phnum: h.Phnum, Shentsize: h.Shentsize, Shnum: h.Shnum})
	if f.segments {
		put(segment, elf.Prog32{Type: segment.Type, Off: uint32(segment.Off), Filesz: uint32(segment.Filesz), Memsz: uint32(segment.Memsz)})
	}
	if f.sections {
		for _, s := range []elf.Section64{first, data, bss} {
			put(s, elf.Section32{Type: s.Type, Off: uint32(s.Off), Size: uint32(s.Size), Info: s.Info})
		}
	}
	return b.Bytes()
}

func (f elfFile) file(body []byte) []byte { return append(f.head(len(body)), body...) }

// TestCarve: files with a header, gaps and a trailer around them are carved into
// exactly those files -- each stored as its own exact bytes, proving the extent
// parsers end them in the right place -- and the blob rebuilds byte-exact.
func TestCarve(t *testing.T) {
	k := keys()
	random := make([]byte, 64<<10)
	rand.New(rand.NewSource(3)).Read(random)
	// A certificate whose outer signature algorithm, sha256WithRSA, is made
	// sha384WithRSA is none, but the key in it is still one.
	bad := slices.Clone(k.cert)
	bad[bytes.LastIndex(bad, []byte("\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"))+8] = 0x0c
	inner := must(x509.ParseCertificate(k.cert)).RawSubjectPublicKeyInfo
	innerAt := bytes.Index(bad, inner)
	gap := strings.Repeat("\xa5", 40)
	le, be := binary.ByteOrder(binary.LittleEndian), binary.ByteOrder(binary.BigEndian)
	body := random[:4<<10]
	const trailer = 7 * 150
	type part struct {
		ext  string
		data []byte
	}
	for _, tc := range []struct {
		name  string
		head  string
		gap   string // after each part
		parts []part
	}{
		{"images", "HEADER-not-an-image\x00", gap, []part{{"jpg", jpegBytes(t)}, {"png", pngBytes(t)}}},
		{"der", "0000\x30\x82\x30", gap, []part{
			{"crt.der", k.cert}, {"pub.der", k.spki}, {"key.der", k.pkcs8}, {"key.der", k.encrypted},
			{"pub.der", k.rsaPub}, {"key.der", k.rsaKey}, {"key.der", k.ecKey}, {"key.der", k.edKey},
		}},
		// The BEGIN of a program's strings is not the start of the block after it.
		{"pem", "-----BEGIN CERTIFICATE-----\n\x00", gap, []part{
			{"crt.pem", pemOf("CERTIFICATE", k.cert)}, {"pub.pem", pemOf("PUBLIC KEY", k.spki)},
			{"key.pem", pemOf("RSA PRIVATE KEY", k.rsaKey)}, {"key.pem", pemOf("OPENSSH PRIVATE KEY", k.edKey)},
			{"crt.pem", bytes.ReplaceAll(pemOf("CERTIFICATE", k.cert), []byte("\n"), []byte("\r\n"))},
			{"key.pem", bytes.TrimSuffix(pemOf("EC PRIVATE KEY", k.ecKey), []byte("\n"))},
		}},
		{"among random bytes", string(random[:32<<10]), gap, []part{{"crt.der", k.cert}, {"", random[32<<10:]}}},
		// The certificate in the first is its own member's to carve.
		{"elf", "\x7fELF\x02\x01\x01", gap, []part{
			{"elf", elfFile{le, true, true, true, false}.file(slices.Concat(body, k.cert, body))},
			{"elf", elfFile{le, false, true, true, false}.file(body)},
			{"elf", elfFile{be, true, false, true, false}.file(body)}, {"elf", elfFile{be, false, true, false, false}.file(body)},
			{"elf", elfFile{le, true, true, true, true}.file(body)}, {"elf", elfFile{be, false, true, true, true}.file(body)},
		}},
		{"in a whole-file elf", string(elfFile{le, true, true, true, false}.head(len(k.cert) + len(gap) + trailer)), gap, []part{{"crt.der", k.cert}}},
		{"key of a bad certificate", string(bad[:innerAt]), "", []part{{"pub.der", inner}, {"", bad[innerAt+len(inner):]}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var blob bytes.Buffer
			var want []string
			blob.WriteString(tc.head)
			for _, p := range tc.parts {
				if p.ext != "" {
					want = append(want, fmt.Sprintf("0x%06x.%s", blob.Len(), p.ext))
				}
				blob.Write(p.data)
				blob.WriteString(tc.gap)
			}
			blob.WriteString(strings.Repeat("TRAILER", trailer/7))
			data := blob.Bytes()

			a := reassemble.New(memstore.New(), builtin.Registry(), reassemble.WithLog(t.Logf))
			defer a.Close()
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: "blob.bin"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := a.Store().Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(rs) == 0 || rs[0].Meta == nil || rs[0].Meta.Analyzer != "carve@1" {
				t.Fatalf("not carved: %+v", rs)
			}
			var paths []string
			for _, e := range rs[0].Meta.Entries {
				if e.Kind != "carve-rest" {
					paths = append(paths, e.Path)
				}
			}
			if !slices.Equal(paths, want) {
				t.Errorf("members %v, want %v", paths, want)
			}
			for i, p := range tc.parts {
				if p.ext != "" && !exists(t, a, p.data) {
					t.Errorf("part %d, a %s, is not stored as its exact bytes", i, p.ext)
				}
			}

			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), data) {
				t.Fatalf("rebuild: err=%v exact=%v", err, bytes.Equal(got.Bytes(), data))
			}
		})
	}
}

// A blob with no embedded file, and one with a magic or a file's shape but no
// valid file, are left whole -- carve must not claim them.
func TestCarveLeavesOthers(t *testing.T) {
	jpg := jpegBytes(t)
	k := keys()
	pad := func(b []byte) []byte { return append(slices.Clone(b), bytes.Repeat([]byte("0\x82pad"), 400)...) }
	ec := must(ecdsa.GenerateKey(elliptic.P256(), crand.Reader))
	csr := must(x509.CreateCertificateRequest(crand.Reader, &x509.CertificateRequest{}, ec))
	digest := must(asn1.Marshal(struct {
		Alg algorithm
		Sum []byte
	}{algorithm{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, asn1.NullRawValue}, make([]byte, 32)}))
	le := binary.LittleEndian
	whole := elfFile{le, true, true, true, false}.file(make([]byte, 4<<10))
	broken := func(at int, b ...byte) []byte {
		out := pad(whole)
		copy(out[at:], b)
		return out
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"whole-file elf", whole},
		{"elf cut short", elfFile{le, true, true, true, false}.file(make([]byte, 4<<10))[:4<<10]},
		{"small elf", pad(elfFile{le, true, true, true, false}.file(make([]byte, 16)))},
		{"elf header alone", pad(elfFile{le, true, false, false, false}.file(nil))},
		{"elf of no class", broken(4, 3)},
		{"elf of no byte order", broken(5, 0)},
		{"elf of no type", broken(16, 0)},
		{"elf of another version", broken(20, 2)},
		{"elf of another header size", broken(52, 52)},
		{"elf of another segment size", broken(54, 32)},
		{"elf of another section size", broken(58, 40)},
		{"elf segments that wrap", broken(32, bytes.Repeat([]byte{0xff}, 8)...)},
		{"elf sections that wrap", broken(40, bytes.Repeat([]byte{0xff}, 8)...)},
		{"elf segment that wraps", broken(64+8, bytes.Repeat([]byte{0xff}, 8)...)},
		{"elf section that wraps", broken(64+56+64+24, bytes.Repeat([]byte{0xff}, 8)...)},
		{"random", func() []byte {
			b := make([]byte, 8192)
			rand.New(rand.NewSource(2)).Read(b)
			return b
		}()},
		{"false jpeg magic", append([]byte("\xff\xd8\xff"), bytes.Repeat([]byte("not a jpeg"), 400)...)},
		{"whole-file jpeg", jpg}, // a blob that IS one image: nothing to carve out
		{"whole-file pem", pemOf("RSA PRIVATE KEY", k.rsaKey)},
		{"whole-file der", k.pkcs8},
		{"ecdsa signature", pad(must(ecdsa.SignASN1(crand.Reader, ec, make([]byte, 32))))},
		{"digest info", pad(digest)},
		{"two small integers", pad([]byte("\x30\x06\x02\x01\x01\x02\x01\x03"))},
		{"modulus with an empty exponent", pad(append([]byte("\x30\x47\x02\x43\x7f"), append(make([]byte, 66), 2, 0)...))},
		{"number and bytes", pad([]byte("\x30\x07\x02\x01\x01\x04\x02ab"))},
		{"empty pem", pad([]byte("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"))},
		{"pem not base64", pad([]byte("-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n"))},
		{"pem without an end", pad([]byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))},
		{"pem of another kind", pad(pemOf("CERTIFICATE REQUEST", csr))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := reassemble.New(memstore.New(), builtin.Registry())
			defer a.Close()
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(tc.data), reassemble.Hint{Path: "x.bin"})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := a.Store().Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rs {
				if r.Meta != nil && r.Meta.Analyzer == "carve@1" {
					t.Errorf("carve claimed %s", tc.name)
				}
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tc.data) {
				t.Fatalf("rebuild: err=%v exact=%v", err, bytes.Equal(got.Bytes(), tc.data))
			}
		})
	}
}

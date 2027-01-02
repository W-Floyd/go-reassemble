package builtin

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	iofs "io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	golz4 "github.com/W-Floyd/go-lz4/lz4"
	"github.com/W-Floyd/go-lz4/lz4frame"
	golzma "github.com/W-Floyd/go-lzma/lzma"
	goxz "github.com/W-Floyd/go-lzma/xz"
	gosquashfs "github.com/W-Floyd/go-squashfs"
	gozstd "github.com/W-Floyd/go-zstd/zstd"
	"github.com/klauspost/compress/zstd"

	"github.com/W-Floyd/go-dex"
	reassemble "github.com/W-Floyd/go-reassemble"
	aesana "github.com/W-Floyd/go-reassemble/analyze/aes"
	deflateana "github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/efd"
	"github.com/W-Floyd/go-reassemble/analyze/erofs"
	"github.com/W-Floyd/go-reassemble/analyze/ext4"
	"github.com/W-Floyd/go-reassemble/analyze/squashfs"
	tarana "github.com/W-Floyd/go-reassemble/analyze/tar"
	zipcryptoana "github.com/W-Floyd/go-reassemble/analyze/zipcrypto"
	"github.com/W-Floyd/go-reassemble/internal/anchors"
	"github.com/W-Floyd/go-reassemble/internal/chunktree"
	"github.com/W-Floyd/go-reassemble/internal/erofstest"
	"github.com/W-Floyd/go-reassemble/internal/f3stest"
	"github.com/W-Floyd/go-reassemble/internal/fattest"
	"github.com/W-Floyd/go-reassemble/internal/minhash"
	"github.com/W-Floyd/go-reassemble/internal/squashfstest"
	"github.com/W-Floyd/go-reassemble/internal/ubifstest"
	"github.com/W-Floyd/go-reassemble/internal/veritytest"
	"github.com/W-Floyd/go-reassemble/ops/aescbc"
	"github.com/W-Floyd/go-reassemble/ops/dtb"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
	"github.com/W-Floyd/go-reassemble/ops/lzma"
	"github.com/W-Floyd/go-reassemble/optest"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
	"golang.org/x/sync/errgroup"
)

type file struct {
	name string
	data []byte
}

// corpus is deterministic content: some compressible, some random, one empty.
func corpus(seed uint64) []file {
	rng := rand.New(rand.NewPCG(seed, 0))
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	return []file{
		{"etc/config.txt", bytes.Repeat([]byte("key=value\n"), 300)},
		{"bin/tool", rnd(70_000)},
		{"empty", nil},
		{"lib/libfoo.so", rnd(5000)},
	}
}

// machineCode is up to n bytes of this test's own executable: real code has the many short
// matches that preflate's effort limit counts, which synthetic text does not.
func machineCode(t *testing.T, n int) []byte {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	return b[:min(n, len(b))]
}

func makeTar(files []file) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Typeflag: tar.TypeReg})
		w.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

func makeZip(files []file, method uint16) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range files {
		fw, _ := w.CreateHeader(&zip.FileHeader{Name: f.name, Method: method})
		fw.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

// dirOffset is where the central directory of b, which has no comment, starts.
func dirOffset(b []byte) int {
	return int(binary.LittleEndian.Uint32(b[len(b)-6:]))
}

// withComment gives b, which has no comment, the archive comment c.
func withComment(b []byte, c string) []byte {
	b = slices.Clone(b)
	binary.LittleEndian.PutUint16(b[len(b)-2:], uint16(len(c)))
	return append(b, c...)
}

// withSigningBlock puts a block between b's members and its central directory, where an APK
// keeps its signatures.
func withSigningBlock(b []byte) []byte {
	block := binary.LittleEndian.AppendUint64(nil, 24+40)
	block = append(append(block, bytes.Repeat([]byte{0x5a}, 40)...), 0, 0, 0, 0, 0, 0, 0, 0)
	binary.LittleEndian.PutUint64(block[len(block)-8:], 24+40)
	block = append(block, "APK Sig Block 42"...)
	at := dirOffset(b)
	out := append(append(slices.Clone(b[:at]), block...), b[at:]...)
	binary.LittleEndian.PutUint32(out[len(out)-6:], uint32(at+len(block)))
	return out
}

// makeCryptZip writes files encrypted with zip's traditional cipher under password.
func makeCryptZip(files []file, password string, method uint16) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range files {
		data := f.data
		if method == zip.Deflate {
			var c bytes.Buffer
			fw, _ := flate.NewWriter(&c, 6)
			fw.Write(f.data)
			fw.Close()
			data = c.Bytes()
		}
		crc := crc32.ChecksumIEEE(f.data)
		hdr := append([]byte("random head"), byte(crc>>24))
		enc := encryptZip(password, hdr, data)
		fw, _ := w.CreateRaw(&zip.FileHeader{Name: f.name, Method: method, Flags: 1, CRC32: crc,
			CompressedSize64: uint64(len(enc)), UncompressedSize64: uint64(len(f.data))})
		fw.Write(enc)
	}
	w.Close()
	return b.Bytes()
}

// infoZip is files zipped by Info-ZIP under password: to stdout when stream, which writes
// data descriptors, and so the DOS time as the header's check byte.
func infoZip(tb testing.TB, files []file, password string, stored, stream bool) []byte {
	dir := tb.TempDir()
	args := []string{"-q"}
	if password != "" {
		args = append(args, "-P", password)
	}
	if stored {
		args = append(args, "-0")
	}
	if stream {
		args = append(args, "-")
	} else {
		args = append(args, "out.zip")
	}
	for _, f := range files {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(f.name)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, 0o644); err != nil {
			tb.Fatal(err)
		}
		args = append(args, f.name)
	}
	cmd := exec.Command("zip", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		tb.Fatalf("zip: %v", err)
	}
	if stream {
		return out
	}
	b, err := os.ReadFile(filepath.Join(dir, "out.zip"))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// infoZipStdin is data zipped by Info-ZIP from stdin, which writes zip64 headers: to a pipe
// when pipe, which writes zip64 data descriptors too.
func infoZipStdin(tb testing.TB, data []byte, pipe bool) []byte {
	dir := tb.TempDir()
	out := filepath.Join(dir, "out.zip")
	cmd := exec.Command("zip", "-q", out, "-")
	if pipe {
		cmd = exec.Command("zip", "-q", "-", "-")
	}
	cmd.Stdin = bytes.NewReader(data)
	b, err := cmd.Output()
	if err != nil {
		tb.Fatalf("zip: %v", err)
	}
	if !pipe {
		if b, err = os.ReadFile(out); err != nil {
			tb.Fatal(err)
		}
	}
	return b
}

// makeCpio writes the newc format, padded to 512 bytes as initramfs tools do.
func makeCpio(files []file) []byte {
	var b bytes.Buffer
	pad := func() {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	entry := func(name string, mode int, data []byte) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name)
		b.WriteByte(0)
		pad()
		b.Write(data)
		pad()
	}
	for _, f := range files {
		entry(f.name, 0o100644, f.data)
	}
	entry("TRAILER!!!", 0, nil)
	for b.Len()%512 != 0 {
		b.WriteByte(0)
	}
	return b.Bytes()
}

// makeBootImage is a version 3 boot image of a small kernel and ramdisk.
func makeBootImage(ramdisk []byte) []byte {
	const page = 4096
	pad := func(b []byte) []byte { return append(b, make([]byte, (page-len(b)%page)%page)...) }
	kernel := bytes.Repeat([]byte("kernel "), 1000)
	h := make([]byte, page)
	copy(h, "ANDROID!")
	binary.LittleEndian.PutUint32(h[8:], uint32(len(kernel)))
	binary.LittleEndian.PutUint32(h[12:], uint32(len(ramdisk)))
	binary.LittleEndian.PutUint32(h[40:], 3)
	return append(append(h, pad(kernel)...), pad(ramdisk)...)
}

// makeZlib is b as one zlib stream at level (zlib.BestSpeed writes 78 01).
func makeZlib(b []byte, level int) []byte {
	var out bytes.Buffer
	w, _ := zlib.NewWriterLevel(&out, level)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func makeGzip(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

// sysGzip compresses with the system's gzip, which is not Go's encoder, or with Go's if
// there is none.
func sysGzip(t *testing.T, b []byte) []byte {
	if _, err := exec.LookPath("gzip"); err != nil {
		return makeGzip(b)
	}
	cmd := exec.Command("gzip", "-9", "-c")
	cmd.Stdin = bytes.NewReader(b)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// mke2fs finds e2fsprogs' mke2fs, which can fill an image from a directory.
func mke2fs() string {
	for _, p := range []string{"/opt/homebrew/opt/e2fsprogs/sbin/mke2fs", "/usr/local/opt/e2fsprogs/sbin/mke2fs", "/sbin/mke2fs", "/usr/sbin/mke2fs"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// makeExt4 builds a filesystem image of size holding files, made by mke2fs with args: the same each
// time, or what an analyzer makes of it would vary.
func makeExt4(t testing.TB, files []file, size string, args ...string) []byte {
	dir, img := t.TempDir(), filepath.Join(t.TempDir(), "fs.img")
	for _, f := range files {
		p := filepath.Join(dir, f.name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	made := time.Unix(1600000000, 0)
	if err := filepath.WalkDir(dir, func(p string, _ iofs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chtimes(p, made, made)
	}); err != nil {
		t.Fatal(err)
	}
	const id = "11111111-2222-3333-4444-555555555555"
	args = append([]string{"-q", "-F", "-d", dir, "-U", id, "-E", "hash_seed=" + id}, args...)
	cmd := exec.Command(mke2fs(), append(args, img, size)...)
	cmd.Env = append(os.Environ(), "SOURCE_DATE_EPOCH=1600000000")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mke2fs: %v: %s", err, out)
	}
	b, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// makeZImage is a kernel's decompressor stub, its magic at 0x24, and gz, its payload.
func makeZImage(gz []byte) []byte {
	b := bytes.Repeat([]byte{0x00, 0x00, 0xa0, 0xe1}, 512)
	copy(b[0x24:], []byte{0x18, 0x28, 0x6f, 0x01})
	return append(b, gz...)
}

// makeLZ4 is b as the program lz4 of release r writes it, by options f.
func makeLZ4(b []byte, r golz4.Release, f lz4frame.Program) []byte {
	f.Version.Release = r
	out, _ := f.Compress(context.Background(), nil, b)
	return out
}

// makeXZ is b as the program xz of release r writes it at level 6, by options f.
func makeXZ(t *testing.T, b []byte, r golzma.XZRelease, f func(*goxz.Program)) []byte {
	p := goxz.New(r, 6, false)
	if f != nil {
		f(&p)
	}
	out, err := p.Compress(t.Context(), nil, b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// makeZstd is b as e writes it.
func makeZstd(t *testing.T, b []byte, e gozstd.Encoder) []byte {
	out, err := e.Compress(t.Context(), nil, b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// kpZstd is b by an encoder that is not zstd's own.
func kpZstd(t *testing.T, b []byte) []byte {
	w, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	return w.EncodeAll(b, nil)
}

// makeImage is an arm64 kernel of code with parts in it.
func makeImage(parts ...[]byte) []byte {
	code := bytes.Repeat([]byte{0x1f, 0x20, 0x03, 0xd5}, 2048)
	b := slices.Clone(code)
	copy(b[56:], "ARMd")
	for _, p := range parts {
		b = append(append(b, p...), code...)
	}
	return b
}

// makeSingle is a SINGLE_N_LONELY image of files, without its last record.
func makeSingle(files []file) []byte {
	b := append([]byte("SINGLE_N_LONELY"), make([]byte, 241)...)
	for _, f := range files {
		h := make([]byte, 256)
		copy(h, f.name)
		binary.LittleEndian.PutUint64(h[248:], uint64(len(f.data)))
		b = append(append(b, h...), f.data...)
		b = append(b, make([]byte, (4096-len(f.data)%4096)%4096)...)
	}
	return b
}

// singleEnd is a SINGLE_N_LONELY image's last record.
var singleEnd = append([]byte("LONELY_N_SINGLE"), make([]byte, 241)...)

// makeVdex is a VDEX file of DEX files of these sizes, each of a version, with n checksums.
func makeVdex(n int, version string, sizes ...int) []byte {
	le := binary.LittleEndian
	var dex []byte
	for i, size := range sizes {
		b := bytes.Repeat([]byte{byte(i + 1)}, size)
		copy(b, "dex\n"+version+"\x00")
		le.PutUint32(b[0x20:], uint32(size))
		dex = append(append(dex, make([]byte, -len(dex)&3)...), b...)
	}
	out, at := append([]byte("vdex027\x00"), 4, 0, 0, 0), 60
	for kind, size := range []int{4 * n, len(dex), 50, 30} {
		for _, v := range []int{kind, at, size} {
			out = le.AppendUint32(out, uint32(v))
		}
		at += size
	}
	return slices.Concat(out, make([]byte, 4*n), dex, bytes.Repeat([]byte{7}, 80))
}

// makeContainerVdex is a VDEX file of one DEX container of DEX files of these sizes.
func makeContainerVdex(n int, sizes ...int) []byte {
	b := makeVdex(n, "041", sizes...)
	total, at := 0, 0
	for _, size := range sizes {
		total += size
	}
	for _, size := range sizes {
		h := b[60+4*n+at:]
		binary.LittleEndian.PutUint32(h[0x70:], uint32(total))
		binary.LittleEndian.PutUint32(h[0x74:], uint32(at))
		at += size
	}
	return b
}

// makeCompactVdex is a VDEX file of dexes as compact DEX.
func makeCompactVdex(t *testing.T, dexes ...[]byte) []byte {
	section, err := dex.Compact(dexes)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	out, at := append([]byte("vdex027\x00"), 4, 0, 0, 0), 60
	for kind, size := range []int{4 * len(dexes), len(section), 50, 30} {
		for _, v := range []int{kind, at, size} {
			out = le.AppendUint32(out, uint32(v))
		}
		at += size
	}
	for _, d := range dexes {
		out = le.AppendUint32(out, crc32.ChecksumIEEE(d))
	}
	return slices.Concat(out, section, bytes.Repeat([]byte{7}, 80))
}

// makeSigned is payload behind a boot image header that says it is size bytes, and a signature's.
func makeSigned(payload []byte, size int) []byte {
	h := make([]byte, 1024)
	copy(h, "BOOT_IMAGE!")
	binary.LittleEndian.PutUint32(h[20:], 512)
	binary.LittleEndian.PutUint32(h[24:], uint32(size))
	copy(h[512:], "GSHV")
	return append(h, payload...)
}

// makeEFD is a package of images, each a stream by e behind its header and before noise, with a
// section of another kind between.
func makeEFD(e lzma.Settings, images ...[]byte) []byte {
	le := binary.LittleEndian
	noise := rand.New(rand.NewPCG(8, 0))
	section := func(kind uint32, size int) []byte {
		h := make([]byte, 160)
		copy(h, "\x00\x10\x12\x00\x00\x20\x11\x00\x00\x00\x00\x80")
		le.PutUint32(h[32:], 256<<10)
		le.PutUint32(h[40:], kind)
		le.PutUint32(h[44:], 1)
		le.PutUint32(h[64:], uint32(size))
		return h
	}
	b := make([]byte, 0x6c)
	copy(b, "RedBendEFDPackage")
	le.PutUint32(b[0x14:], 5)
	for i, im := range images {
		for range 5000 + i {
			b = append(b, byte(noise.Uint32()))
		}
		b = append(b, section(0x5c, 77)...)
		b = append(b, section(1, len(im))...)
		p := []byte{0x48, 0, 0, 1, 0}
		b = append(b, p...)
		props, err := lzma.ParseProps(p)
		if err != nil {
			panic(err)
		}
		enc, err := lzma.Encoder(props, e)
		if err != nil {
			panic(err)
		}
		plain := le.AppendUint32(make([]byte, 4), uint32(len(im)))
		plain = append(append(plain, make([]byte, 6)...), im...)
		if b, err = enc.CompressRaw(context.Background(), b, plain, true); err != nil {
			panic(err)
		}
	}
	b = append(b, "end"...)
	le.PutUint32(b[0x1c:], uint32(len(b)))
	return b
}

// makeUImage is payload behind a U-Boot header that says it is size bytes.
func makeUImage(payload []byte, size int) []byte {
	be := binary.BigEndian
	h := make([]byte, 64)
	be.PutUint32(h, 0x27051956)
	be.PutUint32(h[12:], uint32(size))
	copy(h[28:], []byte{5, 2, 2, 0})
	copy(h[32:], "Linux-2.6.35.3")
	be.PutUint32(h[4:], crc32.ChecksumIEEE(h))
	return append(h, payload...)
}

// makeSparse is fs as an Android sparse image, its runs of zero blocks left out.
func makeSparse(fs []byte) []byte {
	const bs = 4096
	le := binary.LittleEndian
	var body []byte
	chunks := uint32(0)
	for at := 0; at < len(fs); chunks++ {
		zero := func(at int) bool { return bytes.Equal(fs[at:at+bs], make([]byte, bs)) }
		end := at + bs
		for end < len(fs) && zero(end) == zero(at) {
			end += bs
		}
		kind, data := uint16(0xcac1), fs[at:end]
		if zero(at) {
			kind, data = 0xcac3, nil
		}
		body = le.AppendUint16(body, kind)
		body = le.AppendUint16(body, 0)
		body = le.AppendUint32(body, uint32((end-at)/bs))
		body = append(le.AppendUint32(body, uint32(12+len(data))), data...)
		at = end
	}
	h := []byte{0x3a, 0xff, 0x26, 0xed, 1, 0, 0, 0, 28, 0, 12, 0}
	for _, v := range []uint32{bs, uint32(len(fs) / bs), chunks, 0} {
		h = le.AppendUint32(h, v)
	}
	return append(h, body...)
}

// makeUBI is data as the one static volume of a UBI image.
func makeUBI(data []byte) []byte {
	const peb, vid, start = 64 << 10, 512, 1024
	be := binary.BigEndian
	sum := func(b []byte) []byte { return be.AppendUint32(b, ^crc32.ChecksumIEEE(b)) }
	var out []byte
	block := func(vol, lnum uint32, data []byte) {
		b := bytes.Repeat([]byte{0xff}, peb)
		h := append([]byte("UBI#\x01"), make([]byte, 55)...)
		be.PutUint32(h[16:], vid)
		be.PutUint32(h[20:], start)
		copy(b, sum(h))
		h = append([]byte("UBI!\x01\x02"), make([]byte, 54)...)
		for i, v := range []uint32{vol, lnum, 0, uint32(len(data))} {
			be.PutUint32(h[8+4*i:], v)
		}
		copy(b[vid:], sum(h))
		copy(b[start:], data)
		out = append(out, b...)
	}
	r := make([]byte, 168)
	be.PutUint32(r, 1000)
	be.PutUint16(r[14:], 4)
	copy(r[16:], "root")
	block(0x7fffefff, 0, sum(r))
	n := uint32(0)
	for part := range slices.Chunk(data, peb-start) {
		block(0, n, part)
		n++
	}
	return out
}

// makeTagrec is files as an update file of tagged records, each in parts of 64 KiB.
func makeTagrec(files []file) []byte {
	le := binary.LittleEndian
	out := []byte{1, 1, 0, 1, 0, 0, 0, 1, 0, 1}
	record := func(kind byte, body []byte) {
		out = le.AppendUint32(append(out, kind, 1, 0), uint32(len(body)))
		out = append(append(out, 1, 0), body...)
	}
	for _, f := range files {
		more := ""
		for part := range slices.Chunk(f.data, 64<<10) {
			record(2, []byte("TargetPath=/fs/;Name="+f.name+";Tag=FIL;"+more))
			record(4, part)
			more = "Append=On;"
		}
	}
	return out
}

func makeSquashFS(files []file) []byte { return makeSquashFSBy(files, squashfstest.Mksquashfs) }

func makeSquashFSBy(files []file, e gosquashfs.Encoder) []byte {
	m := squashfstest.Image{Encoder: e}
	for _, f := range files {
		m.File(f.name, f.data)
	}
	return m.Bytes()
}

func makeEROFS(files []file) (data []byte, inode int) {
	var m erofstest.Image
	for _, f := range files {
		m.File(f.name, f.data)
	}
	data = m.Bytes()
	return data, m.At[files[0].name]
}

func makeF3S(files []file) []byte {
	m := f3stest.Image{Log: 15, Mount: "/fs"}
	for _, f := range files {
		m.File(f.name, f.data)
	}
	return m.Bytes()
}

func makeFAT(exfat bool, files []file) []byte {
	m := fattest.Image{ExFAT: exfat, Cluster: 4, Scatter: true}
	for _, f := range files {
		m.Files = append(m.Files, fattest.File{Name: f.name, Data: f.data})
	}
	return m.Bytes()
}

func makeUBIFS(files []file) []byte {
	var m ubifstest.Image
	m.Inode(1, 0o040755, 0)
	for i, f := range files {
		m.File(1, strings.ReplaceAll(f.name, "/", "_"), uint32(100+i), f.data, ubifstest.LZO(8))
	}
	return m.Bytes()
}

// makePartclone is fs as a partclone image, format 0001, of bs-byte blocks: each non-zero
// block stored, and every fifth, with partclone's checksum run a byte at a time.
func makePartclone(fs []byte, bs int) []byte {
	total := len(fs) / bs
	h := make([]byte, 64+4096)
	copy(h, "partclone-image")
	copy(h[15:], "EXTFS")
	copy(h[30:], "0001")
	binary.LittleEndian.PutUint32(h[36:], uint32(bs))
	binary.LittleEndian.PutUint64(h[40:], uint64(len(fs)))
	binary.LittleEndian.PutUint64(h[48:], uint64(total))
	var body []byte
	bitmap := make([]byte, total)
	crc := uint32(0xffffffff)
	for b := range total {
		blk := fs[b*bs : (b+1)*bs]
		if b%5 != 0 && !slices.ContainsFunc(blk, func(c byte) bool { return c != 0 }) {
			continue
		}
		bitmap[b] = 1
		for range bs {
			crc = crc>>8 ^ crc32.IEEETable[byte(crc)^blk[0]]
		}
		body = binary.LittleEndian.AppendUint32(append(body, blk...), crc)
	}
	binary.LittleEndian.PutUint64(h[56:], uint64(len(body)/(bs+4)))
	return slices.Concat(h, bitmap, []byte("BiTmAgIc"), body)
}

// ingestCase is an object to ingest, and what ingest must make of it.
type ingestCase struct {
	name    string
	before  []byte // an earlier release, ingested first under the same path key; nil for none
	data    []byte
	wantOp  string // the recipe ingest must find for the top-level object; "" for none
	members int    // how many of files must be stored, decomposed out of it
	// streamed: data is read once, start to end, but for reread bytes of members whose head
	// and size were stored but whose bodies were not. Otherwise it is read more than once: not
	// streamed, or its stream failed and it was analyzed in place.
	streamed   bool
	reread     int
	scratch    int  // with before: bytes written to scratch space ingesting data
	failStream bool // tar's Stream fails partway, and ingest falls back
	// buildScratch is bytes written to scratch space building data: inputs built on demand
	// are streamed or, by a Random op, read at random, and only what is read again behind
	// a stream is kept aside.
	buildScratch int
	// passes is how many objects, at any depth, were stored by a recipe from one pass: a
	// child read from a pipe, as a decompressor writes it, is streamed as it is spooled.
	passes int
}

func TestIngestRebuild(t *testing.T) {
	spacing := efd.IndexSpacing
	t.Cleanup(func() { efd.IndexSpacing = spacing }) // once the parallel subtests end, as a defer is not
	efd.IndexSpacing = func(lzma.Props) int64 { return 1 << 20 }
	files := corpus(1)
	nested := makeZip([]file{{"inner.tar", makeTar(files)}, {"readme", []byte("hello")}}, zip.Store)
	// release2 is files with tool (70 KB) and lib/libfoo.so (5 KB) replaced by others.
	release2 := func(tool, lib file) []byte {
		fs := slices.Clone(files)
		fs[1], fs[3] = tool, lib
		return makeTar(fs)
	}
	flip := func(f file, path string, at int) file {
		b := slices.Clone(f.data)
		b[at] ^= 0xff
		return file{path, b}
	}
	tool, lib := files[1], files[3]
	tar2 := release2(flip(tool, "opt/tool", 100), lib)
	renamedLocal := makeZip(files, zip.Store)
	renamedLocal[30] = 'E' // the first local header's name
	omitted := makeZip(files[1:2], zip.Store)
	zvFile, _, _ := zipvfsFixture()
	sqlFile, _, _, _ := sqliteFixture()
	var sqlPages [][]byte
	var sqlOrder []int64 // slots in page order but the first two
	for b := sqlFile; len(b) > 0; b = b[zvPage:] {
		sqlPages = append(sqlPages, b[:zvPage])
		sqlOrder = append(sqlOrder, int64(len(sqlPages)))
	}
	sqlOrder[0], sqlOrder[1] = 2, 1
	zvSQL, _, _ := makeZipvfs(zvDefault, sqlPages, sqlOrder, nil)
	back := slices.Clone(sqlOrder)
	slices.Reverse(back)
	zvSQLBack, _, _ := makeZipvfs(zvDefault, sqlPages, back, nil) // the first slot wants the last page
	nzFile, _, _ := ndscFixture()
	nzSQL, _, _ := makeZipvfs(zvNDSC, sqlPages, back, nil)
	var same []int64
	for i := range int64(20) {
		same = append(same, i+1)
	}
	nzOther, _, _ := makeZipvfs(zvLiterals, slices.Repeat(sqlPages[:1], len(same)), same, nil)
	compactVdex := makeCompactVdex(t, fixDex, fixDex2)
	pieVdex, _ := oldVdex("019", cdexFile([]byte{1, 0, 0}, nil, 0), fixDex, fixDex2)
	tenVdex, _ := oldVdex("021", cdexFile([]byte{1, 0, 0}, nil, 0), fixDex, fixDex2)
	zi := makeZImage(makeGzip(makeTar(files)))
	single := slices.Concat(makeSingle(files), singleEnd)
	legacy := makeLZ4(makeTar(files), golz4.V1_8_2, lz4frame.Program{Level: 12, Legacy: true})
	lz := makeLZ4(makeTar(files), golz4.R116, lz4frame.Program{Level: 9, BlockSize: lz4frame.Block64K, BlockChecksum: true})
	xzs := makeXZ(t, makeTar(files), golzma.XZ5_8_5, nil)
	zst := makeZstd(t, makeTar(files), gozstd.V1_5_7.File(3))
	zstdJobs := gozstd.V1_5_7.File(1)
	zstdJobs.WindowLog = 18
	zstSkip := []byte("\x50\x2a\x4d\x18\x04\x00\x00\x00abcd")
	xzc := makeXZ(t, makeCpio(files), golzma.XZ5_8_5, nil)
	config := slices.Concat([]byte("IKCFG_ST"), makeGzip(bytes.Repeat([]byte("CONFIG_A=y\n"), 400)), []byte("IKCFG_ED"))
	tests := []ingestCase{
		{name: "tar", data: makeTar(files), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "cpio", data: makeCpio(files), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "concatenated cpio", data: append(makeCpio(files[:2]), makeCpio(files[2:])...), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		// Found stored by its head: hashed, not copied.
		{name: "tar, a stored member renamed", before: makeTar(files), data: release2(file{"opt/tool", tool.data}, lib), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		// Not copied, then read again once its SHA-256 is not stored.
		{name: "tar, a stored head and size with another body", before: makeTar(files), data: release2(flip(tool, "opt/tool", 69_000), lib),
			wantOp: "splice@1", members: 3, streamed: true, reread: len(tool.data), scratch: len(tool.data), passes: 1},
		{name: "tar, a new head", before: makeTar(files), data: release2(flip(tool, "opt/tool", 100), lib), wantOp: "splice@1", members: 3, streamed: true, scratch: len(tool.data), passes: 1},
		// Its head is all of it: a match is the same bytes.
		{name: "tar, members under 64 KiB, one new", before: makeTar(files), data: release2(file{"opt/tool", tool.data}, flip(lib, "lib/libbar.so", 0)),
			wantOp: "splice@1", members: 3, streamed: true, scratch: len(lib.data), passes: 1},
		// Analyzed from its copy in scratch space.
		{name: "tar.gz in tar", data: makeTar([]file{{"payload.tar.gz", makeGzip(makeTar(files))}, {"readme", []byte("hello")}}), wantOp: "splice@1", members: 3, streamed: true, passes: 2},
		{name: "tar, stream fails", data: makeTar(files), wantOp: "splice@1", members: 3, failStream: true},
		{name: "zip stored", data: makeZip(files, zip.Store), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		// Deflated members decompose through preflate, the smallest too.
		{name: "zip deflated", data: makeZip(files, zip.Deflate), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "tar.gz", data: makeGzip(makeTar(files)), wantOp: "splice@1", members: 3, passes: 1},
		{name: "cpio.gz", data: makeGzip(makeCpio(files)), wantOp: "splice@1", members: 3, passes: 1},
		// Its size is known only at the end, where its central directory is.
		{name: "zip.gz", data: makeGzip(makeZip(files, zip.Store)), wantOp: "splice@1", members: 3, passes: 1},
		{name: "tar.gz, stream fails", data: makeGzip(makeTar(files)), wantOp: "splice@1", members: 3, failStream: true},
		// Spooled, and its new member copied as it passes.
		{name: "tar.gz, a new head", before: makeGzip(makeTar(files)), data: makeGzip(tar2), wantOp: "splice@1", members: 3, passes: 1,
			scratch: len(tar2) + len(tool.data)},
		// Unpacked before it is named, but nothing copied: its members are found stored.
		{name: "tar.gz of a stored tar", before: makeTar(files), data: makeGzip(makeTar(files)), wantOp: "splice@1", members: 3, scratch: len(makeTar(files))},
		{name: "boot image with a gzipped cpio ramdisk", data: makeBootImage(makeGzip(makeCpio(files))), wantOp: "splice@1", members: 3, passes: 1},
		{name: "zipvfs database", data: zvFile, wantOp: "zipvfs@1"},
		{name: "sqlite database with zlib blobs", data: sqlFile, wantOp: "sqliteblob@1"},
		{name: "sqlite database with zlib blobs, by SQLite", data: sqliteDB(t, sizedZlib(false)), wantOp: "sqliteblob@1"},
		// Blobs zlib does not reproduce are left in the database.
		{name: "sqlite database with Go's zlib blobs", data: sqliteDB(t, sizedZlib(true))},
		// The plain database, its child, is decomposed in turn, and built to scratch space
		// for zipvfs@1 to read at random.
		{name: "zipvfs database of a sqlite database", data: zvSQL, wantOp: "zipvfs@1"},
		{name: "zipvfs database of a sqlite database, slots last page first", data: zvSQLBack, wantOp: "zipvfs@1"},
		{name: "zipvfs database of ndsc pages", data: nzFile, wantOp: "zipvfs@2"},
		{name: "zipvfs database of ndsc pages, of a sqlite database, slots last page first", data: nzSQL, wantOp: "zipvfs@2"},
		{name: "zipvfs database of ndsc pages by another encoder", data: nzOther},
		// The stream is guessed to run to the trailer at the end: wrong for these, and found.
		{name: "zImage of a gzipped tar", data: makeZImage(makeGzip(makeTar(files))), wantOp: "splice@1", members: 3, passes: 1},
		{name: "device tree", data: makeDTB(fixTree, nil, dtb.Params{}, 0), wantOp: "dtb@1"},
		{name: "device tree, its names in another order", data: makeDTB(fixTree, fixNames, dtb.Params{}, 9), wantOp: "dtb@1"},
		{name: "device tree, cut short", data: makeDTB(fixTree, nil, dtb.Params{}, 0)[:300]},
		{name: "uImage of a zImage", data: makeUImage(zi, len(zi)), wantOp: "splice@1", members: 3, passes: 1},
		{name: "uImage, padded", data: append(makeUImage(zi, len(zi)), make([]byte, 700)...), wantOp: "splice@1", members: 3, passes: 1},
		{name: "uImage, its header checksum wrong", data: flip(file{data: makeUImage(zi, len(zi))}, "", 40).data},
		{name: "uImage, its payload cut short", data: makeUImage(zi, len(zi)+1)},
		{name: "uImage of nothing", data: makeUImage(nil, 0)},
		{name: "uImage, its header cut short", data: makeUImage(nil, 1)[:63]},
		{name: "lz4, r116 -9, of a tar", data: lz, wantOp: "lz4@1", members: 3, passes: 1},
		{name: "lz4, v1.9.4, of a tar", data: makeLZ4(makeTar(files), golz4.V1_9_4, lz4frame.Program{Level: 1}), wantOp: "lz4@1", members: 3, passes: 1},
		{name: "lz4, its size in the header", data: makeLZ4(makeTar(files), golz4.V1_10_0, lz4frame.Program{Level: 12, ContentSize: true, NoContentChecksum: true}), wantOp: "lz4@1", members: 3, passes: 1},
		{name: "lz4 of nothing", data: makeLZ4(nil, golz4.V1_9_4, lz4frame.Program{Level: 9})},
		{name: "lz4, blocks linked", data: makeLZ4(slices.Concat(makeTar(files), makeTar(files)), golz4.V1_9_4, lz4frame.Program{Level: 9, BlockSize: lz4frame.Block64K, Linked: true})},
		{name: "lz4, of a big-endian machine", data: makeLZ4(makeTar(files), golz4.V1_9_4, lz4frame.Program{Version: golz4.Version{Machine: golz4.BigEndian64}, Level: 9}), wantOp: "lz4@1", members: 3, passes: 1},
		{name: "lz4, accelerated", data: makeLZ4(makeTar(files), golz4.V1_9_4, lz4frame.Program{Level: -7})},
		{name: "lz4, blocks of a size in bytes", data: makeLZ4(makeTar(files), golz4.V1_9_4, lz4frame.Program{Level: 9, BlockBytes: 40000})},
		{name: "lz4, legacy", data: legacy, wantOp: "lz4@1", members: 3, passes: 1},
		{name: "lz4, legacy, fast", data: makeLZ4(makeTar(files), golz4.V1_9_4, lz4frame.Program{Level: 1, Legacy: true}), wantOp: "lz4@1", members: 3, passes: 1},
		{name: "lz4, legacy, of nothing", data: legacy[:4]},
		{name: "lz4, legacy, its first block of no size", data: append(slices.Clone(legacy[:4]), make([]byte, 5000)...)},
		{name: "lz4, legacy, cut short", data: legacy[:len(legacy)-9]},
		{name: "lz4, legacy, bytes after it", data: append(slices.Clone(legacy), 0)},
		{name: "lz4, legacy, its size after it", data: binary.LittleEndian.AppendUint32(slices.Clone(legacy), uint32(len(makeTar(files))))},
		{name: "lz4, legacy, twice", data: slices.Concat(legacy, legacy)},
		{name: "lz4, its last byte wrong", data: flip(file{data: lz}, "", len(lz)-1).data},
		{name: "lz4, a byte in a block wrong", data: flip(file{data: lz}, "", len(lz)/2).data},
		{name: "lz4, cut short", data: lz[:len(lz)-9]},
		{name: "lz4, bytes after it", data: append(slices.Clone(lz), 0)},
		{name: "lz4, its header checksum wrong", data: flip(file{data: lz}, "", 6).data},
		{name: "xz of a tar", data: xzs, wantOp: "xz@1", members: 3, passes: 1},
		{name: "xz, 5.2.5, threads", data: makeXZ(t, makeTar(files), golzma.XZ5_2_5, func(p *goxz.Program) { p.Threaded, p.BlockSize = true, 30_000 }), wantOp: "xz@1", members: 3, passes: 1},
		{name: "xz, a filter, SHA-256", data: makeXZ(t, makeTar(files), golzma.XZ5_4_7, func(p *goxz.Program) {
			p.Filters, p.Check = []goxz.Filter{{ID: goxz.ARM64}}, goxz.SHA256
		}), wantOp: "xz@1", members: 3, passes: 1},
		{name: "xz, no check", data: makeXZ(t, makeTar(files), golzma.XZ5_0_0, func(p *goxz.Program) { p.Check = goxz.None }), wantOp: "xz@1", members: 3, passes: 1},
		{name: "xz, two streams, zeros after each", data: slices.Concat(makeXZ(t, makeTar(files)[:50_000], golzma.XZ5_8_5, nil), make([]byte, 8), makeXZ(t, makeTar(files)[50_000:], golzma.XZ5_2_5, nil), make([]byte, 4)), wantOp: "xz@1", members: 3, passes: 1},
		{name: "xz of nothing", data: makeXZ(t, nil, golzma.XZ5_8_5, nil)},
		{name: "xz, cut short", data: xzs[:len(xzs)-9]},
		{name: "xz, bytes after it", data: append(slices.Clone(xzs), 1, 2, 3, 4)},
		{name: "xz, a byte in a block wrong", data: flip(file{data: xzs}, "", len(xzs)/2).data},
		{name: "xz, its last byte wrong", data: flip(file{data: xzs}, "", len(xzs)-1).data},
		{name: "xz, its header's checksum wrong", data: flip(file{data: xzs}, "", 8).data},
		{name: "zstd of a tar", data: zst, wantOp: "zstd@1", members: 3, passes: 1},
		{name: "zstd, 1.4.8, level 19, from a pipe", data: makeZstd(t, makeTar(files), gozstd.V1_4_8.Pipe(19)), wantOp: "zstd@1", members: 3, passes: 1},
		{name: "zstd, by several jobs", data: makeZstd(t, makeTar(append(files, file{"long", text(8, 3<<20)})), zstdJobs), wantOp: "zstd@2", members: 3, passes: 1},
		{name: "zstd, by the library", data: makeZstd(t, makeTar(files), gozstd.V1_3_8.Simple(-5)), wantOp: "zstd@1", members: 3, passes: 1},
		{name: "zstd, two frames, skippable ones about them", data: slices.Concat(zstSkip, makeZstd(t, makeTar(files)[:50_000], gozstd.V1_5_7.File(3)), zstSkip, makeZstd(t, makeTar(files)[50_000:], gozstd.V1_4_4.Simple(9)), zstSkip), wantOp: "zstd@1", members: 3, passes: 1},
		{name: "zstd of nothing", data: makeZstd(t, nil, gozstd.V1_5_7.File(3))},
		{name: "zstd, cut short", data: zst[:len(zst)-9]},
		{name: "zstd, bytes after it", data: append(slices.Clone(zst), 1, 2, 3, 4)},
		{name: "zstd, a byte in a block wrong", data: flip(file{data: zst}, "", len(zst)/2).data},
		{name: "zstd, its last byte wrong", data: flip(file{data: zst}, "", len(zst)-1).data},
		{name: "zstd by another encoder", data: kpZstd(t, makeTar(files))},
		{name: "arm64 kernel, files in it", data: makeImage(config, xzc), wantOp: "splice@1", members: 3, passes: 1},
		{name: "arm64 kernel, its configuration last", data: makeImage(xzc, config), wantOp: "splice@1", members: 3, passes: 1},
		{name: "arm64 kernel, two archives", data: makeImage(xzc, makeXZ(t, makeCpio(corpus(9)), golzma.XZ5_8_5, nil)), wantOp: "splice@1", members: 3, passes: 2},
		{name: "arm64 kernel, an archive's end missing, then a whole one", data: makeImage(xzc[:len(xzc)-12], xzc), wantOp: "splice@1", members: 3, passes: 1},
		{name: "arm64 kernel, a RAM disk beside its configuration", data: makeImage(config, append(makeCpio(files), make([]byte, 512)...)), wantOp: "splice@1", members: 3, passes: 1},
		{name: "arm64 kernel, its headers, which stay whole", data: makeImage(config, xzs), wantOp: "splice@1"},
		{name: "arm64 kernel, an archive no encoder makes", data: makeImage(flip(file{data: xzc}, "", len(xzc)/2).data), wantOp: "splice@1"},
		{name: "arm64 kernel, nothing in it", data: makeImage()},
		{name: "arm64 kernel, its configuration's end missing", data: makeImage(config[:len(config)-8])},
		{name: "arm64 kernel, headers of xz alone", data: makeImage(bytes.Repeat(xzs[:12], 100))},
		{name: "single image", data: single, wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "single image, more after its end", data: slices.Concat(single, makeTar(files)[:5000]), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "single image without its last record", data: makeSingle(files), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "single image that ends in a header", data: single[:len(single)-100], wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "single image, an empty file in it", data: slices.Concat(makeSingle(append([]file{{name: "empty"}}, files...)), singleEnd), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "single image in another", data: slices.Concat(makeSingle([]file{{"inner.bin", single}}), singleEnd), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "single image.gz", data: makeGzip(single), wantOp: "splice@1", members: 3, passes: 1},
		{name: "single image of nothing", data: slices.Concat(makeSingle(nil), singleEnd)},
		{name: "single image, a file cut short", data: single[:3000]},
		{name: "single image, a size past any", data: slices.Concat(single[:256+248], bytes.Repeat([]byte{0xff}, 8), single[512:])},
		{name: "vdex", data: makeVdex(3, "039", 5001, 3000, 400_002), wantOp: "splice@1", streamed: true, passes: 1},
		{name: "vdex.gz", data: makeGzip(makeVdex(2, "035", 5001, 3000)), wantOp: "splice@1", passes: 1},
		{name: "vdex of compact files", data: compactVdex, wantOp: "cdex@1"},
		{name: "vdex of compact files, a checksum wrong", data: flip(file{data: compactVdex}, "", 60).data},
		{name: "vdex of compact files, a byte of one wrong", data: flip(file{data: compactVdex}, "", len(compactVdex)-300).data},
		{name: "vdex of compact files, cut short", data: compactVdex[:len(compactVdex)-100]},
		{name: "vdex of compact files that are not", data: bytes.Replace(makeVdex(1, "001", 5000), []byte("dex\n"), []byte("cdex"), 1)},
		{name: "vdex of Android 9", data: pieVdex, wantOp: "cdex@2"},
		{name: "vdex of Android 10", data: tenVdex, wantOp: "cdex@2"},
		{name: "vdex of Android 9, a checksum wrong", data: flip(file{data: pieVdex}, "", 20).data},
		{name: "vdex of Android 9, a byte of a file wrong", data: flip(file{data: pieVdex}, "", len(pieVdex)-300).data},
		{name: "vdex of Android 9, cut short", data: pieVdex[:len(pieVdex)-100]},
		{name: "vdex of Android 9, more files than there are", data: slices.Concat(pieVdex[:12], []byte{255, 255, 255, 255}, pieVdex[16:])},
		{name: "vdex of a DEX container", data: makeContainerVdex(3, 5000, 3000, 400_001), wantOp: "splice@1", streamed: true, passes: 1},
		{name: "vdex of a DEX container, a checksum short", data: makeContainerVdex(2, 5000, 3000, 400_001)},
		{name: "vdex of a DEX container of a wrong size", data: makeVdex(1, "041", 5000)},
		{name: "vdex of nothing", data: makeVdex(0, "039")},
		{name: "vdex, a file cut short", data: makeVdex(2, "039", 5000, 3000)[:6000]},
		{name: "signed image of lz4", data: append(makeSigned(lz, len(lz)), make([]byte, 11)...), wantOp: "splice@1", members: 3, passes: 1},
		{name: "signed image, its payload cut short", data: makeSigned(lz, len(lz)+1)},
		{name: "signed image of nothing", data: makeSigned(nil, 0)},
		{name: "two-member gzip", data: append(makeGzip(makeTar(files[:2])), makeGzip(makeTar(files[2:]))...), wantOp: "splice@1", members: 3, passes: 2},
		{name: "zlib stream of a tar", data: makeZlib(makeTar(files), zlib.DefaultCompression), wantOp: "splice@1", members: 3, passes: 1},
		// A package's parts compressed a block at a time: streams back to back, to the end.
		{name: "zlib streams back to back", data: append(makeZlib(makeTar(files[:2]), zlib.BestSpeed), makeZlib(makeTar(files[2:]), zlib.BestSpeed)...), wantOp: "splice@1", members: 3, passes: 2},
		{name: "tar.gz padded with zeros", data: append(makeGzip(makeTar(files)), make([]byte, 512)...), wantOp: "splice@1", members: 3, passes: 1},
		{name: "tar.gz by system gzip", data: sysGzip(t, makeTar(files)), wantOp: "splice@1", members: 3, passes: 1},
		// Over preflate's default effort limit, which refused level 9 past a few MB of code.
		{name: "large tar.gz by gzip -9", data: sysGzip(t, makeTar(append(slices.Clone(files), file{"big.bin", machineCode(t, 8<<20)}))), wantOp: "splice@1", members: 3, passes: 1},
		{name: "tar in zip", data: nested, wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "tar in a deflated zip", data: makeZip([]file{{"inner.tar", makeTar(files)}, {"readme", []byte("hello")}}, zip.Deflate), wantOp: "splice@1", members: 3, streamed: true, passes: 2},
		{name: "zip with a directory and a comment", data: withComment(makeZip(append([]file{{"etc/", nil}}, files...), zip.Store), "built by hand"),
			wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		{name: "zip with a signing block before its directory", data: withSigningBlock(makeZip(files, zip.Store)), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
		// Analyze reads names from the central directory: a stream that disagrees falls back.
		{name: "zip with a local name not its directory's", data: renamedLocal, wantOp: "splice@1", members: 3},
		// A member left behind its directory, as by an in-place delete, is the residue's.
		{name: "zip with a member its directory omits", data: append(slices.Clone(omitted[:dirOffset(omitted)]), nested...), wantOp: "splice@1", members: 3, passes: 1},
		// A package whose one inner zip is locked with its build date.
		{name: "zip encrypted with the date", data: makeZip([]file{
			{"pkg/info.ini", []byte("CPU.timestamp = 202601071722\n")},
			{"pkg/locked.zip", makeCryptZip([]file{{"inner.zip", makeZip(files, zip.Store)}}, "260107", zip.Deflate)},
		}, zip.Store), wantOp: "splice@1", members: 3, streamed: true, passes: 2},
		{name: "zip encrypted with no known password", data: makeCryptZip([]file{{"payload.tar", makeTar(files)}}, "not a date", zip.Deflate), wantOp: "splice@1", streamed: true, passes: 1},
		{name: "not an archive", data: []byte("just some bytes")},
		{name: "empty"},
		// Its stream fails as Analyze does.
		{name: "truncated tar", data: makeTar(files)[:3000]},
	}
	if _, err := exec.LookPath("zip"); err == nil {
		tests = append(tests,
			ingestCase{name: "zip encrypted, stored, by Info-ZIP", data: infoZip(t, []file{{"payload.tar", makeTar(files)}}, "991231", true, false), wantOp: "splice@1", members: 3, streamed: true, passes: 2},
			ingestCase{name: "zip encrypted, streamed by Info-ZIP", data: infoZip(t, []file{{"payload.tar", makeTar(files)}}, "000101", false, true), wantOp: "splice@1", members: 3, streamed: true, passes: 2},
			ingestCase{name: "zip by Info-ZIP", data: infoZip(t, files, "", false, false), wantOp: "splice@1", members: 3, streamed: true, passes: 1},
			ingestCase{name: "zip64 by Info-ZIP", data: infoZipStdin(t, makeTar(files), false), wantOp: "splice@1", members: 3, streamed: true, passes: 2},
			ingestCase{name: "zip64 piped by Info-ZIP", data: infoZipStdin(t, makeTar(files), true), wantOp: "splice@1", members: 3, streamed: true, passes: 2},
		)
	} else {
		t.Log("no zip: Info-ZIP rows skipped")
	}
	tests = append(tests, ingestCase{name: "tar in a UBI volume", data: makeUBI(makeTar(files)), wantOp: "splice@1", members: 3, passes: 1})
	tests = append(tests, ingestCase{name: "UBIFS", data: makeUBIFS(files), wantOp: "lzoblocks@2", members: 3})
	sq, tr, f3 := makeSquashFS(files), makeTagrec(files), makeF3S(files)
	er, erInode := makeEROFS(files)
	ev := veritytest.Image(er, []byte("salt"), true)
	ef := makeEFD(lzma.Settings{Finder: "bt4", Nice: 64}, makeTar(files), corpus(9)[1].data)
	tests = append(tests,
		ingestCase{name: "efd, a tar in it", data: ef, wantOp: "splice@1", members: 3, passes: 1},
		ingestCase{name: "efd, an image over what encoders are tried on", data: makeEFD(lzma.Settings{Finder: "bt4", Nice: 64}, makeTar(append(slices.Clone(files), file{"big.bin", machineCode(t, 3<<20)}))), wantOp: "splice@1", members: 3, passes: 1},
		ingestCase{name: "efd, by another encoder", data: makeEFD(lzma.Settings{Fast: true, Finder: "hc3", Nice: 9}, makeTar(files)), wantOp: "splice@1"},
		ingestCase{name: "efd, its size wrong", data: append(slices.Clone(ef), 0)},
		ingestCase{name: "efd of no images", data: makeEFD(lzma.Settings{})},
		ingestCase{name: "squashfs", data: sq, wantOp: "zlibblocks@1", members: 3},
		ingestCase{name: "squashfs of zstd blocks", data: makeSquashFSBy(files, gosquashfs.Encoder{Compressor: gosquashfs.Zstd, Release: 10507, Level: 15}), wantOp: "zstdblocks@1", members: 3},
		ingestCase{name: "squashfs, a byte of its inodes wrong", data: flip(file{data: sq}, "", int(binary.LittleEndian.Uint64(sq[64:]))+9).data},
		ingestCase{name: "squashfs with verity", data: veritytest.Image(padded(slices.Clone(sq)), []byte("salt"), true), wantOp: "verity@1", members: 3},
		ingestCase{name: "squashfs, cut short", data: sq[:len(sq)-4096]},
		ingestCase{name: "erofs", data: er, wantOp: "lz4blocks@1", members: 3},
		ingestCase{name: "erofs, an inode's format wrong", data: flip(file{data: er}, "", erInode+1).data},
		ingestCase{name: "erofs, cut short", data: er[:len(er)-4096]},
		ingestCase{name: "erofs with verity", data: ev, wantOp: "verity@1", members: 3},
		ingestCase{name: "erofs with verity, no FEC", data: veritytest.Image(er, nil, false), wantOp: "verity@1", members: 3},
		ingestCase{name: "erofs with verity, a hash wrong", data: flip(file{data: ev}, "", len(er)).data, wantOp: "lz4blocks@1", members: 3},
		ingestCase{name: "erofs with verity, a parity byte wrong", data: flip(file{data: ev}, "", len(ev)-4*4096-1).data, wantOp: "lz4blocks@1", members: 3},
		ingestCase{name: "tagged records", data: tr, wantOp: "splice@1", members: 3},
		ingestCase{name: "tagged records, a length wrong", data: flip(file{data: tr}, "", 13).data},
		ingestCase{name: "tagged records, cut short", data: tr[:len(tr)-1]},
		ingestCase{name: "f3s", data: f3, wantOp: "splice@1", members: 3},
		ingestCase{name: "f3s, a tar in it", data: makeF3S([]file{{"payload.tar", makeTar(files)}}), wantOp: "splice@1", members: 3, passes: 1},
		ingestCase{name: "f3s, a status wrong", data: flip(file{data: f3}, "", 32<<10-29).data},
		ingestCase{name: "f3s, cut short", data: f3[:len(f3)-32<<10]},
		ingestCase{name: "FAT", data: makeFAT(false, files), wantOp: "blockmap@1", members: 3},
		ingestCase{name: "FAT, a tar in it", data: makeFAT(false, []file{{"payload.tar", makeTar(files)}}), wantOp: "blockmap@1", members: 3, passes: 1},
		ingestCase{name: "exFAT", data: makeFAT(true, files), wantOp: "blockmap@1", members: 3},
		ingestCase{name: "exFAT, a tar in it", data: makeFAT(true, []file{{"payload.tar", makeTar(files)}}), wantOp: "blockmap@1", members: 3, passes: 1},
	)
	if mke2fs() != "" {
		tests = append(tests,
			ingestCase{name: "ext4", data: makeExt4(t, files, "8M", "-t", "ext4"), wantOp: "blockmap@1", members: 3},
			ingestCase{name: "ext4, 1 KiB blocks", data: makeExt4(t, files, "8M", "-t", "ext4", "-b", "1024"), wantOp: "blockmap@1", members: 3},
			// As Android images are built: each group's inode table in its own group.
			ingestCase{name: "ext3", data: makeExt4(t, files, "8M", "-t", "ext3"), wantOp: "blockmap@1", members: 3},
			ingestCase{name: "ext2, 1 KiB blocks", data: makeExt4(t, files, "8M", "-t", "ext2", "-b", "1024"), wantOp: "blockmap@1", members: 3},
			ingestCase{name: "ext4 without flex_bg", data: makeExt4(t, files, "8M", "-t", "ext4", "-O", "^flex_bg", "-b", "1024"), wantOp: "blockmap@1", members: 3},
			ingestCase{name: "tar in ext4", data: makeExt4(t, []file{{"payload.tar", makeTar(files)}}, "8M", "-t", "ext4"), wantOp: "blockmap@1", members: 3, passes: 1},
			ingestCase{name: "partclone image of ext4", data: makePartclone(makeExt4(t, files, "8M", "-t", "ext4", "-b", "4096"), 4096), wantOp: "partclone@1", members: 3},
			ingestCase{name: "sparse image of ext4", data: makeSparse(makeExt4(t, files, "8M", "-t", "ext4", "-b", "4096")), wantOp: "splice@1", members: 3},
			ingestCase{name: "ext4 with verity", data: veritytest.Image(makeExt4(t, files, "8M", "-t", "ext4", "-b", "4096"), []byte("salt"), true), wantOp: "verity@1", members: 3},
			// Over 1024 blocks stored: a checkpoint.
			ingestCase{name: "partclone image of ext4, 1 KiB blocks", data: makePartclone(makeExt4(t, files, "8M", "-t", "ext4", "-b", "1024"), 1024), wantOp: "partclone@1", members: 3},
		)
	} else {
		t.Log("no mke2fs: ext4 rows skipped")
	}
	stores := map[string]func(t *testing.T) reassemble.Store{}
	for _, h := range []reassemble.HashAlgo{reassemble.HashBLAKE3, reassemble.HashSHA256} {
		stores["mem/"+string(h)] = func(t *testing.T) reassemble.Store { return memstore.NewWith(h) }
		stores["fs/"+string(h)] = func(t *testing.T) reassemble.Store {
			s, err := fsstore.InitWith(t.TempDir(), fsstore.Settings{Hash: h})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		}
	}
	var tables atomic.Int64 // objects checked for a range table
	t.Cleanup(func() {
		if tables.Load() == 0 && !t.Failed() {
			t.Error("no object large enough for a range table: the check is vacuous")
		}
	})
	for sname, newStore := range stores {
		t.Run(sname, func(t *testing.T) {
			t.Parallel()
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					reg := Registry()
					if tt.failStream {
						if err := reg.ReplaceAnalyzer(failingStreamer{}); err != nil {
							t.Fatal(err)
						}
					}
					ctx := context.Background()
					// ingest ingests the row into a's store, returning the bytes read of data, and
					// written to scratch space meanwhile; writes are what an fsstore wrote to disk.
					var writes func() (written, dropped, stored int64)
					var passes atomic.Int64 // of the row's data
					ingest := func(st reassemble.Store, reg *reassemble.Registry, opts ...reassemble.Option) (*reassemble.Archive, reassemble.Digests, int64, int64) {
						cs := &scratchCounter{Store: st}
						a := newArchive(t, cs, reg, opts...)
						hint := reassemble.Hint{}
						if tt.before != nil {
							if _, err := a.Ingest(ctx, bytes.NewReader(tt.before), reassemble.Hint{Path: "release1.tar"}); err != nil {
								t.Fatal(err)
							}
							hint.Path = "release2.tar"
						}
						r := &countingReader{Reader: bytes.NewReader(tt.data)}
						cs.n.Store(0)
						passes.Store(0)
						writes = diskWrites(t, st)
						d, err := a.Ingest(ctx, r, hint)
						if err != nil {
							t.Fatal(err)
						}
						return a, d, r.n.Load(), cs.n.Load()
					}
					st := newStore(t)
					logf := func(format string, args ...any) {
						if strings.Contains(format, "proven from one pass") {
							passes.Add(1)
						}
						t.Logf(format, args...)
					}
					a, d, read, scratch := ingest(st, reg, reassemble.WithLog(logf), reassemble.WithProofHold(0),
						reassemble.WithBuildCache(0)) // whose files are no leftovers
					if n := passes.Load(); n != int64(tt.passes) {
						t.Errorf("%d objects stored from one pass, want %d", n, tt.passes)
					}
					if want := int64(len(tt.data) + tt.reread); tt.streamed && read != want {
						t.Errorf("read %d bytes of the original, want %d", read, want)
					} else if !tt.streamed && len(tt.data) > 0 && read <= want {
						t.Errorf("read %d bytes of the original, want more than once", read)
					}
					if tt.before != nil && scratch != int64(tt.scratch) {
						t.Errorf("wrote %d bytes to scratch space, want %d", scratch, tt.scratch)
					}
					// Every byte written to disk is a blob's as stored, or scratch dropped: a blob
					// is written once, in its stored form.
					if w, dropped, stored := writes(); w-dropped != stored {
						t.Errorf("wrote %d bytes to disk, %d of them dropped, for %d bytes of blobs", w, dropped, stored)
					}
					checkHeads(t, a, st)
					if fs, ok := st.(interface{ TempDir() string }); ok {
						if left, _ := filepath.Glob(filepath.Join(fs.TempDir(), "*")); len(left) != 0 {
							t.Errorf("ingest left temporary files: %v", left)
						}
					}
					var got bytes.Buffer
					built := &scratchCounter{Store: st}
					if err := newArchive(t, built, reg).Build(ctx, d.ID, &got); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got.Bytes(), tt.data) {
						t.Fatal("rebuild differs from the original")
					}
					if n := built.n.Load(); n != int64(tt.buildScratch) {
						t.Errorf("wrote %d bytes to scratch space building, want %d", n, tt.buildScratch)
					}
					// Ingested any other way, the store is the same: children one at a time, not
					// streamed, streamed and built as well as proven, with aliases taken as
					// objects are stored, which leaves ingest's alias step nothing to do, with every
					// object hashed across cores, with the top object hashed as it is decomposed,
					// or with deflate streams held for their proofs once they are proven.
					for _, other := range []struct {
						name    string
						reg     *reassemble.Registry
						opt     reassemble.Option
						aliased bool // in a store of the row's kind
						held    bool // proof hold left at its default, then proven
						later   bool // proven after the ingest, not by it
					}{
						{"one at a time", reg, reassemble.WithConcurrency(1), false, false, false},
						{"in place", inPlace(t), reassemble.WithLog(t.Logf), false, false, false},
						{"rebuilt", reg, reassemble.WithRebuildAll(true), false, false, false},
						{"aliases at ingest", reg, reassemble.WithIngestAliases(true), true, false, false},
						{"hashed across cores", reg, reassemble.WithWideHash(1), false, false, false},
						// Reported, as a large object is: a new top object is hashed as it is
						// decomposed, not before.
						{"hashed alongside decomposition", reg, reassemble.WithProgressMin(0), false, false, false},
						{"held, then proven", reg, reassemble.WithIngestProofs(false), false, true, true},
						// The ingest proves them on idle cores, leaving Prove nothing: alone, and
						// from the builds that take aliases.
						{"held, proven at ingest", reg, reassemble.WithLog(t.Logf), false, true, false},
						{"held, proven with aliases at ingest", reg, reassemble.WithIngestAliases(true), true, true, false},
					} {
						var o reassemble.Store = memstore.NewWith(st.Identity())
						if other.aliased {
							o = newStore(t)
						}
						hold := reassemble.WithProofHold(0)
						if other.held {
							hold = reassemble.WithProofHold(reassemble.DefaultProofHold)
						}
						oa, od, _, _ := ingest(o, other.reg, other.opt, hold, reassemble.WithLog(t.Logf))
						if other.held {
							streams := 0 // what the hold applies to
							st.AllRecipes(func(r *reassemble.Recipe) error {
								if r.Op == "preflate@1" || r.Op == "rankflate@1" {
									streams++
								}
								return nil
							})
							if !other.later {
								streams = 0
							}
							if rep, err := oa.Prove(ctx); err != nil || rep.Disproven != 0 || rep.Proven != streams {
								t.Errorf("%s: %d proven, %d disproven, %v; want %d proven", other.name, rep.Proven, rep.Disproven, err, streams)
							}
						}
						if got, want := storeShape(t, st), storeShape(t, o); !slices.Equal(got, want) {
							t.Errorf("stored %v, %s %v", got, other.name, want)
						}
						if !other.aliased {
							continue
						}
						// It took every kind it waits for; optional ones, if taken, verify below.
						if rep, err := oa.AliasesFrom(ctx, []reassemble.Hash{od.ID}, nil); err != nil || rep.Objects != 0 {
							t.Errorf("alias step after ingest took them: %+v, %v", rep, err)
						}
						if _, err := oa.Verify(ctx, od.ID, true); err != nil {
							t.Error(err)
						}
					}
					if fs, ok := st.(interface{ TempDir() string }); ok {
						if left, _ := filepath.Glob(filepath.Join(fs.TempDir(), "*")); len(left) != 0 {
							t.Errorf("building left temporary files: %v", left)
						}
					}

					rs, err := st.Recipes(d.ID)
					if err != nil {
						t.Fatal(err)
					}
					_, blobErr := st.BlobSize(d.ID)
					switch {
					case tt.wantOp == "" && (len(rs) != 0 || blobErr != nil):
						t.Errorf("want the original stored as a blob, got %d recipes, blob: %v", len(rs), blobErr)
					case tt.wantOp != "" && (len(rs) != 1 || rs[0].Op != tt.wantOp):
						t.Errorf("want one %s recipe, got %d", tt.wantOp, len(rs))
					case tt.wantOp != "" && blobErr == nil:
						t.Error("the decomposed original's bytes are still stored")
					}

					stored := 0
					for _, f := range files {
						if _, err := st.BlobSize(st.Identity().Sum(f.data)); err == nil && len(f.data) > 0 {
							stored++
						}
					}
					if stored != tt.members {
						t.Errorf("%d of the files are stored, want %d", stored, tt.members)
					}
					// What ingest left whole, a rescan does too: neither depends on the store's kind.
					if sname == "mem/"+string(reassemble.HashSHA256) {
						if rep, err := newArchive(t, st, reg).Rescan(ctx); err != nil || rep.Decomposed != 0 || rep.Joined != 0 {
							t.Errorf("a rescan after ingest decomposed more: %+v, %v", rep, err)
						}
					}

					// Ingest recorded the range table of every object of more than one group (Verify,
					// below, would record a missing one).
					sizes := map[reassemble.Hash]int64{}
					st.Blobs(func(h reassemble.Hash, n int64) error { sizes[h] = n; return nil })
					st.AllRecipes(func(r *reassemble.Recipe) error { sizes[r.Target.ID] = r.Target.Size; return nil })
					for h, n := range sizes {
						if chunktree.Groups(n) < 2 {
							continue
						}
						tables.Add(1)
						if tb, err := st.ChunkTable(h); err != nil || tb == nil {
							t.Errorf("%s (%d bytes) has no range table: %v", h, n, err)
						} else if _, err := chunktree.Parse(tb, n, st.Identity() == reassemble.HashBLAKE3, h); err != nil {
							t.Errorf("%s: %v", h, err)
						}
					}
					// Any range reads as the original's bytes there: through ops' BuildRange with the
					// range cache (each archive kept across its ranges, so later ones hit it), and, in
					// one kind of store (neither depends on it), without the cache and through builds
					// from the start.
					ras := []*reassemble.Archive{newArchive(t, st, reg)}
					if sname == "fs/"+string(reassemble.HashBLAKE3) {
						ras = append(ras, newArchive(t, st, reg, reassemble.WithRangeCache(0)),
							newArchive(t, st, optest.Unranged(reg), reassemble.WithRangeCache(0)))
					}
					for _, ra := range ras {
						optest.RandomRanges(t, ra, d.ID, tt.data, 1, 16)
					}

					// Once the alias step has run, every object stored, the original and each member,
					// is found by its aliases, which verify against its bytes.
					if _, err := a.Aliases(ctx); err != nil {
						t.Fatal(err)
					}
					if _, err := a.Verify(ctx, d.ID, true); err != nil {
						t.Fatal(err)
					}
					all := [][]byte{tt.data}
					for _, f := range files {
						if ok, _ := a.Exists(st.Identity().Sum(f.data)); ok {
							all = append(all, f.data)
						}
					}
					for _, b := range all {
						h := st.Identity().Sum(b)
						for _, dg := range digestsOf(b) {
							hs, err := a.Lookup(dg)
							if err != nil || !slices.Contains(hs, h) {
								t.Errorf("lookup %s: %v, %v", dg, hs, err)
							}
						}
						if rows, _ := st.Aliases(h); len(rows) != len(reassemble.AllAliasKinds())-btoi(st.Identity() == reassemble.HashSHA256) {
							t.Errorf("%s has %d aliases", h, len(rows))
						}
					}
					// Objects decomposing made up have none, and every other object has them all.
					syn, _ := st.Note("reassemble:synthetic")
					isSyn := map[reassemble.Hash]bool{}
					for _, s := range syn {
						h, _ := reassemble.ParseHash(s)
						isSyn[h] = true
					}
					if (tt.wantOp == "zipvfs@1" || tt.wantOp == "zipvfs@2" || tt.wantOp == "sqliteblob@1") && len(isSyn) == 0 {
						t.Errorf("%s stored nothing synthetic", tt.wantOp)
					}
					objects := map[reassemble.Hash]bool{}
					st.Blobs(func(h reassemble.Hash, _ int64) error { objects[h] = true; return nil })
					st.AllRecipes(func(r *reassemble.Recipe) error { objects[r.Target.ID] = true; return nil })
					for h := range objects {
						rows, _ := st.Aliases(h)
						if isSyn[h] != (len(rows) == 0) {
							t.Errorf("%s, synthetic %v, has %d aliases", h, isSyn[h], len(rows))
						}
					}
					// sqliteblob's inputs are stored as data: no analyzer tried, rescan leaves them.
					st.AllRecipes(func(r *reassemble.Recipe) error {
						if !strings.HasPrefix(r.Op, "sqliteblob@") {
							return nil
						}
						for i, kind := range []string{"sqlite-blobs", "sqlite-skeleton"} {
							if in := r.Inputs[i].Ref; in != nil {
								if tried, _ := st.Tried(in.ID, kind); !slices.Equal(tried, []string{"raw"}) {
									t.Errorf("%s (%s) tried by %v", in.ID, kind, tried)
								}
							}
						}
						return nil
					})
				})
			}
		})
	}
}

// digestsOf is b's digests of a few kinds, taken here with the standard library: every
// object is found by them once the alias step has run.
func digestsOf(b []byte) []reassemble.Digest {
	m, s1, s2 := md5.Sum(b), sha1.Sum(b), sha256.Sum256(b)
	return []reassemble.Digest{
		{Kind: reassemble.KindMD5, Hex: hex.EncodeToString(m[:]), Size: reassemble.NoSize},
		{Kind: reassemble.KindSHA1, Hex: hex.EncodeToString(s1[:]), Size: reassemble.NoSize},
		{Kind: reassemble.KindSHA256, Hex: hex.EncodeToString(s2[:]), Size: reassemble.NoSize},
		{Kind: reassemble.KindCRC32, Hex: fmt.Sprintf("%08x", crc32.ChecksumIEEE(b)), Size: int64(len(b))},
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// diskWrites returns what st, if an fsstore, writes to disk from now until it is called: all
// of it, what was dropped from scratch space, and the growth of its blob files.
func diskWrites(t *testing.T, st reassemble.Store) func() (written, dropped, stored int64) {
	fs, ok := st.(*fsstore.Store)
	if !ok {
		return func() (int64, int64, int64) { return 0, 0, 0 }
	}
	blobBytes := func() (n int64) {
		err := filepath.WalkDir(filepath.Join(fs.Dir(), "blobs"), func(_ string, e iofs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			fi, err := e.Info()
			n += fi.Size()
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	w, d, b := fs.Written(), fs.Dropped(), blobBytes()
	return func() (int64, int64, int64) { return fs.Written() - w, fs.Dropped() - d, blobBytes() - b }
}

// scratchCounter counts the bytes written to its store's scratch space.
type scratchCounter struct {
	reassemble.Store
	n atomic.Int64
}

type countedTemp struct {
	reassemble.TempFile
	n *atomic.Int64
}

func (t countedTemp) Write(p []byte) (int, error) {
	k, err := t.TempFile.Write(p)
	t.n.Add(int64(k))
	return k, err
}

func (s *scratchCounter) CreateTemp() (reassemble.TempFile, error) {
	f, err := s.Store.CreateTemp()
	return countedTemp{f, &s.n}, err
}

func (s *scratchCounter) CreateBlobTemp() (reassemble.TempFile, error) {
	f, err := s.Store.CreateBlobTemp()
	return countedTemp{f, &s.n}, err
}

func (s *scratchCounter) AdoptBlob(f reassemble.TempFile, d reassemble.Digests) error {
	if c, ok := f.(countedTemp); ok {
		f = c.TempFile
	}
	return s.Store.AdoptBlob(f, d)
}

func (s *scratchCounter) Batch(fn func() error) error {
	if b, ok := s.Store.(reassemble.Batcher); ok {
		return b.Batch(fn)
	}
	return fn()
}

// checkHeads checks that every object stored, as a blob or a recipe, is found by its head
// and size: an object missing would be copied whenever a container holding it is read.
func checkHeads(t *testing.T, a *reassemble.Archive, st reassemble.Store) {
	t.Helper()
	objs := map[reassemble.Hash]bool{}
	err := errors.Join(st.Blobs(func(h reassemble.Hash, _ int64) error {
		objs[h] = true
		return nil
	}), st.AllRecipes(func(r *reassemble.Recipe) error {
		objs[r.Target.ID] = true
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for h := range objs {
		var b bytes.Buffer
		if err := a.Build(context.Background(), h, &b); err != nil {
			t.Fatal(err)
		}
		hs, err := st.Heads(st.Identity().Sum(b.Bytes()[:min(b.Len(), 64<<10)]), int64(b.Len()))
		if err != nil || !slices.Contains(hs, h) {
			t.Errorf("%s (%d bytes) is not found by its head: %v, %v", h, b.Len(), hs, err)
		}
	}
}

// countingReader counts the bytes read of it, at offsets or not.
type countingReader struct {
	*bytes.Reader
	n atomic.Int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	k, err := r.Reader.Read(p)
	r.n.Add(int64(k))
	return k, err
}

func (r *countingReader) ReadAt(p []byte, off int64) (int, error) {
	k, err := r.Reader.ReadAt(p, off)
	r.n.Add(int64(k))
	return k, err
}

// inPlace is Registry with no Streamer: every object analyzed in place, as before streaming.
func inPlace(t *testing.T) *reassemble.Registry {
	reg := Registry()
	for _, an := range reg.Analyzers() {
		if _, ok := an.(reassemble.Streamer); ok {
			if err := reg.ReplaceAnalyzer(struct{ reassemble.Analyzer }{an}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return reg
}

// failingStreamer is tar's analyzer, but its Stream fails at its third span: after the first
// member has been read and copied.
type failingStreamer struct{ tarana.Analyzer }

func (f failingStreamer) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	n := 0
	return f.Analyzer.Stream(ctx, r, size, func(s reassemble.Span) error {
		if n++; n == 3 {
			return errors.New("failing as asked")
		}
		return span(s)
	})
}

// pickyTar is tar's analyzer, but it takes no archive whose size is a whole number of
// blocks, as every tar is: a child of unknown size it streams, by the lower bound ingest
// sniffs it with, is no longer its own once the size is known.
type pickyTar struct{ tarana.Analyzer }

func (p pickyTar) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	return size%512 != 0 && p.Analyzer.Sniff(head, size, hint)
}

// A child streamed before its size was known, by an analyzer that then turns out not to be
// the one for it, is ingested as if it had not been streamed: the members stored meanwhile
// are left for GC.
func TestStreamRepicked(t *testing.T) {
	files := corpus(1)
	data := makeGzip(makeTar(files))
	reg := Registry()
	if err := reg.ReplaceAnalyzer(pickyTar{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st := memstore.New()
	var repicked atomic.Bool
	a := newArchive(t, st, reg, reassemble.WithLog(func(format string, args ...any) {
		if strings.Contains(format, "not the analyzer for") {
			repicked.Store(true)
		}
		t.Logf(format, args...)
	}))
	d, err := a.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{})
	if err != nil {
		t.Fatal(err)
	}
	if !repicked.Load() {
		t.Error("the tar was not streamed, then found not to be pickyTar's")
	}
	inner := st.Identity().Sum(makeTar(files))
	if rs, _ := st.Recipes(inner); len(rs) != 0 {
		t.Errorf("the tar has %d recipes, want none", len(rs))
	}
	if _, err := st.BlobSize(inner); err != nil {
		t.Errorf("the tar is not stored whole: %v", err)
	}
	var got bytes.Buffer
	if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("rebuild differs from the original (%v)", err)
	}
	if err := errors.Join(st.SetRef("data", d.ID), a.ReleasePins()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.GC(ctx, reassemble.GCOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if ok, _ := a.Exists(st.Identity().Sum(f.data)); ok && len(f.data) > 0 {
			t.Errorf("%s, stored while the tar streamed, outlived GC", f.name)
		}
	}
}

// Two releases sharing most files store the shared ones once.
func TestIngestDedup(t *testing.T) {
	st := memstore.New()
	a := newArchive(t, st, Registry()) // identical files only
	ctx := context.Background()
	v1 := corpus(1)
	v2 := append([]file{}, v1...)
	v2[1] = file{"bin/tool", append(bytes.Clone(v1[1].data), "patched"...)}
	// v1 twice: an object already stored still reports every digest.
	for _, fs := range [][]file{v1, v2, v1} {
		tb := makeTar(fs)
		d, err := a.Ingest(ctx, bytes.NewReader(tb), reassemble.Hint{})
		if err != nil {
			t.Fatal(err)
		}
		dg := reassemble.NewDigester(reassemble.DefaultHash)
		dg.Write(tb)
		if d != dg.Sum() {
			t.Errorf("ingest returned %+v, want %+v", d, dg.Sum())
		}
	}
	var stored int64
	for _, f := range append(v1, v2[1]) {
		dg := reassemble.NewDigester(reassemble.DefaultHash)
		dg.Write(f.data)
		if n, err := st.BlobSize(dg.Sum().ID); err == nil {
			stored += n
		}
	}
	var unique int64
	for _, f := range append(v1, v2[1]) {
		unique += int64(len(f.data))
	}
	if stored != unique {
		t.Errorf("stored %d bytes of files, want each distinct file once: %d", stored, unique)
	}
}

// TestEffort ingests a tar holding a ZIPVFS database at each effort: expose finds the tar's
// members but leaves the database whole, store keeps the tar whole; a rescan at full effort
// then decomposes what was left, freeing its blob, and everything builds.
func TestEffort(t *testing.T) {
	zv, _, _ := zipvfsFixture()
	data := makeTar([]file{{"maps/UFI_MD.db", zv}, {"README", []byte("hello")}})
	dg := reassemble.NewDigester(reassemble.DefaultHash)
	dg.Write(zv)
	db := dg.Sum().ID
	for _, tt := range []struct {
		effort       reassemble.Effort
		top, dbWhole bool // stored whole after ingest: the tar, the database
	}{
		{reassemble.EffortFull, false, false},
		{reassemble.EffortExpose, false, true},
		{reassemble.EffortStore, true, true},
	} {
		t.Run(tt.effort.String(), func(t *testing.T) {
			st := memstore.New()
			ctx := context.Background()
			d, err := newArchive(t, st, Registry(), reassemble.WithEffort(tt.effort)).Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: "x.tar"})
			if err != nil {
				t.Fatal(err)
			}
			whole := func(h reassemble.Hash) bool { _, err := st.BlobSize(h); return err == nil }
			if whole(d.ID) != tt.top || (!tt.top && whole(db) != tt.dbWhole) {
				t.Errorf("after ingest: tar whole %v, database whole %v; want %v, %v", whole(d.ID), whole(db), tt.top, tt.dbWhole)
			}
			a := newArchive(t, st, Registry())
			rep, err := a.Rescan(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if whole(d.ID) || whole(db) {
				t.Errorf("after rescan: tar whole %v, database whole %v (%+v)", whole(d.ID), whole(db), rep)
			}
			if rs, _ := st.Recipes(db); len(rs) == 0 || rs[0].Op != "zipvfs@1" {
				t.Errorf("database's recipes: %v", rs)
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), data) {
				t.Fatalf("rebuild: %v", err)
			}
		})
	}
}

// TestObserver checks the events an archive reports against what it did: a Phase and a
// final Progress (all done) for each long pass, its operation in Status while it runs, a
// Stored for every object stored by a recipe, of that recipe's op, and a Delta for each
// delta pack stores. The log's "phase" and "progress" records are those events, one each.
// Builds inside a build, and each ingest's alias work, are tasks too, the latter done when
// it ends.
func TestObserver(t *testing.T) {
	v1 := makeGzip(makeTar(corpus(1)))
	small := corpus(1)[1].data
	edited := slices.Concat(small[:30_000], []byte("a small edit"), small[30_100:])
	defer func(f func(lzma.Props) int64) { efd.IndexSpacing = f }(efd.IndexSpacing)
	efd.IndexSpacing = func(lzma.Props) int64 { return 64 << 10 }
	image := makeTar(corpus(1))
	for _, tt := range []struct {
		name    string
		inputs  [][]byte // ingested in turn, each at the same path
		run     string   // then: "verify" or "pack"
		deltas  int
		indexed int64 // bytes an "index" task counts to its end
	}{
		{name: "an efd's stream indexed", inputs: [][]byte{makeEFD(lzma.Settings{Finder: "bt4", Nice: 64}, image)}, run: "verify", indexed: int64(len(image)) + 14},
		{name: "ingest, verify", inputs: [][]byte{v1}, run: "verify"},
		{name: "ingest twice, pack", inputs: [][]byte{makeTar([]file{{"tool", small}}), makeTar([]file{{"tool", edited}})}, run: "pack", deltas: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := memstore.New()
			var mu sync.Mutex
			var evs []reassemble.Event
			var a *reassemble.Archive
			sawOp := map[string]bool{}
			lineage := false // a stored member's task chains up to the ingest
			started, ended := map[uint64]bool{}, map[uint64]bool{}
			endedOf := map[string][]reassemble.TaskStatus{} // by kind
			obs := func(e reassemble.Event) {
				mu.Lock()
				evs = append(evs, e)
				mu.Unlock()
				switch e := e.(type) {
				case reassemble.TaskStarted:
					mu.Lock()
					started[e.Status.ID] = true
					mu.Unlock()
				case reassemble.TaskEnded:
					mu.Lock()
					ended[e.Status.ID] = true
					endedOf[e.Status.Kind] = append(endedOf[e.Status.Kind], e.Status)
					mu.Unlock()
				case reassemble.Stored:
					byID := map[uint64]reassemble.TaskStatus{}
					var obj *reassemble.TaskStatus
					for _, ts := range a.Tasks() {
						byID[ts.ID] = ts
						if ts.Kind == "object" && ts.Name == e.Path && e.Path != "" {
							obj = &ts
						}
					}
					if obj != nil {
						kinds := []string{}
						for c, ok := *obj, true; ok; c, ok = byID[c.Parent] {
							kinds = append(kinds, c.Kind)
						}
						if len(kinds) >= 3 && kinds[1] == "analyze" && kinds[len(kinds)-1] == "ingest" {
							mu.Lock()
							lineage = true
							mu.Unlock()
						}
					}
				}
				if p, ok := e.(reassemble.Phase); ok {
					for _, o := range a.Status().Ops {
						if o.Op == p.Op {
							mu.Lock()
							sawOp[p.Op] = true
							mu.Unlock()
						}
					}
				}
			}
			var logBuf bytes.Buffer
			var logMu sync.Mutex
			logger := slog.New(slog.NewJSONHandler(lockedWriter{&logMu, &logBuf}, nil))
			a = newArchive(t, st, Registry(), reassemble.WithObserver(obs), reassemble.WithProgressMin(0), reassemble.WithLogger(logger), reassemble.WithIngestAliases(true))
			ctx := context.Background()
			var refs []reassemble.Digests
			for i, in := range tt.inputs {
				d, err := a.Ingest(ctx, bytes.NewReader(in), reassemble.Hint{Path: fmt.Sprintf("r%d/x", i)})
				if err != nil {
					t.Fatal(err)
				}
				refs = append(refs, d)
			}
			wantOps := []string{"ingest"}
			switch tt.run {
			case "verify":
				var ids []reassemble.Hash
				for _, d := range refs {
					ids = append(ids, d.ID)
				}
				verified := 0
				if err := a.VerifyAll(ctx, ids, false, 2, func(h reassemble.Hash, err error) {
					if err != nil {
						t.Errorf("verify %s: %v", h, err)
					}
					verified++
				}); err != nil || verified != len(ids) {
					t.Fatalf("verified %d of %d: %v", verified, len(ids), err)
				}
				// Each object's pass, and the whole run's.
				wantOps = append(wantOps, "verify", "verifying")
			case "pack":
				if _, err := a.Pack(ctx); err != nil {
					t.Fatal(err)
				}
				wantOps = append(wantOps, "packing")
			}
			if ops := a.Status().Ops; len(ops) != 0 {
				t.Errorf("ops in flight after: %+v", ops)
			}
			if ts := a.Tasks(); len(ts) != 0 {
				t.Errorf("tasks in flight after: %+v", ts)
			}
			if !lineage {
				t.Error("no stored member's task chained up through an analysis to its ingest")
			}
			for id := range started {
				if !ended[id] {
					t.Errorf("task %d started, never ended", id)
				}
			}
			var indexed int64
			for _, ts := range endedOf["index"] {
				if indexed += ts.Done; ts.Done != ts.Total || ts.Parent == 0 {
					t.Errorf("index task ended at %d of %d, under %d", ts.Done, ts.Total, ts.Parent)
				}
			}
			if indexed != tt.indexed {
				t.Errorf("%d bytes indexed, want %d", indexed, tt.indexed)
			}
			phases, finished := map[string]bool{}, map[string]bool{}
			stored := map[reassemble.Hash]string{}
			deltas := 0
			for _, e := range evs {
				switch e := e.(type) {
				case reassemble.Phase:
					phases[e.Op] = true
				case reassemble.Progress:
					if e.Done == e.Total {
						finished[e.Op] = true
					}
				case reassemble.Stored:
					if e.Recipe != "" {
						stored[e.ID] = e.Recipe
					}
				case reassemble.Delta:
					deltas++
				}
			}
			for _, op := range wantOps {
				if !phases[op] || !finished[op] || !sawOp[op] {
					t.Errorf("%s: phase %v, finished %v, in Status %v", op, phases[op], finished[op], sawOp[op])
				}
			}
			if deltas != tt.deltas {
				t.Errorf("%d Delta events, want %d", deltas, tt.deltas)
			}
			if pools := endedOf["aliases"]; len(pools) != len(tt.inputs) {
				t.Errorf("%d alias pools ended, want one an ingest", len(pools))
			}
			for _, p := range endedOf["aliases"] {
				if p.Total == 0 || p.Done != p.Total {
					t.Errorf("alias pool %q ended %d of %d bytes done", p.Name, p.Done, p.Total)
				}
			}
			read := false // a member's task shows how far it was read
			for _, o := range endedOf["object"] {
				if o.Done > o.Total && o.Total > 0 {
					t.Errorf("member %s: %d of %d bytes read", o.Name, o.Done, o.Total)
				}
				read = read || o.Done > 0
			}
			if !read {
				t.Error("no member's task showed it read")
			}
			if tt.run == "verify" && len(endedOf["build"]) == 0 {
				t.Error("verify built no input as a task of its own")
			}
			for _, b := range endedOf["build"] {
				if b.Parent == 0 || b.Done != b.Total {
					t.Errorf("build %s: parent %d, %d of %d bytes", b.Name, b.Parent, b.Done, b.Total)
				}
			}
			// Each record keyed as its event would be; what is left over either way drifted.
			key := func(msg, cmd, object string, done, total float64) string {
				return fmt.Sprintf("%s %s %s %v/%v", msg, cmd, object, done, total)
			}
			want := map[string]int{}
			for _, e := range evs {
				switch e := e.(type) {
				case reassemble.Phase:
					want[key("phase", e.Op, e.Object, -1, float64(e.Total))]++
				case reassemble.Progress:
					want[key("progress", e.Op, e.Object, float64(e.Done), float64(e.Total))]++
				}
			}
			records := 0
			for line := range bytes.Lines(logBuf.Bytes()) {
				var r struct {
					Msg, Cmd, Object string
					Done, Total      *float64
				}
				if err := json.Unmarshal(line, &r); err != nil {
					t.Fatalf("%s: %v", line, err)
				}
				if r.Msg != "phase" && r.Msg != "progress" {
					continue
				}
				records++
				done := -1.0
				if r.Done != nil {
					done = *r.Done
				}
				if r.Total == nil {
					t.Fatalf("%s: no total", line)
				}
				want[key(r.Msg, r.Cmd, r.Object, done, *r.Total)]--
			}
			for k, n := range want {
				if n != 0 {
					t.Errorf("%s: %d more events than records", k, n)
				}
			}
			if records == 0 {
				t.Error("no phase or progress records")
			}
			st.AllRecipes(func(r *reassemble.Recipe) error {
				if strings.HasPrefix(r.Op, "hdiffpatch") {
					return nil // pack's, reported as Delta
				}
				if op, ok := stored[r.Target.ID]; !ok || op != r.Op {
					t.Errorf("%s by %s: Stored %q", r.Target.ID, r.Op, op)
				}
				return nil
			})
		})
	}
}

// TestRescan stores gzips with only the tar analyzer, then rescans with all of them: each gzip
// and its deflate stream decompose, every ref still builds, and a rescan with no analyzer new
// to an object does not open it. A blob that pack made a delta in between is built and
// decomposed as well, its new recipe beside the delta.
func TestRescan(t *testing.T) {
	for _, tt := range []struct {
		name   string
		packed bool // ingested as two releases, the older packed as a delta of the newer
		chosen int  // of the gzips, in order, decomposed first by RescanOf
	}{
		{"stored whole", false, 0},
		{"packed before its analyzer existed", true, 0},
		{"stored whole, one chosen first", false, 1},
		{"packed, two chosen first", true, 2},
	} {
		t.Run(tt.name, func(t *testing.T) { rescanOne(t, tt.packed, tt.chosen) })
	}
}

func rescanOne(t *testing.T, packed bool, chosen int) {
	old := reassemble.NewRegistry()
	for _, op := range Ops() {
		old.RegisterOp(op)
	}
	old.RegisterAnalyzer(tarana.Analyzer{}, 1)
	old.SetDiffer(Registry().Differ())
	st := memstore.New()
	ctx := context.Background()
	var datas [][]byte
	for seed := range uint64(2) { // two, so a rescan decomposes them at once
		files := corpus(seed + 1)
		datas = append(datas, makeGzip(makeTar(files)))
		if packed { // its later release: the tool edited, so the gzips differ past it
			files = slices.Clone(files)
			files[1].data = slices.Concat(files[1].data[:30_000], []byte("a small edit"), files[1].data[30_012:])
			datas = append(datas, makeGzip(makeTar(files)))
		}
	}
	var ds []reassemble.Digests
	var blobs int64 // stored whole when rescan starts
	for _, data := range datas {
		d, err := newArchive(t, st, old).Ingest(ctx, bytes.NewReader(data), reassemble.Hint{Path: "x.tar.gz"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.BlobSize(d.ID); err != nil {
			t.Fatal("without a gzip analyzer the file should be stored whole")
		}
		ds = append(ds, d)
	}
	if packed {
		if rep, err := newArchive(t, st, old, reassemble.WithLog(t.Logf)).Pack(ctx); err != nil || rep.Deltas != 2 {
			t.Fatalf("pack: %+v, %v; want 2 deltas", rep, err)
		}
	}
	for _, d := range ds {
		if _, err := st.BlobSize(d.ID); err == nil {
			blobs += d.Size
		}
	}
	if rep, err := newArchive(t, st, old).Rescan(ctx); err != nil || rep.Tried != 0 {
		t.Fatalf("rescan with the analyzers it was ingested with: %+v, %v", rep, err)
	}
	if packed {
		// An analyzer new to the store that wants none of it builds nothing whole: every
		// object is tried by it, a delta's head built for one that sniffs bytes, nothing at
		// all for one that sniffs the hint alone, so the only blobs it opens are those
		// stored whole.
		for _, hintOnly := range []bool{true, false} {
			reg := old.Clone()
			var sniffed atomic.Int64
			stub := sniffStub{name: fmt.Sprintf("stub-%v", hintOnly), hintOnly: hintOnly, sniffed: &sniffed}
			var an reassemble.Analyzer = stub
			if hintOnly {
				an = hintOnlyStub{stub}
			}
			if err := reg.RegisterAnalyzer(an, 0); err != nil {
				t.Fatal(err)
			}
			ts := &tempCounter{Store: st}
			rep, err := newArchive(t, ts, reg).Rescan(ctx)
			tried, whole := 0, int64(0)
			for _, d := range ds {
				if _, err := st.BlobSize(d.ID); err == nil {
					whole++
				}
				if ks, _ := st.Tried(d.ID, ""); slices.Contains(ks, stub.name+"@1") {
					tried++
				}
			}
			if err != nil || tried != len(ds) || ts.temps.Load() != 0 || (ts.opened.Load() == whole) != hintOnly || sniffed.Load() == 0 {
				t.Fatalf("rescan with %s: %+v, %v; %d of %d tried by it, %d scratch files, %d blobs opened of %d whole, sniffed %d times",
					stub.name, rep, err, tried, len(ds), ts.temps.Load(), ts.opened.Load(), whole, sniffed.Load())
			}
		}
	}
	a := newArchive(t, st, Registry(), reassemble.WithLog(t.Logf), reassemble.WithIngestAliases(true))
	var first reassemble.RescanReport
	if chosen > 0 {
		hs := make([]reassemble.Hash, chosen)
		for i := range hs {
			hs[i] = ds[i].ID
		}
		before := map[reassemble.Hash][]string{} // tried by the analyzers it was ingested with
		for _, d := range ds {
			before[d.ID], _ = st.Tried(d.ID, "")
		}
		var err error
		if first, err = a.RescanOf(ctx, hs); err != nil {
			t.Fatal(err)
		}
		for i, d := range ds {
			rs, _ := st.Recipes(d.ID)
			gz := slices.ContainsFunc(rs, func(r *reassemble.Recipe) bool { return r.Meta != nil && r.Meta.Analyzer == "gzip@1" })
			tried, _ := st.Tried(d.ID, "")
			if i < chosen && !gz || i >= chosen && (gz || !slices.Equal(tried, before[d.ID])) {
				t.Errorf("after RescanOf of %d: gzip %d has a gzip recipe %v, tried by %v, before %v", chosen, i, gz, tried, before[d.ID])
			}
		}
		// Done already: skipped, cheaply; so is a member's deflate stream, made up by
		// decomposing; an object not stored is an error.
		var stream reassemble.Hash
		rs, _ := st.Recipes(ds[0].ID)
		for _, r := range rs {
			for _, e := range r.Meta.Entries {
				if in := r.Inputs[e.Input]; in.Ref != nil && e.Kind == "deflate" {
					stream = in.Ref.ID
				}
			}
		}
		if again, err := a.RescanOf(ctx, append(slices.Clone(hs), stream)); err != nil || again.Tried != 0 || again.Skipped != chosen+1 {
			t.Errorf("RescanOf again, with a synthetic stream: %+v, %v", again, err)
		}
		if _, err := a.RescanOf(ctx, []reassemble.Hash{{1, 2, 3}}); !errors.Is(err, reassemble.ErrNotFound) {
			t.Errorf("RescanOf of an object not stored: %v", err)
		}
	}
	rep, err := a.Rescan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if chosen > 0 && rep.Tried != len(ds)-chosen {
		t.Errorf("rescan after RescanOf: %+v; want the other %d tried", rep, len(ds)-chosen)
	}
	rep.Decomposed += first.Decomposed
	rep.Trashed += first.Trashed
	for seed := range uint64(2) { // what rescan stored got its aliases, as ingest's would
		dg := reassemble.NewDigester(reassemble.DefaultHash)
		dg.Write(makeTar(corpus(seed + 1)))
		if as, err := st.Aliases(dg.Sum().ID); err != nil || len(as) == 0 {
			t.Errorf("tar %d: aliases %v, %v", seed, as, err)
		}
	}
	if rep.Decomposed < len(ds) || rep.Trashed < blobs {
		t.Errorf("rescan: %+v; want %d decomposed, %d bytes freed", rep, len(ds), blobs)
	}
	if rep, err := a.Rescan(ctx); err != nil || rep.Tried != 0 || rep.Skipped == 0 {
		t.Errorf("second rescan: %+v, %v", rep, err)
	}
	for i, d := range ds {
		if _, err := st.BlobSize(d.ID); err == nil {
			t.Error("the gzip's bytes are still stored")
		}
		rs, err := st.Recipes(d.ID)
		if err != nil || !slices.ContainsFunc(rs, func(r *reassemble.Recipe) bool { return r.Meta != nil && r.Meta.Analyzer == "gzip@1" }) {
			t.Errorf("gzip %d: no gzip recipe among %d (%v)", i, len(rs), err)
		}
	}
	checkHeads(t, a, st)
	for i, d := range ds {
		var got bytes.Buffer
		if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), datas[i]) {
			t.Fatalf("rebuild after rescan: %v", err)
		}
	}
}

// beforeVerity is an analyzer at its last version that knew nothing of verity data: it is not
// shown the footer that data is found by.
type beforeVerity struct{ reassemble.Analyzer }

func (b beforeVerity) ID() reassemble.OpID {
	id := b.Analyzer.ID()
	id.Version--
	return id
}

func (b beforeVerity) Analyze(ctx context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	return b.Analyzer.Analyze(ctx, footless{obj}, emit)
}

type footless struct{ reassemble.Object }

func (o footless) ReadAt(p []byte, off int64) (int, error) {
	n, err := o.Object.ReadAt(p, off)
	if len(p) == 64 && off == o.Size()-64 {
		clear(p)
	}
	return n, err
}

// TestRescanVerity: an image decomposed before its analyzer knew verity data is by Rescan taken
// apart without it, and GC then drops what the old recipe kept of it.
func TestRescanVerity(t *testing.T) {
	files := corpus(1)
	er, _ := makeEROFS(files)
	for _, tt := range []struct {
		name string
		an   reassemble.Analyzer
		data []byte
		op   string // after
		// revised: analyzed again, not only relisted.
		revised int
	}{
		{"erofs", erofs.Analyzer{}, veritytest.Image(er, []byte("salt"), true), "verity@1", 1},
		{"erofs without verity", erofs.Analyzer{}, er, "lz4blocks@1", 1},
		{"squashfs", squashfs.Analyzer{}, veritytest.Image(padded(makeSquashFS(files)), []byte("salt"), true), "verity@1", 1},
		{"ext4", ext4.Analyzer{}, nil, "verity@1", 1},
		{"ext4 without verity", ext4.Analyzer{}, nil, "blockmap@1", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.data == nil {
				if mke2fs() == "" {
					t.Skip("no mke2fs")
				}
				if tt.data = makeExt4(t, files, "8M", "-t", "ext4", "-b", "4096"); tt.revised > 0 {
					tt.data = veritytest.Image(tt.data, []byte("salt"), true)
				}
			}
			old := reassemble.NewRegistry()
			for _, op := range Ops() {
				old.RegisterOp(op)
			}
			old.RegisterAnalyzer(beforeVerity{tt.an}, 1)
			ctx := context.Background()
			st := memstore.New()
			first := newArchive(t, st, old)
			d, err := first.Ingest(ctx, bytes.NewReader(tt.data), reassemble.Hint{Path: "part.img"})
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(st.SetRef("part.img", d.ID), first.ReleasePins()); err != nil {
				t.Fatal(err)
			}
			was, err := st.Recipes(d.ID)
			if err != nil || len(was) != 1 || was[0].Op == "verity@1" {
				t.Fatalf("before: %+v, %v", was, err)
			}
			meta := was[0].Inputs[0].Ref.ID
			a := newArchive(t, st, Registry(), reassemble.WithLog(t.Logf))
			if rep, err := a.Rescan(ctx); err != nil || rep.Revised != tt.revised {
				t.Fatalf("rescan: %+v, %v", rep, err)
			}
			if err := a.ReleasePins(); err != nil {
				t.Fatal(err)
			}
			if _, err := a.GC(ctx, reassemble.GCOptions{PruneSuperseded: true}); err != nil {
				t.Fatal(err)
			}
			now, err := st.Recipes(d.ID)
			if err != nil || len(now) != 1 || now[0].Op != tt.op {
				t.Fatalf("after: %+v, %v", now, err)
			}
			if _, err := st.BlobSize(meta); (err == nil) != (tt.op != "verity@1") {
				t.Errorf("the metadata the first recipe kept: %v", err)
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), tt.data) {
				t.Errorf("rebuilt otherwise: %v", err)
			}
			if rep, err := a.Rescan(ctx); err != nil || rep.Revised != 0 || rep.Decomposed != 0 {
				t.Errorf("rescan again: %+v, %v", rep, err)
			}
		})
	}
}

// padded is b with zeros to a whole block.
func padded(b []byte) []byte { return append(b, make([]byte, -len(b)&4095)...) }

// TestRescanOfTasks: RescanOf decomposes a file a container stored untried, as a top task
// named by the path the container recorded, and nothing else.
func TestRescanOfTasks(t *testing.T) {
	old := reassemble.NewRegistry()
	for _, op := range Ops() {
		old.RegisterOp(op)
	}
	old.RegisterAnalyzer(tarana.Analyzer{}, 1) // no gzip analyzer: the member is stored whole
	st := memstore.New()
	ctx := context.Background()
	gz := makeGzip(makeTar(corpus(1)))
	outer := makeTar([]file{{"pkg/inner.tar.gz", gz}, {"pkg/other.tar.gz", makeGzip(makeTar(corpus(2)))}})
	d, err := newArchive(t, st, old).Ingest(ctx, bytes.NewReader(outer), reassemble.Hint{})
	if err != nil {
		t.Fatal(err)
	}
	sum := func(b []byte) reassemble.Hash {
		dg := reassemble.NewDigester(reassemble.DefaultHash)
		dg.Write(b)
		return dg.Sum().ID
	}
	member, other := sum(gz), sum(makeGzip(makeTar(corpus(2))))
	var mu sync.Mutex
	var names []string
	obs := func(e reassemble.Event) {
		if e, ok := e.(reassemble.TaskStarted); ok && e.Status.Kind == "object" && e.Status.Parent == 0 {
			mu.Lock()
			names = append(names, e.Status.Name)
			mu.Unlock()
		}
	}
	before, _ := st.Tried(other, "") // by the analyzers the tar was ingested with
	a := newArchive(t, st, Registry(), reassemble.WithObserver(obs), reassemble.WithProgressMin(0))
	rep, err := a.RescanOf(ctx, []reassemble.Hash{member})
	if err != nil || rep.Decomposed != 1 || rep.Trashed != int64(len(gz)) {
		t.Fatalf("RescanOf: %+v, %v", rep, err)
	}
	if !slices.Equal(names, []string{"pkg/inner.tar.gz"}) {
		t.Errorf("object tasks %q", names)
	}
	if _, err := st.BlobSize(other); err != nil {
		t.Errorf("the other member: %v", err)
	}
	if tried, _ := st.Tried(other, ""); !slices.Equal(tried, before) {
		t.Errorf("the other member tried by %v, before %v", tried, before)
	}
	var got bytes.Buffer
	if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), outer) {
		t.Fatalf("rebuild: %v", err)
	}
}

// rescanOfStore is a store of gzips ingested whole, for a rescan to decompose: on disk, so
// each Archive's batches are SQLite's.
func rescanOfStore(t *testing.T, gzips [][]byte) (*fsstore.Store, []reassemble.Digests) {
	t.Helper()
	st, err := fsstore.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a := newArchive(t, st, Registry(), reassemble.WithEffort(reassemble.EffortStore))
	var ds []reassemble.Digests
	for i, g := range gzips {
		d, err := a.Ingest(context.Background(), bytes.NewReader(g), reassemble.Hint{Path: fmt.Sprint(i, ".tar.gz")})
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, d)
	}
	return st, ds
}

// largeText is n bytes of text that compresses well and takes preflate a while.
func largeText(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 9))
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "line %d of some plain text, repeated with a counter %x\n", i, r.Uint64()>>r.IntN(64))
	}
	return b.Bytes()[:n]
}

// TestRescanOfBeside runs RescanOf on an object while a Rescan on another Archive of the
// store decomposes it too, each first: both return, the object has one recipe of the
// analyzer, and everything builds.
func TestRescanOfBeside(t *testing.T) {
	var gzips [][]byte
	for seed := range uint64(4) {
		gzips = append(gzips, sysGzip(t, largeText(seed, (4-int(seed))<<20)))
	}
	for _, ofFirst := range []bool{false, true} {
		t.Run(fmt.Sprint("RescanOf first ", ofFirst), func(t *testing.T) {
			st, ds := rescanOfStore(t, gzips)
			ctx := context.Background()
			target := ds[0].ID // the largest: the Rescan's first
			whole := newArchive(t, st, Registry(), reassemble.WithLog(t.Logf))
			chosen := newArchive(t, st, Registry(), reassemble.WithLog(t.Logf))
			var g errgroup.Group
			var of, all reassemble.RescanReport
			run := func(first bool) {
				if first == ofFirst {
					g.Go(func() (err error) { of, err = chosen.RescanOf(ctx, []reassemble.Hash{target}); return err })
				} else {
					g.Go(func() (err error) { all, err = whole.Rescan(ctx); return err })
				}
			}
			run(true)
			time.Sleep(50 * time.Millisecond)
			run(false)
			if err := g.Wait(); err != nil {
				t.Fatal(err)
			}
			// Decomposed by it, or found decomposed by the other: skipped. Never by both.
			if of.Decomposed+of.Skipped != 1 || of.Decomposed+all.Decomposed != len(ds) {
				t.Errorf("RescanOf: %+v; Rescan: %+v; want %d decomposed between them", of, all, len(ds))
			}
			rs, err := st.Recipes(target)
			if n := len(slices.DeleteFunc(rs, func(r *reassemble.Recipe) bool { return r.Meta == nil || r.Meta.Analyzer != "gzip@1" })); err != nil || n != 1 {
				t.Errorf("target: %d gzip recipes, %v", n, err)
			}
			if notes, _ := st.Note("provisional"); len(notes) != 0 {
				t.Errorf("provisional notes left: %v", notes)
			}
			fresh := newArchive(t, st, Registry())
			for i, d := range ds {
				var got bytes.Buffer
				if err := fresh.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), gzips[i]) {
					t.Errorf("gzip %d: rebuild: %v", i, err)
				}
			}
		})
	}
}

// largeGzip is a gzip of 96 MiB of text, whose decomposition takes a while: made once.
var largeGzip = sync.OnceValue(func() []byte {
	if _, err := exec.LookPath("gzip"); err != nil {
		return makeGzip(largeText(7, 96<<20))
	}
	cmd := exec.Command("gzip", "-9", "-c")
	cmd.Stdin = bytes.NewReader(largeText(7, 96<<20))
	out, err := cmd.Output()
	if err != nil {
		panic(err)
	}
	return out
})

// TestRescanOfNotHeldUp runs RescanOf on a small object while a Rescan on another Archive of
// the store decomposes a large one: their batches take the write lock in turn, so RescanOf
// is done first.
func TestRescanOfNotHeldUp(t *testing.T) {
	small := sysGzip(t, makeTar(corpus(3)))
	st, ds := rescanOfStore(t, [][]byte{largeGzip(), small})
	ctx := context.Background()
	started := make(chan struct{}, 1)
	obs := func(e reassemble.Event) {
		if e, ok := e.(reassemble.TaskStarted); ok && e.Status.Kind == "analyze" {
			select {
			case started <- struct{}{}:
			default:
			}
		}
	}
	// One object at a time: the large one, first, while RescanOf takes the small.
	whole := newArchive(t, st, Registry(), reassemble.WithObserver(obs), reassemble.WithProgressMin(0), reassemble.WithConcurrency(1))
	wholeDone := make(chan error, 1)
	go func() { _, err := whole.Rescan(ctx); wholeDone <- err }()
	<-started
	at := time.Now()
	rep, err := newArchive(t, st, Registry()).RescanOf(ctx, []reassemble.Hash{ds[1].ID})
	if err != nil || rep.Decomposed != 1 {
		t.Fatalf("RescanOf: %+v, %v", rep, err)
	}
	t.Logf("RescanOf took %v beside the Rescan", time.Since(at))
	select {
	case err := <-wholeDone:
		t.Errorf("the Rescan ended first (%v): the test proves nothing", err)
	default:
	}
	if err := <-wholeDone; err != nil {
		t.Fatal(err)
	}
}

// TestRescanOfCancel cancels RescanOf mid-object: it returns within a bound, and the object
// still builds.
func TestRescanOfCancel(t *testing.T) {
	gz := largeGzip()
	st, ds := rescanOfStore(t, [][]byte{gz})
	started := make(chan struct{}, 1)
	obs := func(e reassemble.Event) {
		if e, ok := e.(reassemble.TaskStarted); ok && e.Status.Kind == "analyze" {
			select {
			case started <- struct{}{}:
			default:
			}
		}
	}
	a := newArchive(t, st, Registry(), reassemble.WithObserver(obs), reassemble.WithProgressMin(0))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := a.RescanOf(ctx, []reassemble.Hash{ds[0].ID}); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("RescanOf ended before analyzing: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	at := time.Now()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("RescanOf: %v, want canceled", err)
		}
		t.Logf("returned %v after the cancel", time.Since(at))
	case <-time.After(2 * time.Second):
		t.Fatal("RescanOf still running 2 s after the cancel")
	}
	var got bytes.Buffer
	if err := newArchive(t, st, Registry()).Build(context.Background(), ds[0].ID, &got); err != nil || !bytes.Equal(got.Bytes(), gz) {
		t.Fatalf("rebuild after the cancel: %v", err)
	}
}

// TestDeltas ingests two releases whose bin/tool differs, and checks when one is stored as
// a delta of the other: by pack, or (without it) not at all.
func TestDeltas(t *testing.T) {
	small := corpus(1)[1].data // 70 KB of random bytes: compression alone saves nothing
	edited := slices.Concat(small[:30_000], []byte("a small edit"), small[30_100:])
	unrelated := corpus(2)[1].data
	// Large enough to be screened by chunks before any encode.
	r := rand.New(rand.NewPCG(3, 4))
	large, largeOther := make([]byte, 3<<20), make([]byte, 3<<20)
	for i := range large {
		large[i], largeOther[i] = byte(r.Uint32()), byte(r.Uint32())
	}
	// Compressible, as text and tables are, and sharing no window with each other.
	var text, textOther, largeText, largeTextOther []byte
	for i := range 3 << 20 {
		c, o := "acgt"[r.IntN(4)], "acgt"[r.IntN(4)]
		if i < 100_000 {
			text, textOther = append(text, c), append(textOther, o)
		}
		largeText, largeTextOther = append(largeText, c), append(largeTextOther, o)
	}
	// Under screenMin, so pack diffs a target against every candidate it has.
	part := rnd(95, 30_000)
	partEdited := slices.Concat(part[:10_000], []byte("a small edit"), part[10_100:])
	// Under DefaultDeltaMin: not searched at all, nor counted as unpacked.
	tiny := rnd(97, 8<<10)
	tinyEdited := slices.Concat(tiny[:4000], []byte("a small edit"), tiny[4100:])
	largeEdited := slices.Concat(large[:1<<20], []byte("a small edit"), large[1<<20+100:])
	largeHalf := slices.Concat(large[:1<<20], largeOther[:2<<20])
	// A tenth shared: under the anchor cut, so pack diffs it not at all.
	largeTenth := slices.Concat(large[:300<<10], largeOther[300<<10:])
	// An edit every few KiB spoils most chunks, yet leaves a delta a fraction of the file.
	largeScattered := slices.Clone(large)
	for i := 0; i < len(largeScattered); i += 6 << 10 {
		largeScattered[i] ^= 0xff
	}
	// Every chunk spoiled: chunk screening turned this away.
	largeDense := slices.Clone(large)
	for i := 0; i < len(largeDense); i += 2 << 10 {
		largeDense[i] ^= 0xff
	}
	// A value changed every 50 bytes, as in a new release of a table: no 64-byte window
	// survives, some 32-byte ones do.
	largeValues := slices.Clone(large)
	for i := 0; i < len(largeValues); i += 50 {
		largeValues[i]++
	}
	// Every 30 bytes: no 32- or 64-byte window survives, so minhash bands find nothing; about
	// half the anchors' 16-byte spans do.
	largeDenser := slices.Clone(large)
	for i := 0; i < len(largeDenser); i += 30 {
		largeDenser[i]++
	}
	// Ten chunks (WithDeltaChunks), a block moved far and a byte changed every 256 KiB: each
	// chunk's window is placed by its anchors, wherever its content went.
	big := rnd(96, 40<<20)
	bigMoved := slices.Concat(big[:8<<20], big[12<<20:32<<20], big[8<<20:12<<20], big[32<<20:])
	for i := 128 << 10; i < len(bigMoved); i += 256 << 10 {
		bigMoved[i] ^= 0x5a
	}
	tests := []struct {
		name     string
		v1, v2   []byte
		how      string // "pack": deltas by Pack (the old release becomes one); "": none
		delta    int    // which release's tools must end up deltas, without blobs: 1, or 0 for none
		paths    int    // tools at this many paths a release, each its own bytes (default 1)
		same     bool   // the same bytes at every path
		renamed  bool   // release 2's tools at other paths: found by content alone
		screened int    // searches turned away as too dissimilar to encode against
		encoded  int    // pack's searches that reached the full diff
		dropped  int    // pack's candidates found by content and turned away by similarity
		sized    int    // pack's searches with no candidate of a size worth trying
		probed   int    // pack's searches turned away by a probe diff
		anchored int    // pack's searches turned away by their anchors (WithAnchorCut)
		noCut    bool   // every pair diffed, whatever its anchors (WithAnchorCut(0))
		probe    bool   // probe targets from 1 MiB (WithDeltaProbe), slices of 128 KiB
		faint    bool   // signatures planted to share two minima, one band: found by content, below the bar
		w64      bool   // the 64-byte windows alone score under the bar, the 32-byte ones over it
		jobs     int    // concurrency (default 1)
		onDisk   bool   // fsstore, whose batches are SQLite transactions
		numbered bool   // the paths are the numbered parts of one file (tool01, tool02): one path key
		tiles    bool   // a directory numbered, no number in two releases (map tiles): one path and name key
		diffs    int    // if set, the diffs against a base pack runs (-1: none)
		chunks   bool   // targets from 8 MiB diffed in chunks (WithDeltaChunks)
		rechunk  bool   // with chunks, packed first without, then again with them
	}{
		{name: "edited, by pack", v1: small, v2: edited, how: "pack", delta: 1, encoded: 1},
		{name: "edited, by default none", v1: small, v2: edited},
		// Pack finds a signed target's bases by content alone: an unrelated one at its path is
		// no candidate at all.
		{name: "unrelated, by pack", v1: small, v2: unrelated, how: "pack"},
		{name: "unrelated, compressible, by pack", v1: text, v2: textOther, how: "pack"},
		// Large targets are probed before the full diff.
		{name: "large, unrelated, compressible, by pack", v1: largeText, v2: largeTextOther, how: "pack", probe: true},
		{name: "large, edited, probed, by pack", v1: large, v2: largeEdited, how: "pack", probe: true, delta: 1, encoded: 1},
		{name: "large, edited, by pack", v1: large, v2: largeEdited, how: "pack", delta: 1, encoded: 1},
		// Two thirds new: no delta worth storing, either way round.
		{name: "large, a third shared, by pack", v1: large, v2: largeHalf, how: "pack", encoded: 2},
		{name: "large, a tenth shared, by pack", v1: large, v2: largeTenth, how: "pack", anchored: 2, diffs: -1},
		{name: "large, a tenth shared, by pack, no anchor cut", v1: large, v2: largeTenth, how: "pack", noCut: true, encoded: 2},
		{name: "large, scattered edits, by pack", v1: large, v2: largeScattered, how: "pack", delta: 1, encoded: 1},
		{name: "large, dense scattered edits, by pack", v1: large, v2: largeDense, how: "pack", delta: 1, encoded: 1},
		{name: "large, unrelated, by pack", v1: large, v2: largeOther, how: "pack"},
		{name: "edited, renamed, by pack", v1: small, v2: edited, how: "pack", delta: 1, renamed: true, encoded: 1},
		{name: "tiny, edited, by pack", v1: tiny, v2: tinyEdited, how: "pack", diffs: -1},
		{name: "large, edited, renamed, by pack, 4 paths at once, on disk", v1: large, v2: largeEdited, how: "pack", delta: 1, renamed: true, paths: 4, jobs: 4, onDisk: true, encoded: 4},
		// Found by content only through the 32-byte signature.
		{name: "large, values changed, renamed, by pack", v1: large, v2: largeValues, how: "pack", delta: 1, renamed: true, encoded: 1, w64: true},
		{name: "unrelated, renamed, by pack", v1: small, v2: unrelated, how: "pack", renamed: true},
		// Found by content only through the anchor index.
		{name: "large, a value every 30 bytes, renamed, by pack", v1: large, v2: largeDenser, how: "pack", delta: 1, renamed: true, encoded: 1},
		{name: "far larger, by pack", v1: small, v2: large, how: "pack"},
		{name: "large, unrelated, renamed, faint, by pack", v1: large, v2: largeOther, how: "pack", renamed: true, faint: true, screened: 2, dropped: 2},
		{name: "edited, by pack, 8 paths at once, on disk", v1: small, v2: edited, how: "pack", delta: 1, paths: 8, jobs: 4, onDisk: true, encoded: 8},
		// Each part is tried against its counterpart only, not the other parts.
		{name: "numbered parts, by pack", v1: part, v2: partEdited, how: "pack", delta: 1, paths: 4, numbered: true, encoded: 4, diffs: 4},
		// Map tiles: one path key, a release's tiles alike in nothing: no diff runs. Two share
		// one anchor key by chance, which the index's samples leave out: no candidate.
		{name: "tiles, unrelated, compressible, by pack", v1: largeText, v2: largeTextOther, how: "pack", paths: 2, tiles: true},
		// Each tile's releases alike, the tiles not: unordered but for their pairs, run 4 at
		// once, each tile a delta of its own counterpart.
		{name: "tiles, edited, by pack, 4 at once, on disk", v1: large, v2: largeEdited, how: "pack", delta: 1, paths: 4, tiles: true, jobs: 4, onDisk: true, encoded: 4},
		{name: "large, edited, by pack, 4 paths at once, on disk", v1: large, v2: largeEdited, how: "pack", delta: 1, paths: 4, jobs: 4, onDisk: true, encoded: 4},
		// Every group holds the same two objects: packed once, whichever group is first.
		{name: "edited, by pack, the same at 8 paths at once, on disk", v1: small, v2: edited, how: "pack", delta: 1, paths: 8, same: true, jobs: 4, onDisk: true, encoded: 1},
		{name: "unrelated, by pack, 8 paths at once, on disk", v1: small, v2: unrelated, how: "pack", paths: 8, jobs: 4, onDisk: true},
		{name: "big, moved and edited, by pack, in chunks", v1: big, v2: bigMoved, how: "pack", delta: 1, encoded: 1, chunks: true},
		{name: "big, moved and edited, by pack, in chunks, on disk", v1: big, v2: bigMoved, how: "pack", delta: 1, encoded: 1, chunks: true, onDisk: true},
		{name: "big, moved and edited, by pack whole, then rechunked, on disk", v1: big, v2: bigMoved, how: "pack", delta: 1, encoded: 1, chunks: true, rechunk: true, onDisk: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var st reassemble.Store = memstore.New()
			if tt.onDisk {
				fst, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { fst.Close() }) // after the archives
				st = fst
			}
			var mu sync.Mutex
			screened := 0
			logf := func(format string, args ...any) {
				if strings.Contains(format, "too dissimilar") {
					mu.Lock()
					screened++
					mu.Unlock()
				}
				t.Logf(format, args...)
			}
			// Tasks as they start and end: each pack's steps under its blob's task.
			kindOf := map[uint64]string{}
			var ended []reassemble.TaskStatus
			var deltaEvents []reassemble.Delta
			obs := func(e reassemble.Event) {
				mu.Lock()
				defer mu.Unlock()
				switch e := e.(type) {
				case reassemble.Delta:
					deltaEvents = append(deltaEvents, e)
				case reassemble.TaskStarted:
					kindOf[e.Status.ID] = e.Status.Kind
				case reassemble.TaskEnded:
					ended = append(ended, e.Status)
				}
			}
			opts := []reassemble.Option{reassemble.WithLog(logf), reassemble.WithConcurrency(max(tt.jobs, 1)), reassemble.WithObserver(obs), reassemble.WithProgressMin(0)}
			if tt.probe {
				opts = append(opts, reassemble.WithDeltaProbe(1<<20))
			}
			if tt.noCut {
				opts = append(opts, reassemble.WithAnchorCut(0))
			}
			if tt.chunks && !tt.rechunk {
				opts = append(opts, reassemble.WithDeltaChunks(8<<20))
			} else if tt.rechunk {
				opts = append(opts, reassemble.WithDeltaChunks(0))
			}
			reg := Registry()
			var diffs atomic.Int32
			if tt.diffs != 0 {
				reg = reg.Clone()
				reg.SetDiffer(countingDiffer{reg.Differ(), &diffs})
			}
			a := newArchive(t, st, reg, opts...)
			ctx := context.Background()
			// tools[v][i] is release v+1's tool at path i.
			var tools [2][][]byte
			for i := range max(tt.paths, 1) {
				// Each path's bytes through a permutation of its own: the releases at one path
				// are as alike as v1 and v2, and nothing like another path's.
				perm := rand.New(rand.NewPCG(uint64(i), 7)).Perm(256)
				for v, tool := range [][]byte{tt.v1, tt.v2} {
					if !tt.same && i > 0 {
						tool = slices.Clone(tool)
						for j, c := range tool {
							tool[j] = byte(perm[c])
						}
					}
					tools[v] = append(tools[v], tool)
				}
			}
			release := func(v int, version string) []file {
				fs := []file{{"app/" + version + "/README", []byte("hello")}}
				for i, tool := range tools[v] {
					name := fmt.Sprintf("app/%s/bin/%c/tool", version, 'a'+i)
					if tt.numbered {
						name = fmt.Sprintf("app/%s/bin/tool%02d", version, i)
					}
					if tt.tiles {
						name = fmt.Sprintf("app/%d_%d/tool", v, i)
					}
					if tt.renamed && v == 1 {
						name = fmt.Sprintf("app/%s/lib/%c/renamed", version, 'a'+i)
					}
					fs = append(fs, file{name, tool})
				}
				return fs
			}
			var refs []reassemble.Digests
			ingests := [][]byte{makeTar(release(0, "1.0")), makeTar(release(1, "1.1"))}
			for i, r := range ingests {
				d, err := a.Ingest(ctx, bytes.NewReader(r), reassemble.Hint{Path: fmt.Sprintf("r%d.tar", i)})
				if err != nil {
					t.Fatal(err)
				}
				refs = append(refs, d)
			}
			if tt.w64 {
				s1, s2 := minhash.Sum(tt.v1), minhash.Sum(tt.v2)
				if s2.W64.Similarity(&s1.W64) >= 0.02 || s2.W32.Similarity(&s1.W32) < 0.02 {
					t.Fatalf("64-byte windows score %.3f, 32-byte %.3f", s2.W64.Similarity(&s1.W64), s2.W32.Similarity(&s1.W32))
				}
			}
			if tt.faint {
				// Release 2's signatures are its own but for two minima of release 1's, which
				// make one band key in common and a similarity of 2/128.
				s1, s2 := minhash.Sum(tools[0][0]), minhash.Sum(tools[1][0])
				s2.W64[0], s2.W64[1] = s1.W64[0], s1.W64[1]
				for v, s := range []minhash.Sigs{s1, s2} {
					b, _ := s.MarshalBinary()
					// Anchors after the minhashes, as a store from before they were apart holds
					// them: pack splits them out.
					b = append(b, anchors.Encode(anchors.Points(tools[v][0]))...)
					if err := st.AddSignature(ref(tools[v][0]).Ref.ID, b, nil, s.BandKeys()); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tt.how == "pack" {
				before, err := checkedStats(t, ctx, a, st, reg)
				if err != nil {
					t.Fatal(err)
				}
				rep, err := a.Pack(ctx)
				if err != nil {
					t.Fatal(err)
				}
				mu.Lock()
				whole := map[string]bool{} // steps that ended counting all they had
				for _, ts := range ended {
					switch ts.Kind {
					case "read", "screen", "probe", "diff", "chunks", "alone", "verify", "store":
					default:
						continue
					}
					if p := kindOf[ts.Parent]; p != "pack" {
						t.Errorf("a %s step under a %q task, not its blob's", ts.Kind, p)
					}
					if ts.Done > ts.Total {
						t.Errorf("%s %s counted %d of %d %s", ts.Kind, ts.Name, ts.Done, ts.Total, ts.Unit)
					}
					whole[ts.Kind] = whole[ts.Kind] || ts.Total > 0 && ts.Done == ts.Total
				}
				if want := tt.chunks && !tt.rechunk; whole["chunks"] != want {
					t.Errorf("a pair's chunks step counted all its windows: %v, want %v", whole["chunks"], want)
				}
				if want := rep.Deltas > 0; whole["verify"] != want || whole["store"] != want {
					t.Errorf("verify and store steps whole: %v, %v; want %v (%d deltas)", whole["verify"], whole["store"], want, rep.Deltas)
				}
				mu.Unlock()
				// What pack made up, patches and a chunked delta's windows and chunks, is
				// synthetic: no aliases, which find files.
				made := map[reassemble.Hash]bool{}
				st.AllRecipes(func(r *reassemble.Recipe) error {
					if r.Op == "hdiffpatch@1" {
						made[r.Inputs[1].Ref.ID] = true
					}
					if r.Meta != nil && (r.Meta.Analyzer == "delta-window" || r.Meta.Analyzer == "delta-chunk") {
						made[r.Target.ID] = true
					}
					return nil
				})
				if after, err := checkedStats(t, ctx, a, st, reg); err != nil || after.Synthetic-before.Synthetic != len(made) {
					t.Errorf("pack made %d objects up, %d synthetic (%v)", len(made), after.Synthetic-before.Synthetic, err)
				}
				t.Logf("pack: %+v", rep)
				// Pack signs what it may screen with its anchors too, from the same read.
				for v := range tools {
					for _, tool := range tools[v] {
						if len(tool) < 64<<10 {
							continue
						}
						// Its anchors apart from its minhashes, which are read without them.
						b, err := st.Signature(ref(tool).Ref.ID)
						if err != nil || len(b) != 2*minhash.Size {
							t.Fatalf("release %d's tool: a signature of %d bytes, %v", v+1, len(b), err)
						}
						ab, err := st.SignatureAnchors(ref(tool).Ref.ID)
						if offs, _, derr := anchors.Decode(ab); err != nil || derr != nil || len(offs) == 0 {
							t.Errorf("release %d's tool: %d anchors stored, %v, %v", v+1, len(offs), err, derr)
						}
					}
				}
				deltas := 0
				if tt.delta != 0 {
					deltas = len(tools[0])
					if tt.same {
						deltas = 1
					}
				}
				if rep.Screened != tt.screened || rep.Encoded != tt.encoded || rep.Dropped != tt.dropped || rep.Sized != tt.sized || rep.Probed != tt.probed || rep.Anchored != tt.anchored {
					t.Errorf("pack screened out %d, encoded %d, dropped %d candidates, sized out %d, probed out %d, anchored out %d; want %d, %d, %d, %d, %d, %d",
						rep.Screened, rep.Encoded, rep.Dropped, rep.Sized, rep.Probed, rep.Anchored, tt.screened, tt.encoded, tt.dropped, tt.sized, tt.probed, tt.anchored)
				}
				if tt.diffs != 0 && int(diffs.Load()) != max(tt.diffs, 0) {
					t.Errorf("pack ran %d diffs against a base; want %d", diffs.Load(), max(tt.diffs, 0))
				}
				if rep.MemoryPeak <= 0 && tt.encoded > 0 {
					t.Errorf("pack budgeted %d bytes at most", rep.MemoryPeak)
				}
				if rep.Deltas != deltas || (deltas > 0) != (rep.Added > 0 && rep.Added < rep.Trashed) {
					t.Errorf("pack made %d deltas, %d bytes for %d freed; want %d", rep.Deltas, rep.Added, rep.Trashed, deltas)
				}
				// Each delta is an event saying what a log line of it needs.
				checkDeltaEvents := func(when string, want int, chunked bool) {
					t.Helper()
					mu.Lock()
					evs := deltaEvents
					deltaEvents = nil
					mu.Unlock()
					if len(evs) != want {
						t.Errorf("%s: %d delta events, want %d", when, len(evs), want)
					}
					for _, e := range evs {
						rs, _ := st.Recipes(e.Target)
						if len(rs) == 0 || e.TargetSize != rs[0].Target.Size || e.Op != rs[0].Op || e.Size <= 0 || e.Size >= e.TargetSize ||
							(e.Chunks > 0) != chunked || e.Took <= 0 || !strings.HasPrefix(e.Path, "app/") {
							t.Errorf("%s: delta event %+v", when, e)
						}
					}
				}
				checkDeltaEvents("pack", deltas, tt.chunks && !tt.rechunk)
				// Stats counts what pack made; with no refs, gc would sweep every object.
				// Every blob pack considered is marked, base or none (nothing unpacked).
				if err := a.ReleasePins(); err != nil {
					t.Fatal(err)
				}
				if s, err := checkedStats(t, ctx, a, st, reg); err != nil || s.Deltas.Count != rep.Deltas || s.Deltas.Bytes != rep.Added || s.Refs != 0 || s.GC.Swept != s.Objects || s.Unpacked != 0 {
					t.Errorf("stats: %d deltas of %d bytes, gc sweeps %d of %d objects, %d unpacked (%v); want %d deltas of %d bytes, all, none", s.Deltas.Count, s.Deltas.Bytes, s.GC.Swept, s.Objects, s.Unpacked, err, rep.Deltas, rep.Added)
				}
				// Nothing new: what was searched in vain is not searched again.
				again, err := a.Pack(ctx)
				if err != nil || again.Tried != 0 || again.Deltas != 0 || again.Signed != 0 || again.Alone != 0 || again.Skipped != rep.Tried-rep.Deltas || again.Rechunked != 0 {
					t.Errorf("pack again: %+v, %v; want nothing tried, %d skipped", again, err, rep.Tried-rep.Deltas)
				}
				if tt.rechunk {
					// Chunks on: the whole deltas are diffed again in chunks, once.
					a = newArchive(t, st, reg, slices.Concat(opts, []reassemble.Option{reassemble.WithDeltaChunks(8 << 20)})...)
					for i, want := range []int{deltas, 0} {
						if rc, err := a.Pack(ctx); err != nil || rc.Rechunked != want || rc.Deltas != 0 || rc.Tried != 0 || (want > 0) != (rc.MemoryPeak > 0) {
							t.Errorf("pack with chunks, %d: %+v, %v; want %d rechunked", i, rc, err, want)
						}
						checkDeltaEvents(fmt.Sprint("pack with chunks ", i), want, true)
					}
				}
			}
			for v := range tools {
				for i, tool := range tools[v] {
					h := ref(tool).Ref.ID
					rs, _ := st.Recipes(h)
					_, blobErr := st.BlobSize(h)
					want := tt.delta == v+1
					op := "hdiffpatch@1"
					if tt.chunks {
						op = "splice@1" // of chunks, each an hdiffpatch@1 of a window of the base
					}
					switch {
					case want && (len(rs) != 1 || rs[0].Op != op || blobErr == nil):
						t.Errorf("release %d's tool %d: want one %s recipe and no blob, got %d recipes, blob %v", v+1, i, op, len(rs), blobErr == nil)
					case !want && (len(rs) != 0 || blobErr != nil):
						t.Errorf("release %d's tool %d: want a blob and no recipe, got %d recipes, blob %v", v+1, i, len(rs), blobErr == nil)
					}
					// A range reads back through the delta, across a chunk's edge if it has chunks.
					off, n := int64(len(tool)/2-100), int64(min(len(tool)/2, 4<<20+200))
					if r, err := a.OpenRange(ctx, h, off, n); err != nil {
						t.Errorf("release %d's tool %d: range: %v", v+1, i, err)
					} else if got, err := io.ReadAll(r); r.Close() != nil || err != nil || !bytes.Equal(got, tool[off:off+n]) {
						t.Errorf("release %d's tool %d: range [%d, +%d): %d bytes, %v", v+1, i, off, n, len(got), err)
					}
				}
			}
			if screened != tt.screened {
				t.Errorf("%d searches screened out, want %d", screened, tt.screened)
			}
			checkHeads(t, a, st)
			for i, d := range refs {
				var got bytes.Buffer
				if err := a.Build(ctx, d.ID, &got); err != nil {
					t.Fatalf("release %d: %v", i, err)
				}
				if _, err := a.Verify(ctx, d.ID, true); err != nil {
					t.Fatalf("release %d: %v", i, err)
				}
			}
		})
	}
}

// makeDeviceTree is a flattened device tree of size bytes, padded to AES blocks: its header,
// then nodes of a few properties each, big-endian words and padded strings.
func makeDeviceTree(size int) []byte {
	be := binary.BigEndian
	words := func(b []byte, vs ...uint32) []byte {
		for _, v := range vs {
			b = be.AppendUint32(b, v)
		}
		return b
	}
	const strs = "compatible\x00reg\x00status\x00"
	b := words(nil, 0xd00dfeed, uint32(size), 0x38, uint32(size-len(strs)), 0x28, 17, 16, 0, uint32(len(strs)), uint32(size-len(strs)-0x38), 0, 0, 0, 0)
	for i := uint32(0); len(b) < size-len(strs)-96; i++ {
		b = append(words(b, 1), fmt.Sprintf("serial@%08x\x00", 0x10000000+i*0x1000)...)
		b = append(words(b, 3, 12, 0), "vendor,uart\x00"...)
		b = words(b, 3, 8, 11, 0x10000000+i*0x1000, 0x1000, 2)
	}
	b = append(append(b, make([]byte, size-len(strs)-len(b))...), strs...)
	return append(b, make([]byte, -size&15)...)
}

// TestDecrypt ingests a package, a tar holding an AES-encrypted ext4 image,
// with secrets: the image must decompose to its files whatever the framing, with the key
// and IV that are right, and none of the decoys loaded beside them.
func TestDecrypt(t *testing.T) {
	if mke2fs() == "" {
		t.Skip("no mke2fs")
	}
	files := corpus(1)
	image := makeExt4(t, files, "8M", "-t", "ext4")
	key, iv := rnd(40, 16), rnd(41, 16)
	decoyKey, decoyIV := rnd(42, 32), rnd(43, 16)
	hexf := func(b []byte) string { return hex.EncodeToString(b) + "\n" }
	// Noise in a zlib stream at level 0: no structure, only a format, which a wrong key's
	// noise also starts with often enough; and the same with its checksum broken, which only
	// a full inflate finds.
	noise := rnd(44, 64<<10)
	level0 := makeZlib(noise, zlib.NoCompression)
	broken := bytes.Clone(level0)
	broken[len(broken)-1] ^= 1
	// As a wrong key leaves it: a stream that starts right, then noise no analyzer reads.
	garbled := append(bytes.Clone(level0[:20000]), rnd(45, 30000)...)
	// In a format no analyzer reads.
	tree := makeDeviceTree(0x16038)
	prose := bytes.Repeat([]byte("compatible = <&soc>;\n"), 1000)
	// The right IV, tried last.
	lateIV := map[string]string{"v2_key": hexf(key), "v2_iv": hexf(decoyIV), "zz/iv.dat": hexf(iv)}
	pair := map[string]string{"v2_image_key.txt": hexf(key), "v2_iv.txt": hexf(iv)}
	// Nothing in its first block says which IV is right.
	odd := append(rnd(46, 16), prose...)
	named := map[string]string{"v2_image_key.txt": hexf(key), "v2_iv.txt": hexf(iv), "a_iv.txt": hexf(decoyIV), "v3_iv.txt": hexf(rnd(47, 16))}
	tests := []struct {
		name    string
		params  aescbc.Params
		secrets map[string]string // file name -> content
		rescan  bool              // ingest with only a wrong key, then rescan with the secrets
		opened  bool
		plain   []byte // what is encrypted: the image if nil
		holds   []file // what must be decomposed out of it: the image's files if nil
		// trusting: ingested by an AES analyzer that took a sniff of the head on trust, as
		// before confirming: rechecking the recipe then undoes it.
		trusting bool
		// guessed: ingested without the IV, then redone with it.
		guessed bool
	}{
		{"cbc, named pair", aescbc.Params{Mode: "cbc", Padding: "pkcs7"},
			map[string]string{"v2_image_key.txt": hexf(key), "v2_iv.txt": hexf(iv), "old_key.txt": hexf(decoyKey), "old_iv.txt": hexf(decoyIV)}, false, true, nil, nil, false, false},
		// The right IV is named least like the key, so it is tried last: the zeros an image
		// begins with must pick it.
		{"cbc, iv by first block", aescbc.Params{Mode: "cbc", Padding: "pkcs7"},
			map[string]string{"v2_key": hexf(key), "v2_iv": hexf(decoyIV), "zz/iv.dat": hexf(iv)}, false, true, nil, nil, false, false},
		{"iv in front, beside a named pair", aescbc.Params{Mode: "cbc", IVPrefix: true, Padding: "pkcs7"},
			map[string]string{"v2_key": hexf(key), "v2_iv": hexf(decoyIV)}, false, true, nil, nil, false, false},
		{"cbc, unpadded", aescbc.Params{Mode: "cbc", Padding: "none"},
			map[string]string{"image.dat": hexf(key), "iv.dat": hexf(iv)}, false, true, nil, nil, false, false},
		{"ecb", aescbc.Params{Mode: "ecb", Padding: "pkcs7"}, map[string]string{"image.dat": hexf(key)}, false, true, nil, nil, false, false},
		// A wrong key turns ECB's repeated blocks into repeated noise, low in entropy as a
		// whole: it must not pass for plaintext. "a_key" is loaded, so tried, first.
		{"ecb, wrong key first", aescbc.Params{Mode: "ecb", Padding: "pkcs7"},
			map[string]string{"a_key": hexf(decoyKey), "image.dat": hexf(key)}, false, true, nil, nil, false, false},
		{"iv in front", aescbc.Params{Mode: "cbc", IVPrefix: true, Padding: "pkcs7"}, map[string]string{"image.dat": hexf(key)}, false, true, nil, nil, false, false},
		{"wrong keys only", aescbc.Params{Mode: "cbc", Padding: "pkcs7"},
			map[string]string{"old_key.txt": hexf(decoyKey), "old_iv.txt": hexf(decoyIV)}, false, false, nil, nil, false, false},
		{"opened by rescan", aescbc.Params{Mode: "cbc", Padding: "pkcs7"},
			map[string]string{"image.dat": hexf(key), "iv.dat": hexf(iv)}, true, true, nil, nil, false, false},
		{"a zlib stream of noise", aescbc.Params{Mode: "cbc", Padding: "pkcs7"}, pair, false, true, level0, []file{{"noise", noise}}, false, false},
		// Its head sniffs as zlib, as a wrong key's might: confirming it to its end refuses it.
		{"a zlib header over noise", aescbc.Params{Mode: "cbc", Padding: "pkcs7"}, pair, false, false, broken, nil, false, false},
		{"a zlib header over noise, taken on trust", aescbc.Params{Mode: "cbc", Padding: "pkcs7"}, pair, false, true, garbled, nil, true, false},
		{"a device tree", aescbc.Params{Mode: "cbc", Padding: "none"}, lateIV, false, true, tree, nil, false, false},
		{"text", aescbc.Params{Mode: "cbc", Padding: "pkcs7"}, lateIV, false, true, prose, nil, false, false},
		{"a device tree by a guessed IV", aescbc.Params{Mode: "cbc", Padding: "none"}, lateIV, false, true, tree, nil, false, true},
		{"text by a guessed IV", aescbc.Params{Mode: "cbc", Padding: "pkcs7"}, lateIV, false, true, prose, nil, false, true},
		{"an IV only its name shows", aescbc.Params{Mode: "cbc", Padding: "pkcs7"}, named, false, true, odd, nil, false, false},
		{"an IV only its name shows, by a guessed IV", aescbc.Params{Mode: "cbc", Padding: "pkcs7"}, named, false, true, odd, nil, false, true},
		{"an image by a guessed IV", aescbc.Params{Mode: "cbc", Padding: "pkcs7"}, lateIV, false, true, nil, nil, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.params
			p.Key = hex.EncodeToString(key)
			if p.Mode == "cbc" {
				p.IV = hex.EncodeToString(iv)
			}
			plain, holds := image, files
			unread := tt.plain != nil && tt.plain[0] != level0[0] // structured, in no format an analyzer reads
			if tt.plain != nil {
				plain, holds = tt.plain, tt.holds
			}
			enc := encryptAES(key, p, plain)
			pkg := makeTar([]file{{"update.info", []byte("build 1\n")}, {"enc_system/enc_system.ext4", enc}})
			dir := t.TempDir()
			for name, content := range tt.secrets {
				os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			secrets, err := aesana.LoadSecrets(dir)
			if err != nil {
				t.Fatal(err)
			}
			// On disk: the image's files are large enough to spill to temporary files.
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() }) // after the archives
			reg := Registry()
			withKeys := reg.Clone()
			if err := withKeys.RegisterAnalyzer(aesana.New(withKeys, secrets), 10); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			ingestReg := withKeys
			if tt.trusting {
				ingestReg = reg.Clone()
				trusting := aesana.New(ingestReg, secrets)
				trusting.Confirm = nil
				if err := ingestReg.RegisterAnalyzer(trusting, 10); err != nil {
					t.Fatal(err)
				}
			}
			if tt.rescan {
				ingestReg = reg.Clone()
				wrong := []aesana.Secret{{Name: "old", Key: decoyKey, IV: decoyIV, Mode: "cbc"}}
				if err := ingestReg.RegisterAnalyzer(aesana.New(ingestReg, wrong), 10); err != nil {
					t.Fatal(err)
				}
			}
			if tt.guessed {
				ingestReg = reg.Clone()
				wrong := []aesana.Secret{{Name: "v2", Key: key, IV: decoyIV, Mode: "cbc"}, {Name: "v2", Key: key, Mode: "ecb"}, {Name: "v2", Key: key, Mode: "cbc", IVPrefix: true}}
				if err := ingestReg.RegisterAnalyzer(aesana.New(ingestReg, wrong), 10); err != nil {
					t.Fatal(err)
				}
			}
			a := newArchive(t, st, ingestReg, reassemble.WithLog(t.Logf))
			d, err := a.Ingest(ctx, bytes.NewReader(pkg), reassemble.Hint{Path: "package.tar"})
			if err != nil {
				t.Fatal(err)
			}
			better := reassemble.RedoOptions{Better: true, DryRun: true}
			if tt.guessed { // under the keys it had, a guess is all it is
				guesses := []reassemble.Hash{ref(enc).Ref.ID}
				if rep, err := a.RedoWith(ctx, "aes", better); err != nil || len(rep.Better) != 0 || !slices.Equal(rep.Guessed, guesses) {
					t.Errorf("reconsidered with the IV unknown: %+v, %v", rep, err)
				}
			}
			a = newArchive(t, st, withKeys, reassemble.WithLog(t.Logf))
			if tt.guessed {
				if rep, err := a.RedoWith(ctx, "aes", better); err != nil || rep.Selected != 1 || len(rep.Better) != 1 || rep.Tried != 0 {
					t.Errorf("reconsidered, dry: %+v, %v", rep, err)
				}
				if rep, err := a.RedoWith(ctx, "aes", reassemble.RedoOptions{Better: true}); err != nil || rep.Tried != 1 || rep.Revised != 1 {
					t.Errorf("reconsidered: %+v, %v", rep, err)
				}
				if _, err := a.Rescan(ctx); err != nil { // the wrong plaintext, tried with the new keys
					t.Fatal(err)
				}
			}
			if rep, err := a.RedoWith(ctx, "aes", better); !tt.rescan && (err != nil || rep.Selected != 0 || len(rep.Guessed) != 0 && !tt.trusting) {
				t.Errorf("reconsidered once right: %+v, %v", rep, err)
			}
			if tt.rescan {
				if _, err := a.Rescan(ctx); err != nil {
					t.Fatal(err)
				}
			}
			// Nothing left opaque is worth opening again under the same keys.
			if rep, err := a.Rescan(ctx); err != nil || rep.Tried != 0 {
				t.Errorf("rescan with the same keys: %+v, %v", rep, err)
			}
			encHash := ref(enc).Ref.ID
			rs, _ := st.Recipes(encHash)
			opened := len(rs) == 1 && rs[0].Op == "aes-cbc@1"
			if opened != tt.opened {
				t.Fatalf("image opened: %v, want %v (%d recipes)", opened, tt.opened, len(rs))
			}
			if opened {
				var got aescbc.Params
				want := p
				// CBC checkpoints, when the image spans one: its ranges then read from them.
				if want.Checkpoint = aescbc.DefaultCheckpoint; want.Checkpoints(int64(len(enc))) == 0 {
					want.Checkpoint = 0
				}
				if err := json.Unmarshal(rs[0].Params, &got); err != nil || got != want {
					t.Errorf("params %+v, want %+v (%v)", got, want, err)
				}
				optest.RandomRanges(t, a, encHash, enc, 1, 8)
				// Stored before checkpoints, as an older store holds it: redo gives them back.
				old := *rs[0]
				nocp := want
				nocp.Checkpoint = 0
				raw, _ := json.Marshal(nocp)
				old.Params, _ = reassemble.Canonical(raw)
				old.Inputs = old.Inputs[:1]
				id, _ := rs[0].ID()
				if _, err := st.PutRecipe(&old); err != nil {
					t.Fatal(err)
				}
				if oldID, _ := old.ID(); oldID != id {
					if err := st.TrashRecipe(encHash, id, "test"); err != nil {
						t.Fatal(err)
					}
				}
				replaced := 0
				if want.Checkpoint > 0 {
					replaced = 1
				}
				if rep, err := a.Redo(ctx, "aes"); err != nil || rep.Tried != 1 || rep.Revised != replaced {
					t.Errorf("redo: %+v, %v; want 1 redone, %d replaced", rep, err, replaced)
				}
				if rs, _ := st.Recipes(encHash); len(rs) != 1 || json.Unmarshal(rs[0].Params, &got) != nil || got != want {
					t.Errorf("after redo: %d recipes, params %+v; want one, %+v", len(rs), got, want)
				}
				for _, f := range holds {
					if len(f.data) == 0 {
						continue
					}
					if ok, _ := a.Exists(ref(f.data).Ref.ID); !ok {
						t.Errorf("%s not decomposed out of the image", f.name)
					}
				}
			}
			// Rechecked from its own key and plaintext, a recipe stands unless the analyzer
			// would refuse it now: then the image is kept as a blob, the recipe undone.
			if opened {
				undo := 0
				if tt.trusting {
					undo = 1
				}
				if rep, err := a.RedoWith(ctx, "aes", reassemble.RedoOptions{Drop: true, DryRun: true}); err != nil || rep.Dropped != undo {
					t.Errorf("recheck, dry: %+v, %v; want %d undone", rep, err, undo)
				}
				// Heads alone judge only the image, structured; a zlib stream's (the rows' own
				// plaintexts) is left to a full read, counted, not judged.
				unsettled := 0
				if tt.plain != nil && !unread {
					unsettled = 1
				}
				if rep, err := a.RedoWith(ctx, "aes", reassemble.RedoOptions{Drop: true, DryRun: true, HeadOnly: true}); err != nil || rep.Dropped != 0 || rep.Unsettled != unsettled {
					t.Errorf("recheck of heads, dry: %+v, %v; want %d unsettled", rep, err, unsettled)
				}
				if rs, _ := st.Recipes(encHash); len(rs) != 1 {
					t.Errorf("a dry run changed the recipes: %d", len(rs))
				}
				// Of the zlib streams and images, only the false one's plaintext is a blob nothing read.
				opaque := undo
				if unread {
					opaque = 1
				}
				if rep, err := a.RedoWith(ctx, "aes", reassemble.RedoOptions{Drop: true, DryRun: true, Opaque: true}); err != nil || rep.Selected != opaque || rep.Dropped != undo {
					t.Errorf("recheck of the opaque: %+v, %v; want %d", rep, err, opaque)
				}
				if rep, err := a.RedoWith(ctx, "aes", reassemble.RedoOptions{Drop: true}); err != nil || rep.Dropped != undo || undo == 1 && (len(rep.Undone) != 1 || rep.Undone[0] != encHash) {
					t.Errorf("recheck: %+v, %v; want %d undone", rep, err, undo)
				}
				rs, _ := st.Recipes(encHash)
				_, blobErr := st.BlobSize(encHash)
				if tt.trusting && (len(rs) != 0 || blobErr != nil) || !tt.trusting && len(rs) != 1 {
					t.Errorf("after recheck: %d recipes, blob %v", len(rs), blobErr)
				}
			}
			if err := a.SetBuildCache(0); err != nil { // what the rescans' reads kept
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), pkg) {
				t.Fatalf("rebuild differs (%v)", err)
			}
			// The image is built through a pipe into aes-cbc@1: its inputs' temporary
			// files must be gone when Build returns, not when its goroutine gets to it.
			if left, _ := filepath.Glob(filepath.Join(st.TempDir(), "*")); len(left) != 0 {
				t.Errorf("building left temporary files: %v", left)
			}
		})
	}
}

// TestSearchPassword opens a zip member whose password the bounded search recovers, and
// confirms the bounds (length, deflate cap, member size) that keep it off.
func TestSearchPassword(t *testing.T) {
	inner := makeTar([]file{{"secret.bin", rnd(77, 4096)}})
	want := ref(inner).Ref.ID
	full := &zipcryptoana.Search{NumericMaxLen: 4, Charset: zipcryptoana.DefaultCharset, MaxLen: 3, MaxDeflateLen: 2, MaxSize: 1 << 20}
	tests := []struct {
		name     string
		password string
		method   uint16
		search   *zipcryptoana.Search
		open     bool
	}{
		{"digit sequence, deflate", "0123", zip.Deflate, full, true}, // cheap pre-pass
		{"short alnum, stored", "x7q", zip.Store, full, true},        // charset search, len 3
		{"numeric past the sequences, deflate within cap", "41", zip.Deflate, full, true},
		{"too long for the charset search", "x7qd", zip.Store, full, false},
		{"alnum past the deflate cap", "x7q", zip.Deflate, full, false},
		{"search hit over the size cap", "x7q", zip.Store, &zipcryptoana.Search{Charset: zipcryptoana.DefaultCharset, MaxLen: 3, MaxSize: 16}, false},
		{"search off", "0123", zip.Store, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := makeCryptZip([]file{{"payload.tar", inner}}, tt.password, tt.method)
			reg := Registry().Clone()
			za := zipcryptoana.New(reg, nil)
			za.Search = tt.search
			if err := reg.ReplaceAnalyzer(za); err != nil {
				t.Fatal(err)
			}
			a := newArchive(t, memstore.New(), reg, reassemble.WithLog(t.Logf))
			ctx := context.Background()
			d, err := a.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			if ok, _ := a.Exists(want); ok != tt.open {
				t.Errorf("member opened = %v, want %v", ok, tt.open)
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), data) {
				t.Fatalf("rebuild differs (%v)", err)
			}
		})
	}
}

// TestRememberPassword checks that a password found on one member is reused for others, in
// the same ingest and, once remembered, across later ones: a member whose own search is
// skipped by the size cap opens only by reusing a password found elsewhere.
func TestRememberPassword(t *testing.T) {
	const pw = "x7q" // within the charset search, length 3
	small := rnd(81, 200)
	big := rnd(82, 4096) // over the size cap below: its own search is skipped
	search := &zipcryptoana.Search{Charset: zipcryptoana.DefaultCharset, MaxLen: 3, MaxSize: 512}
	archive := func(st reassemble.Store) *reassemble.Archive {
		reg := Registry().Clone()
		za := zipcryptoana.New(reg, nil)
		za.Search = search
		if err := reg.ReplaceAnalyzer(za); err != nil {
			t.Fatal(err)
		}
		return newArchive(t, st, reg, reassemble.WithLog(t.Logf))
	}
	ctx := context.Background()
	has := func(a *reassemble.Archive, b []byte) bool {
		ok, _ := a.Exists(ref(b).Ref.ID)
		return ok
	}

	t.Run("reused within an ingest", func(t *testing.T) {
		st := memstore.New()
		data := makeCryptZip([]file{{"small.bin", small}, {"big.bin", big}}, pw, zip.Store)
		if _, err := archive(st).Ingest(ctx, bytes.NewReader(data), reassemble.Hint{}); err != nil {
			t.Fatal(err)
		}
		if a := archive(st); !has(a, small) || !has(a, big) {
			t.Errorf("members opened: small %v, big %v; want both", has(a, small), has(a, big))
		}
	})

	// One at a time and big first: big is analyzed before small's search finds the password,
	// so only the end-of-ingest retry opens it.
	t.Run("reused within an ingest, found after", func(t *testing.T) {
		st := memstore.New()
		reg := Registry().Clone()
		za := zipcryptoana.New(reg, nil)
		za.Search = search
		if err := reg.ReplaceAnalyzer(za); err != nil {
			t.Fatal(err)
		}
		a := newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithConcurrency(1))
		data := makeCryptZip([]file{{"big.bin", big}, {"small.bin", small}}, pw, zip.Store)
		if _, err := a.Ingest(ctx, bytes.NewReader(data), reassemble.Hint{}); err != nil {
			t.Fatal(err)
		}
		if !has(a, small) || !has(a, big) {
			t.Errorf("members opened: small %v, big %v; want both", has(a, small), has(a, big))
		}
	})

	t.Run("not opened with nothing to reuse", func(t *testing.T) {
		st := memstore.New()
		data := makeCryptZip([]file{{"big.bin", big}}, pw, zip.Store)
		if _, err := archive(st).Ingest(ctx, bytes.NewReader(data), reassemble.Hint{}); err != nil {
			t.Fatal(err)
		}
		if has(archive(st), big) {
			t.Error("the big member opened with no password to reuse")
		}
	})

	t.Run("busts the cache on rescan", func(t *testing.T) {
		st := memstore.New()
		a := archive(st)
		if _, err := a.Ingest(ctx, bytes.NewReader(makeCryptZip([]file{{"big.bin", big}}, pw, zip.Store)), reassemble.Hint{}); err != nil {
			t.Fatal(err)
		}
		if has(a, big) {
			t.Fatal("the big member opened before its password was known")
		}
		if _, err := a.Ingest(ctx, bytes.NewReader(makeCryptZip([]file{{"small.bin", small}}, pw, zip.Store)), reassemble.Hint{}); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Rescan(ctx); err != nil {
			t.Fatal(err)
		}
		if !has(a, big) {
			t.Error("rescan did not reopen the big member after its password was found elsewhere")
		}
	})
}

// storeShape lists a store's recipes (ID, and meta but for when it was made), blobs, path
// groups and what analyzers left each object opaque, sorted.
func storeShape(t *testing.T, st reassemble.Store) []string {
	t.Helper()
	var out []string
	objs, kinds := map[reassemble.Hash]bool{}, map[string]bool{"": true}
	groups := map[string][]string{}
	err := errors.Join(st.AllRecipes(func(r *reassemble.Recipe) error {
		id, err := r.ID()
		meta := []byte("{}")
		if r.Meta != nil {
			m := *r.Meta
			m.Created = ""
			meta, _ = json.Marshal(m)
			for _, e := range m.Entries {
				kinds[e.Kind] = true
			}
		}
		out = append(out, "recipe "+id.String()+" "+string(meta))
		objs[r.Target.ID] = true
		for _, in := range r.Inputs {
			if in.Ref != nil {
				objs[in.Ref.ID] = true
			}
		}
		return err
	}), st.Blobs(func(h reassemble.Hash, _ int64) error {
		out = append(out, "blob "+h.String())
		objs[h] = true
		return nil
	}), st.PathRows(func(key string, h reassemble.Hash) error {
		groups[key] = append(groups[key], h.String())
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		slices.Sort(g)
		out = append(out, "paths "+strings.Join(g, " "))
	}
	for h := range objs {
		for k := range kinds {
			tried, err := st.Tried(h, k)
			if err != nil {
				t.Fatal(err)
			}
			if len(tried) > 0 {
				slices.Sort(tried)
				out = append(out, fmt.Sprintf("tried %s %q %v", h, k, tried))
			}
		}
	}
	slices.Sort(out)
	return out
}

// keyCarver is a consumer-side analyzer: it recognizes a key sheet a package ships (here a
// line of hex) and feeds the key and IV back for analysis with Remember, leaving the sheet
// itself opaque. It is how a consumer that knows how to carve a key out of decomposed data
// hands it to the AES analyzer, which carries no keys of its own here.
type keyCarver struct{}

func (keyCarver) ID() reassemble.OpID { return reassemble.OpID{Name: "keycarve", Version: 1} }
func (keyCarver) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("KEY "))
}
func (keyCarver) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	buf := make([]byte, obj.Size())
	if _, err := obj.ReadAt(buf, 0); err != nil && err != io.EOF {
		return nil, err
	}
	f := strings.Fields(string(buf)) // "KEY <hexkey> IV <hexiv>"
	if len(f) != 4 {
		return nil, errors.New("keycarve: malformed sheet")
	}
	if err := emit.Remember(aesana.KeyNote, f[1]); err != nil {
		return nil, err
	}
	if err := emit.Remember(aesana.IVNote, f[3]); err != nil {
		return nil, err
	}
	return nil, errors.New("keycarve: sheet mined, kept opaque")
}

// lossyDecoder stands for a decoder of a format we cannot encode: "LOSSY\n" then bytes whose
// high bits are noise. It gives the bytes without them as a view, by lossyOp unless bare,
// and leaves the object opaque.
type lossyDecoder struct{ bare bool }

func (lossyDecoder) ID() reassemble.OpID { return reassemble.OpID{Name: "lossy", Version: 1} }
func (lossyDecoder) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("LOSSY\n"))
}
func (d lossyDecoder) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	buf := make([]byte, obj.Size())
	if _, err := obj.ReadAt(buf, 0); err != nil && err != io.EOF {
		return nil, err
	}
	buf = buf[len("LOSSY\n"):]
	for i := range buf {
		buf[i] &= 0x7f
	}
	var err error
	if d.bare {
		_, err = emit.View(bytes.NewReader(buf), reassemble.Hint{Path: "decoded"}, reassemble.OpID{}, nil)
	} else {
		_, err = emit.View(nil, reassemble.Hint{Path: "decoded"}, lossyOp{}.ID(), struct{}{})
	}
	if err != nil {
		return nil, err
	}
	return nil, errors.New("lossy: no encoder, kept opaque")
}

// lossyOp decodes what lossyDecoder does, from the object alone.
type lossyOp struct{}

func (lossyOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "lossy-decode", Version: 1} }
func (lossyOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1e9} }
func (lossyOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (lossyOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	r, err := in[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	b = b[len("LOSSY\n"):]
	for i := range b {
		b[i] &= 0x7f
	}
	_, err = w.Write(b[:size])
	return err
}

func (o lossyOp) Decode(ctx context.Context, env reassemble.Env, p json.RawMessage, in []reassemble.Input, w io.Writer) ([]byte, error) {
	return nil, o.Build(ctx, env, p, in, in[0].Size()-int64(len("LOSSY\n")), w)
}

// viewedTar is the tar analyzer giving a view of each archive it decomposes, its first
// viewedHead bytes by headOp, as a Viewer: tar streams at the top level.
type viewedTar struct{ tarana.Analyzer }

const viewedHead = 100

func (viewedTar) ID() reassemble.OpID { return reassemble.OpID{Name: "viewedtar", Version: 1} }
func (viewedTar) Views(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) error {
	_, err := emit.View(nil, reassemble.Hint{Path: "head"}, headOp{}.ID(), struct{}{})
	return err
}

// headOp builds the first size bytes of its input.
type headOp struct{}

func (headOp) ID() reassemble.OpID                         { return reassemble.OpID{Name: "head", Version: 1} }
func (headOp) Estimate() reassemble.Speed                  { return reassemble.Speed{Throughput: 1e9} }
func (headOp) Check(json.RawMessage, []int64, int64) error { return nil }
func (headOp) Build(_ context.Context, _ reassemble.Env, _ json.RawMessage, in []reassemble.Input, size int64, w io.Writer) error {
	r, err := in[0].Open()
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = io.CopyN(w, r, size)
	return err
}

func (o headOp) Decode(ctx context.Context, env reassemble.Env, p json.RawMessage, in []reassemble.Input, w io.Writer) ([]byte, error) {
	return nil, o.Build(ctx, env, p, in, viewedHead, w)
}

// inflateViewer leaves a gzip (Go's: a 10-byte header, an 8-byte trailer) opaque, its
// plain text a view decoded by inflate@1, for compact to decompose.
type inflateViewer struct{}

func (inflateViewer) ID() reassemble.OpID { return reassemble.OpID{Name: "inflateview", Version: 1} }
func (inflateViewer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size > 18 && bytes.HasPrefix(head, []byte{0x1f, 0x8b, 8, 0})
}
func (inflateViewer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	if _, err := emit.View(nil, reassemble.Hint{Path: "plain"}, inflate.ID, inflate.Params{Offset: 10, Length: obj.Size() - 18}); err != nil {
		return nil, err
	}
	return nil, errors.New("inflateview: left for compact")
}

// TestViews checks that a view is found from either end, reads back, is kept while its
// object is and swept with it, and is never an input of the object's recipe. A view with a
// decode op keeps no bytes of its own.
func TestViews(t *testing.T) {
	member := []byte("text inside a format we can only decode\n")
	// Opaque, so that a decoded view's bytes would otherwise be a blob.
	lossyView := slices.Concat([]byte("OPAQUE "), member)
	noise := rnd(93, len(lossyView))
	lossy := []byte("LOSSY\n")
	for i, c := range lossyView {
		lossy = append(lossy, c|noise[i]&0x80)
	}
	archive := makeTar([]file{{"a.txt", member}, {"b.bin", rnd(94, 3000)}})
	tests := []struct {
		name     string
		onDisk   bool
		rescan   bool // ingested before the decoder was registered; rescan gives the view
		bare     bool // no decode op: the view's bytes are kept
		streamed bool // viewedTar on a tar, streamed: its view comes once the pass is done
		nested   bool // that tar inside another: analyzed in place, its view after its recipe
		inflate  bool // a gzip left opaque, its plain text a view by inflate@1, indexed
		compact  bool // then rescanned with the gzip analyzers: the view becomes the stream's input
	}{
		{name: "ingest"},
		{name: "ingest, on disk", onDisk: true},
		{name: "rescan", rescan: true},
		{name: "bare", bare: true},
		{name: "bare, on disk", onDisk: true, bare: true},
		{name: "streamed", streamed: true},
		{name: "streamed, on disk", onDisk: true, streamed: true},
		{name: "nested", nested: true},
		{name: "inflate", inflate: true},
		{name: "inflate, on disk", onDisk: true, inflate: true},
		{name: "inflate, then compact", inflate: true, compact: true},
		{name: "inflate, then compact, on disk", onDisk: true, inflate: true, compact: true},
	}
	defer func(s int) { inflate.Spacing = s }(inflate.Spacing)
	inflate.Spacing = 64 << 10 // several points in a small view
	plain := rnd(95, 1<<20)    // letters: random words leave Go's deflate past preflate's limit
	for i, c := range plain {
		plain[i] = "abcdefghij \n"[c%12]
	}
	gz := makeGzip(plain)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var st reassemble.Store = memstore.New()
			if tt.onDisk {
				fst, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { fst.Close() }) // after the archives
				st = fst
			}
			orig, view, name, by := lossy, lossyView, "decoded", "lossy@1"
			var an reassemble.Analyzer = lossyDecoder{tt.bare}
			input := &orig
			if tt.streamed || tt.nested {
				orig, view, name, by, an = archive, archive[:viewedHead], "head", "viewedtar@1", viewedTar{}
			}
			if tt.inflate {
				orig, view, name, by, an = gz, plain, "plain", "inflateview@1", inflateViewer{}
			}
			origID, viewID := ref(orig).Ref.ID, ref(view).Ref.ID
			if tt.nested {
				outer := makeTar([]file{{"inner.tar", archive}})
				input = &outer
			}
			with := Registry().Clone()
			if err := with.RegisterAnalyzer(an, 500); err != nil {
				t.Fatal(err)
			}
			for _, op := range []reassemble.Op{lossyOp{}, headOp{}} {
				if err := with.RegisterOp(op); err != nil {
					t.Fatal(err)
				}
			}
			reg := with
			if tt.rescan {
				reg = Registry()
			}
			if tt.inflate { // nothing else that opens a gzip
				reg = reassemble.NewRegistry()
				for _, op := range Ops() {
					reg.RegisterOp(op)
				}
				reg.RegisterAnalyzer(an, 1)
			}
			ctx := context.Background()
			var mu sync.Mutex
			streamed := false
			logf := func(format string, args ...any) {
				if strings.Contains(format, "proven from one pass") {
					mu.Lock()
					streamed = true
					mu.Unlock()
				}
				t.Logf(format, args...)
			}
			a := newArchive(t, st, reg, reassemble.WithLog(logf))
			if _, err := a.Ingest(ctx, bytes.NewReader(*input), reassemble.Hint{Path: "data"}); err != nil {
				t.Fatal(err)
			}
			if streamed != (tt.streamed || tt.nested) {
				t.Errorf("streamed: %v; want %v", streamed, tt.streamed || tt.nested)
			}
			if tt.rescan {
				if vs, _ := a.Views(origID); len(vs) != 0 {
					t.Fatalf("views before the decoder: %v", vs)
				}
				if err := a.ReleasePins(); err != nil {
					t.Fatal(err)
				}
				a = newArchive(t, st, with, reassemble.WithLog(t.Logf))
				if _, err := a.Rescan(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if tt.inflate {
				rs, _ := st.Recipes(viewID)
				if len(rs) != 1 || len(rs[0].Inputs) != 2 {
					t.Fatalf("the view's recipes: %v; want one inflate@1 with an index", rs)
				}
			}
			if tt.compact {
				if err := a.ReleasePins(); err != nil {
					t.Fatal(err)
				}
				a = newArchive(t, st, with, reassemble.WithLog(t.Logf))
				if _, err := a.Rescan(ctx); err != nil {
					t.Fatal(err)
				}
				stream := ref(gz[10 : len(gz)-8]).Ref.ID
				rs, _ := st.Recipes(stream)
				if !slices.ContainsFunc(rs, func(r *reassemble.Recipe) bool { return r.Op == "preflate@1" }) {
					t.Errorf("the deflate stream's recipes: %v; want preflate@1", rs)
				}
				if _, err := st.BlobSize(stream); err == nil {
					t.Error("the deflate stream's bytes are still stored")
				}
			}
			want := []reassemble.View{{Of: origID, ID: viewID, Name: name, By: by}}
			for name, vs := range map[string]func() ([]reassemble.View, error){
				"views of the object": func() ([]reassemble.View, error) { return a.Views(origID) },
				"the view's":          func() ([]reassemble.View, error) { return a.ViewsOf(viewID) },
			} {
				if got, err := vs(); err != nil || !slices.Equal(got, want) {
					t.Errorf("%s: %v, %v; want %v", name, got, err, want)
				}
			}
			// Compacted, the view is an input of the stream within the object: kept, or each
			// would need the other.
			if _, err := st.BlobSize(viewID); (err == nil) != (tt.bare || tt.compact) {
				t.Errorf("the view's bytes stored: %v; want %v", err == nil, tt.bare || tt.compact)
			}
			var vb bytes.Buffer
			if err := a.Build(ctx, viewID, &vb); err != nil || !bytes.Equal(vb.Bytes(), view) {
				t.Fatalf("the view does not read back (%v)", err)
			}
			optest.RandomRanges(t, a, viewID, view, 1, 20)
			rs, _ := st.Recipes(origID)
			if (len(rs) != 0) != (tt.streamed || tt.nested || tt.compact) {
				t.Errorf("the object has %d recipes; a view must not make one", len(rs))
			}
			for _, r := range rs {
				if slices.ContainsFunc(r.Inputs, func(in reassemble.InputSpec) bool { return in.Ref != nil && in.Ref.ID == viewID }) {
					t.Errorf("the object's %s recipe takes its view as an input", r.Op)
				}
			}
			var got bytes.Buffer
			if err := a.Build(ctx, origID, &got); err != nil || !bytes.Equal(got.Bytes(), orig) {
				t.Fatalf("the object does not rebuild (%v)", err)
			}

			if err := st.SetRef("data", origID); err != nil {
				t.Fatal(err)
			}
			if _, err := a.GC(ctx, reassemble.GCOptions{}); err != nil {
				t.Fatal(err)
			}
			if ok, _ := a.Exists(viewID); !ok {
				t.Error("GC swept the view of a reached object")
			}
			other, err := a.Ingest(ctx, bytes.NewReader([]byte("something else")), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(st.SetRetention(0), st.SetRef("data", other.ID), a.ReleasePins()); err != nil {
				t.Fatal(err)
			}
			if _, err := a.GC(ctx, reassemble.GCOptions{}); err != nil {
				t.Fatal(err)
			}
			if ok, _ := a.Exists(viewID); ok {
				t.Error("GC kept the view of an unreached object")
			}
			if vs, _ := a.Views(origID); len(vs) != 0 {
				t.Errorf("views of a swept object: %v", vs)
			}
		})
	}
}

// TestInjectKey shows a consumer feeding carved keys back for analysis: keyCarver mines a key
// sheet and Remembers the key and IV, and the AES analyzer, loaded with none of its own,
// opens an encrypted sibling. Which member is analyzed first does not matter: one left opaque
// is retried once the ingest has remembered something.
func TestInjectKey(t *testing.T) {
	inner := makeTar([]file{{"payload.bin", rnd(90, 2048)}})
	want := ref(inner).Ref.ID
	key, iv := rnd(91, 16), rnd(92, 16)
	p := aescbc.Params{Mode: "cbc", Padding: "pkcs7", Key: hex.EncodeToString(key), IV: hex.EncodeToString(iv)}
	enc := encryptAES(key, p, inner)
	sheet := []byte(fmt.Sprintf("KEY %s IV %s\n", hex.EncodeToString(key), hex.EncodeToString(iv)))
	tests := []struct {
		name        string
		members     []file
		concurrency int
	}{
		{"sheet first", []file{{"keys.txt", sheet}, {"enc_system.aes", enc}}, 0},
		// One at a time, the member is analyzed before its key exists: only the retry opens it.
		{"sheet last, one at a time", []file{{"enc_system.aes", enc}, {"keys.txt", sheet}}, 1},
		{"sheet last, concurrent", []file{{"enc_system.aes", enc}, {"keys.txt", sheet}}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkg := makeTar(tt.members)
			reg := Registry().Clone()
			if err := reg.RegisterAnalyzer(keyCarver{}, 500); err != nil {
				t.Fatal(err)
			}
			if err := reg.RegisterAnalyzer(aesana.New(reg, nil), 10); err != nil {
				t.Fatal(err)
			}
			opts := []reassemble.Option{reassemble.WithLog(t.Logf)}
			if tt.concurrency > 0 {
				opts = append(opts, reassemble.WithConcurrency(tt.concurrency))
			}
			st := memstore.New()
			ctx := context.Background()
			a := newArchive(t, st, reg, opts...)
			d, err := a.Ingest(ctx, bytes.NewReader(pkg), reassemble.Hint{Path: "package.tar"})
			if err != nil {
				t.Fatal(err)
			}
			if ok, _ := a.Exists(want); !ok {
				t.Error("the encrypted member was not opened from the injected key")
			}
			if _, err := st.BlobSize(ref(enc).Ref.ID); err == nil {
				t.Error("the encrypted member's bytes are still stored beside its recipe")
			}
			var got bytes.Buffer
			if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), pkg) {
				t.Fatalf("rebuild differs (%v)", err)
			}
		})
	}
}

// countingDiffer counts the diffs run against a base.
type countingDiffer struct {
	reassemble.Differ
	n *atomic.Int32
}

func (c countingDiffer) Diff(base, target []byte) ([]byte, any, error) {
	if base != nil {
		c.n.Add(1)
	}
	return c.Differ.Diff(base, target)
}

// lockedWriter serializes writes to w: a log written from several goroutines.
type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// TestRescanExt4Metadata: an ext4 image's metadata child, with 4 KiB blocks, starts with the
// superblock but lacks the blocks it describes; the ext4 analyzer is never offered it, at ingest or by
// Rescan.
func TestRescanExt4Metadata(t *testing.T) {
	if mke2fs() == "" {
		t.Skip("no mke2fs")
	}
	img := makeExt4(t, corpus(1), "8M", "-t", "ext4", "-b", "4096")
	st := memstore.New()
	ctx := context.Background()
	var rejected []reassemble.Rejected
	var mu sync.Mutex
	obs := reassemble.WithObserver(func(e reassemble.Event) {
		if r, ok := e.(reassemble.Rejected); ok && strings.HasPrefix(r.Analyzer, "ext4@") {
			mu.Lock()
			rejected = append(rejected, r)
			mu.Unlock()
		}
	})
	a := newArchive(t, st, Registry(), obs, reassemble.WithEffort(reassemble.EffortFull))
	if _, err := a.Ingest(ctx, bytes.NewReader(img), reassemble.Hint{Path: "system.img"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rescan(ctx); err != nil {
		t.Fatal(err)
	}
	for _, r := range rejected {
		t.Errorf("%s rejected %s: %v", r.Analyzer, r.Path, r.Err)
	}
}

// oldDeflate is deflate@1 under an earlier preflate-rs: no backend in its key, and the
// stream TestRescanBackend gives it panics.
type oldDeflate struct{}

func (oldDeflate) ID() reassemble.OpID { return deflateana.ID }
func (oldDeflate) Sniff(head []byte, size int64, hint reassemble.Hint) bool {
	return deflateana.Analyzer{}.Sniff(head, size, hint)
}
func (oldDeflate) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, errors.New("preflate: panic: not implemented")
}

// TestRescanBackend: a deflate stream an earlier preflate-rs failed on is analyzed again by
// a plain Rescan under the current one, and nothing else is reopened. Its first half is
// stored blocks, so preflate's parameters have no hash chain for the second's references.
func TestRescanBackend(t *testing.T) {
	var text bytes.Buffer
	r := rand.New(rand.NewPCG(3, 4))
	for i := range 40000 {
		fmt.Fprintf(&text, "line %d: %x %s\n", i, r.Uint64()>>r.IntN(64), []string{"alpha", "beta", "gamma"}[r.IntN(3)])
	}
	var gz bytes.Buffer
	gz.Write([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff})
	half := text.Len() / 2
	w, _ := flate.NewWriter(&gz, flate.NoCompression)
	w.Write(text.Bytes()[:half])
	w.Flush()
	w, _ = flate.NewWriter(&gz, flate.DefaultCompression)
	w.Write(text.Bytes()[half:])
	w.Close()
	gz.Write(binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(text.Bytes())))
	gz.Write(binary.LittleEndian.AppendUint32(nil, uint32(text.Len())))

	old := Registry()
	if err := old.ReplaceAnalyzer(oldDeflate{}); err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	ctx := context.Background()
	d, err := newArchive(t, st, old).Ingest(ctx, bytes.NewReader(gz.Bytes()), reassemble.Hint{Path: "x.gz"})
	if err != nil {
		t.Fatal(err)
	}
	// Not a deflate stream: deflate@1 declined it, which no backend changes.
	if _, err := newArchive(t, st, old).Ingest(ctx, bytes.NewReader(bytes.Repeat([]byte("not a stream "), 1000)), reassemble.Hint{Path: "x.txt"}); err != nil {
		t.Fatal(err)
	}
	stream := func() reassemble.Hash {
		rs, _ := st.Recipes(d.ID)
		for _, r := range rs {
			for _, e := range r.Meta.Entries {
				if e.Kind == deflateana.Kind {
					return r.Inputs[e.Input].Ref.ID
				}
			}
		}
		t.Fatal("no deflate stream")
		return reassemble.Hash{}
	}()
	if _, err := st.BlobSize(stream); err != nil {
		t.Fatalf("the old backend's stream: %v, want it stored whole", err)
	}
	if rep, err := newArchive(t, st, old).Rescan(ctx); err != nil || rep.Tried != 0 {
		t.Fatalf("rescan under the old backend: %+v, %v", rep, err)
	}
	a := newArchive(t, st, Registry())
	if rep, err := a.Rescan(ctx); err != nil || rep.Tried != 1 || rep.Decomposed != 1 {
		t.Errorf("rescan under the new backend: %+v, %v; want the stream alone tried and decomposed", rep, err)
	}
	if rs, err := st.Recipes(stream); err != nil || len(rs) == 0 {
		t.Errorf("stream: %d recipes, %v", len(rs), err)
	}
	var got bytes.Buffer
	if err := a.Build(ctx, d.ID, &got); err != nil || !bytes.Equal(got.Bytes(), gz.Bytes()) {
		t.Errorf("rebuild: %v", err)
	}
}

// sniffStub sniffs nothing; hintOnly marks it as looking at the hint alone. Its version and
// SniffVersion are 1 unless set.
type sniffStub struct {
	name                  string
	hintOnly              bool
	sniffed               *atomic.Int64
	version, sniffVersion int
}

func (s sniffStub) ID() reassemble.OpID {
	return reassemble.OpID{Name: s.name, Version: max(s.version, 1)}
}
func (s sniffStub) SniffVersion() int { return max(s.sniffVersion, 1) }
func (s sniffStub) Sniff([]byte, int64, reassemble.Hint) bool {
	s.sniffed.Add(1)
	return false
}
func (sniffStub) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, nil
}

type hintOnlyStub struct{ sniffStub }

// tempCounter counts the scratch files made and blobs opened through it.
type tempCounter struct {
	reassemble.Store
	temps, opened atomic.Int64
}

func (c *tempCounter) OpenBlob(h reassemble.Hash) (reassemble.Blob, error) {
	c.opened.Add(1)
	return c.Store.OpenBlob(h)
}

func (c *tempCounter) CreateTemp() (reassemble.TempFile, error) {
	c.temps.Add(1)
	return c.Store.CreateTemp()
}

func (hintOnlyStub) SniffsHintOnly() {}

// TestKnownByBytes: aes and zipcrypto prove a key by what other analyzers recognize in the
// bytes, and name those they consulted by what they recognize. One that sniffs the hint
// alone is neither asked nor named, and an analyzer's version is not: neither
// registering the one nor bumping the other re-tries anything.
func TestKnownByBytes(t *testing.T) {
	for _, tt := range []struct {
		name          string
		before, after *sniffStub // registered: nil for none
		changes       bool
	}{
		{"added by bytes", nil, &sniffStub{name: "stub"}, true},
		{"added by hint only", nil, &sniffStub{name: "stub", hintOnly: true}, false},
		{"version bumped", &sniffStub{name: "stub"}, &sniffStub{name: "stub", version: 2}, false},
		{"sniff version bumped", &sniffStub{name: "stub"}, &sniffStub{name: "stub", sniffVersion: 2}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var sniffed atomic.Int64
			fps := func(s *sniffStub) ([]string, aesana.Analyzer, zipcryptoana.Analyzer) {
				reg := Registry()
				if s != nil {
					s.sniffed = &sniffed
					var an reassemble.Analyzer = *s
					if s.hintOnly {
						an = hintOnlyStub{*s}
					}
					if err := reg.RegisterAnalyzer(an, 1); err != nil {
						t.Fatal(err)
					}
				}
				a, z := aesana.New(reg, nil), zipcryptoana.New(reg, nil)
				return []string{fmt.Sprint(reassemble.SniffKeys(a.Consulted())), fmt.Sprint(reassemble.SniffKeys(z.Consulted()))}, a, z
			}
			before, _, _ := fps(tt.before)
			after, a, z := fps(tt.after)
			for i, name := range []string{"aes", "zipcrypto"} {
				if (before[i] != after[i]) != tt.changes {
					t.Errorf("%s consulted %s, then %s", name, before[i], after[i])
				}
			}
			a.Known(make([]byte, 512), 512)
			z.Known(make([]byte, 512), 512)
			if (sniffed.Load() == 0) != tt.after.hintOnly {
				t.Errorf("sniffed %d times", sniffed.Load())
			}
		})
	}
}

// consultedHash names a set of analyzers in a tried key.
func consultedHash(sniffKeys []string) string {
	h := sha256.Sum256([]byte(strings.Join(sniffKeys, " ")))
	return hex.EncodeToString(h[:8])
}

// TestFingerprintMigration: an archive's first rescan rewrites what aes and zipcrypto are
// recorded as having tried under fingerprints that folded in the analyzers they consult, by
// ID at any version or by SniffKey, a few registered since left out, to keys that name those,
// once; other keys stay.
func TestFingerprintMigration(t *testing.T) {
	// formerly is a fingerprint as earlier code made it: lines for the keyring, then the
	// other byte analyzers, by SniffKey, less those named, or by ID, ext4's at version ext4.
	formerly := func(reg *reassemble.Registry, self, lines string, ext4 int, less ...string) (fp string, sniffKeys []string) {
		var names []string
		for _, an := range reg.ByteAnalyzers() {
			id := an.ID()
			if id.Name == self || slices.Contains(less, id.Name) {
				continue
			}
			sniffKeys = append(sniffKeys, id.Name+"~sniff1")
			switch id.Name {
			case "ext4":
				id.Version = ext4
			case "bootimg", "lz4", "squashfs", "vdex": // whose Sniff accepted less then
				id.Version = 1
			}
			names = append(names, id.String())
		}
		slices.Sort(names)
		slices.Sort(sniffKeys)
		if ext4 == 0 {
			names = sniffKeys
		}
		h := sha256.New()
		fmt.Fprint(h, lines)
		fmt.Fprintln(h, strings.Join(names, " "))
		return hex.EncodeToString(h.Sum(nil)[:8]), sniffKeys
	}
	for _, store := range []string{"mem", "fs"} {
		t.Run(store, func(t *testing.T) {
			var st reassemble.Store = memstore.New()
			if store == "fs" {
				fst, err := fsstore.Init(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { fst.Close() })
				st = fst
			}
			reg := Registry()
			a, z := aesana.New(reg, nil), zipcryptoana.New(reg, nil)
			if err := reg.RegisterAnalyzer(a, 10); err != nil {
				t.Fatal(err)
			}
			const stored, deflated = "zipcrypto-0-01234567-100-0000", "zipcrypto-8-01234567-100-0000"
			lines := map[string]string{"zipcrypto": "search <nil>\n"}
			now := map[string]string{"zipcrypto": "zipcrypto@1#" + z.Fingerprint(), "aes": "aes@1#" + a.Fingerprint()}
			type row struct {
				name, kind, tried, want string
				set                     []string // that want names
			}
			var rows []row
			for _, r := range []struct {
				self, kind string
				ext4       int
				less       []string
				names      bool // the set consulted
				stays      bool
			}{
				{"zipcrypto", stored, 1, nil, true, false},
				{"zipcrypto", stored, 2, nil, true, false},
				{"zipcrypto", stored, 0, nil, true, false},
				{"zipcrypto", stored, 0, []string{"ubi"}, true, false},
				{"zipcrypto", stored, 0, []string{"ubi", "aes", "zimage"}, true, false},
				{"zipcrypto", stored, 0, []string{"ubi", "aes", "zimage", "tar"}, true, true},
				{"zipcrypto", deflated, 0, []string{"ubi"}, false, false},
				{"zipcrypto", "", 0, []string{"ubi"}, false, false},
				{"aes", "", 1, nil, true, false},
				{"aes", stored, 0, []string{"ubi"}, true, false},
			} {
				fp, set := formerly(reg, r.self, lines[r.self], r.ext4, r.less...)
				w := row{fmt.Sprintf("%s, %q, ext4 %d, less %v", r.self, r.kind, r.ext4, r.less), r.kind, r.self + "@1#" + fp, now[r.self], nil}
				if r.names {
					w.want, w.set = w.want+"+"+consultedHash(set), set
				}
				if r.stays {
					w.want, w.set = w.tried, nil
				}
				rows = append(rows, w)
			}
			rows = append(rows, row{"another keyring", "k", "aes@1#0123456789abcdef", "aes@1#0123456789abcdef", nil},
				row{"no fingerprint", "k", "deflate@1", "deflate@1", nil})
			for i, r := range rows {
				if err := st.AddTried(reassemble.Hash{byte(i)}, r.kind, []string{r.tried}); err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			if _, err := newArchive(t, st, reg).Rescan(ctx); err != nil {
				t.Fatal(err)
			}
			sets, _ := st.Note("reassemble.consulted")
			for i, r := range rows {
				if got, _ := st.Tried(reassemble.Hash{byte(i)}, r.kind); !slices.Equal(got, []string{r.want}) {
					t.Errorf("%s: tried %q, want %q", r.name, got, r.want)
				}
				if r.set != nil && !slices.Contains(sets, consultedHash(r.set)+" "+strings.Join(r.set, " ")) {
					t.Errorf("%s: the store does not list %v", r.name, r.set)
				}
			}
			// Once only: a later archive leaves a former key recorded since.
			late := reassemble.Hash{byte(len(rows))}
			if err := st.AddTried(late, "k", []string{rows[0].tried}); err != nil {
				t.Fatal(err)
			}
			if _, err := newArchive(t, st, reg).Rescan(ctx); err != nil {
				t.Fatal(err)
			}
			if got, _ := st.Tried(late, "k"); !slices.Equal(got, []string{rows[0].tried}) {
				t.Errorf("migrated again: tried %q", got)
			}
		})
	}
}

// markAna takes objects its mark begins, and counts what it is offered of their kind.
type markAna struct{ mark string }

func (markAna) ID() reassemble.OpID { return reassemble.OpID{Name: "mark", Version: 1} }
func (m markAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte(m.mark))
}
func (markAna) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, errors.New("only marks")
}

// TestAnalyzerRegisteredSince: registering an analyzer opens what aes and zipcrypto left
// opaque that it proves a key of.
func TestAnalyzerRegisteredSince(t *testing.T) {
	plain := func(mark string, seed uint64) []byte { return append([]byte(mark), rnd(seed, 256<<10-len(mark))...) }
	key := bytes.Repeat([]byte{7}, 16)
	secrets := []aesana.Secret{{Name: "k", Key: key, IV: make([]byte, 16), Mode: "cbc"}}
	aesOf := func(b []byte) []byte {
		blk, _ := aes.NewCipher(key)
		out := make([]byte, len(b))
		cipher.NewCBCEncrypter(blk, make([]byte, 16)).CryptBlocks(out, b)
		return out
	}
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	add := func(name string, method uint16, data []byte) {
		if method == zip.Deflate {
			var c bytes.Buffer
			w, _ := flate.NewWriter(&c, 6)
			w.Write(data)
			w.Close()
			data, method = c.Bytes(), zip.Deflate
		}
		h := &zip.FileHeader{Name: name, Method: method, CRC32: 0x01020304, UncompressedSize64: uint64(len(data)), Flags: 1}
		if method == zip.Store {
			h.CRC32 = crc32.ChecksumIEEE(data)
		}
		data = encryptZip("260107", append([]byte("random head"), byte(h.CRC32>>24)), data)
		h.CompressedSize64 = uint64(len(data))
		w, err := zw.CreateRaw(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	// A rescan uses at once the passwords it finds: other, the larger, goes before there are any.
	marked, other := plain("MARKED FORMAT", 1), append(plain("some other thing", 2), "larger"...)
	add("marked", zip.Store, marked)
	add("other", zip.Store, other)
	add("deflated, of another CRC", zip.Deflate, []byte("text"))
	zw.Close()
	lockedAES := plain("MARKED FORMAT", 3)

	st := memstore.New()
	ctx := context.Background()
	var narrowed, full atomic.Int64
	archive := func(with bool) *reassemble.Archive {
		reg := Registry()
		if err := reg.RegisterAnalyzer(askAna{reg, &narrowed, &full}, 5); err != nil {
			t.Fatal(err)
		}
		// No aes beside zipcrypto's own search: it takes noise, so any date.
		if err := reg.RegisterAnalyzer(quietAES{aesana.New(reg, secrets)}, 10); err != nil {
			t.Fatal(err)
		}
		if with {
			if err := reg.RegisterAnalyzer(markAna{"MARKED FORMAT"}, 1); err != nil {
				t.Fatal(err)
			}
		}
		return newArchive(t, st, reg, reassemble.WithConcurrency(1))
	}
	a := archive(false)
	for name, b := range map[string][]byte{"z.zip": z.Bytes(), "a.enc": aesOf(lockedAES)} {
		if _, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: name}); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		name                       string
		with, tries, marked, other bool
	}{
		{"before", false, false, false, false},
		{"registered", true, true, true, false},
		{"its password remembered", true, true, true, true}, // so all was tried in full
		{"settled", true, false, true, true},
	} {
		a := archive(step.with)
		narrowed.Store(0)
		rep, err := a.Rescan(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if (narrowed.Load() > 0) != (step.name == "registered") {
			t.Errorf("%s: narrowed to what is new for %d", step.name, narrowed.Load())
		}
		if (rep.Tried > 0) != step.tries {
			t.Errorf("%s: tried %d", step.name, rep.Tried)
		}
		for _, x := range []struct {
			name string
			b    []byte
			want bool
		}{{"zip member", marked, step.marked}, {"aes", lockedAES, step.marked}, {"member of no known format", other, step.other}} {
			if ok, _ := a.Exists(ref(x.b).Ref.ID); ok != x.want {
				t.Errorf("%s: %s opened: %v, want %v", step.name, x.name, ok, x.want)
			}
		}
	}
}

// askAna consults reg's others and opens nothing, counting what it is narrowed to try and
// what it tries in full.
type askAna struct {
	reg            *reassemble.Registry
	narrowed, full *atomic.Int64
}

func (askAna) ID() reassemble.OpID                       { return reassemble.OpID{Name: "ask", Version: 1} }
func (askAna) SniffsHintOnly()                           {}
func (askAna) Sniff([]byte, int64, reassemble.Hint) bool { return true }
func (askAna) Fingerprint() string                       { return "f" }
func (askAna) FormerFingerprint([]string) string         { return "" }
func (askAna) Consults(string) bool                      { return true }
func (a askAna) Consulted() []reassemble.Analyzer        { return a.reg.ByteAnalyzers() }
func (a askAna) Since([]string) (reassemble.Analyzer, bool) {
	a.full = a.narrowed
	return a, true
}
func (a askAna) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	a.full.Add(1)
	return nil, errors.New("only asks")
}

// quietAES is aes, saying nothing of its taking noise nor sniffing any for others.
type quietAES struct{ aesana.Analyzer }

func (q quietAES) SniffsHintOnly() {}

// TestPackWindowInBase packs a target against a base X whose first chunk is itself a patch
// against the very bytes X's first window holds, W: the delta reads W as it is had already,
// and pack ends, keeping no recipe for W that needs W.
func TestPackWindowInBase(t *testing.T) {
	const chunk, window = 4 << 20, 4<<20 + 256<<10 // deltaChunk, and windowMargin past it
	x := rnd(98, 3*chunk)
	target := slices.Clone(x)
	for i := 128 << 10; i < len(target); i += 256 << 10 {
		target[i] ^= 0x5a
	}
	w, c0 := x[:window], x[:chunk]
	for _, tt := range []struct {
		name  string
		built bool // W is spliced from two blobs, else a blob
	}{
		{"window built", true},
		{"window a blob", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			st := memstore.New()
			reg := Registry()
			a := newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithDeltaChunks(8<<20), reassemble.WithConcurrency(4),
				reassemble.WithBuildCache(0)) // else a build kept of the window hides one waiting for itself
			ingest := func(b []byte, path string) reassemble.Hash {
				t.Helper()
				d, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: path})
				if err != nil {
					t.Fatal(err)
				}
				if err := st.SetRef(path, d.ID); err != nil {
					t.Fatal(err)
				}
				return d.ID
			}
			xh := ingest(x, "r1/tool")
			if _, err := a.Pack(ctx); err != nil { // signs it
				t.Fatal(err)
			}
			blob := func(b []byte) reassemble.InputSpec {
				t.Helper()
				f, err := st.CreateTemp()
				if err != nil {
					t.Fatal(err)
				}
				f.Write(b)
				in := ref(b)
				if err := st.AdoptBlob(f, reassemble.Digests(*in.Ref)); err != nil {
					t.Fatal(err)
				}
				return in
			}
			recipe := func(of []byte, op, analyzer string, params any, in ...reassemble.InputSpec) reassemble.InputSpec {
				t.Helper()
				p, err := json.Marshal(params)
				if err != nil {
					t.Fatal(err)
				}
				if p, err = reassemble.Canonical(p); err != nil {
					t.Fatal(err)
				}
				if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(reassemble.Digests(*ref(of).Ref)), Op: op, Params: p, Inputs: in,
					Meta: &reassemble.Meta{Analyzer: analyzer}}); err != nil {
					t.Fatal(err)
				}
				return ref(of)
			}
			segs := func(lens ...int) any {
				var s [][3]int64
				for i, n := range lens {
					s = append(s, [3]int64{int64(i), 0, int64(n)})
				}
				return map[string]any{"segments": s}
			}
			if tt.built {
				recipe(w, "splice@1", "test", segs(chunk/2, window-chunk/2), blob(w[:chunk/2]), blob(w[chunk/2:]))
			} else {
				blob(w)
			}
			patch, params, err := reg.Differ().Diff(slices.Clone(w), slices.Clone(c0))
			if err != nil {
				t.Fatal(err)
			}
			recipe(c0, "hdiffpatch@1", "delta-chunk", params, ref(w), blob(patch))
			recipe(x, "splice@1", "delta-chunks", segs(chunk, 2*chunk), ref(c0), blob(x[chunk:]))
			if err := st.TrashBlob(xh, "test"); err != nil {
				t.Fatal(err)
			}

			th := ingest(target, "r2/tool")
			rep, err := a.Pack(ctx)
			if err != nil || rep.Deltas != 1 {
				t.Fatalf("pack: %+v, %v; want a delta", rep, err)
			}
			rs, err := st.Recipes(ref(w).Ref.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rs {
				if slices.ContainsFunc(r.Inputs, func(in reassemble.InputSpec) bool { return in.Ref != nil && in.Ref.ID == xh }) {
					t.Error("the window has a recipe from the base it builds")
				}
			}
			if err := a.ReleasePins(); err != nil {
				t.Fatal(err)
			}
			if _, err := a.GC(ctx, reassemble.GCOptions{PruneRecipes: true}); err != nil {
				t.Fatal(err)
			}
			for _, h := range []reassemble.Hash{xh, th, ref(w).Ref.ID} {
				if _, err := a.Verify(ctx, h, true); err != nil {
					t.Errorf("after gc: %v", err)
				}
			}
		})
	}
}

// memberProbe calls sniff for each object the analyzers are offered, and wants none.
type memberProbe struct{ sniff func(hint reassemble.Hint) }

func (memberProbe) ID() reassemble.OpID { return reassemble.OpID{Name: "memberprobe", Version: 1} }
func (p memberProbe) Sniff(_ []byte, _ int64, hint reassemble.Hint) bool {
	p.sniff(hint)
	return false
}
func (memberProbe) Analyze(context.Context, reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, nil
}

// lateTar is tar's analyzer, but no member is to be ingested before the whole is read.
type lateTar struct{ tarana.Analyzer }

func (l lateTar) Stream(ctx context.Context, r io.Reader, size int64, span func(reassemble.Span) error) error {
	return l.Analyzer.Stream(ctx, r, size, func(s reassemble.Span) error {
		s.Final = false
		return span(s)
	})
}

// TestStreamQueued: a member read but not being ingested yet is shown as queued, not under way.
func TestStreamQueued(t *testing.T) {
	files := []file{{"a", bytes.Repeat([]byte("a1"), 700)}, {"b", bytes.Repeat([]byte("b2"), 700)}}
	reg := Registry()
	if err := reg.ReplaceAnalyzer(lateTar{}); err != nil {
		t.Fatal(err)
	}
	var a *reassemble.Archive
	got := map[string][]reassemble.ChunkState{}
	probe := memberProbe{func(hint reassemble.Hint) {
		if hint.Path != "a" && hint.Path != "b" || got[hint.Path] != nil {
			return
		}
		for _, c := range a.Chunks(nil) {
			if c.Kind == "analyze" && len(c.States) >= 4 {
				got[hint.Path] = []reassemble.ChunkState{c.States[1], c.States[3]} // a header before each
			}
		}
	}}
	if err := reg.RegisterAnalyzer(probe, 1<<20); err != nil {
		t.Fatal(err)
	}
	a = newArchive(t, memstore.New(), reg, reassemble.WithConcurrency(1), reassemble.WithProgressMin(0))
	if _, err := a.Ingest(context.Background(), bytes.NewReader(makeTar(files)), reassemble.Hint{Path: "x.tar"}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]reassemble.ChunkState{
		"a": {reassemble.ChunkActive, reassemble.ChunkQueued},
		"b": {reassemble.ChunkDone, reassemble.ChunkActive},
	} {
		if !slices.Equal(got[path], want) {
			t.Errorf("as %s is ingested: %v, want %v", path, got[path], want)
		}
	}
}

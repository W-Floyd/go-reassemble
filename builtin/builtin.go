// Package builtin registers this module's ops and analyzers.
package builtin

import (
	reassemble "github.com/W-Floyd/go-reassemble"
	adpcm5ana "github.com/W-Floyd/go-reassemble/analyze/adpcm5"
	"github.com/W-Floyd/go-reassemble/analyze/aerith"
	"github.com/W-Floyd/go-reassemble/analyze/bootimg"
	"github.com/W-Floyd/go-reassemble/analyze/carve"
	celzxana "github.com/W-Floyd/go-reassemble/analyze/celzx"
	"github.com/W-Floyd/go-reassemble/analyze/cerom"
	"github.com/W-Floyd/go-reassemble/analyze/cpio"
	"github.com/W-Floyd/go-reassemble/analyze/cpioscan"
	"github.com/W-Floyd/go-reassemble/analyze/deflate"
	"github.com/W-Floyd/go-reassemble/analyze/efd"
	"github.com/W-Floyd/go-reassemble/analyze/elfsym"
	"github.com/W-Floyd/go-reassemble/analyze/erofs"
	"github.com/W-Floyd/go-reassemble/analyze/exfat"
	"github.com/W-Floyd/go-reassemble/analyze/ext4"
	"github.com/W-Floyd/go-reassemble/analyze/f3s"
	"github.com/W-Floyd/go-reassemble/analyze/fat"
	"github.com/W-Floyd/go-reassemble/analyze/fdt"
	"github.com/W-Floyd/go-reassemble/analyze/gpt"
	"github.com/W-Floyd/go-reassemble/analyze/gzip"
	"github.com/W-Floyd/go-reassemble/analyze/imxboot"
	"github.com/W-Floyd/go-reassemble/analyze/kimage"
	"github.com/W-Floyd/go-reassemble/analyze/lgu"
	"github.com/W-Floyd/go-reassemble/analyze/lkrom"
	lz4ana "github.com/W-Floyd/go-reassemble/analyze/lz4"
	"github.com/W-Floyd/go-reassemble/analyze/mbr"
	"github.com/W-Floyd/go-reassemble/analyze/mbrpack"
	partcloneana "github.com/W-Floyd/go-reassemble/analyze/partclone"
	"github.com/W-Floyd/go-reassemble/analyze/qcdt"
	"github.com/W-Floyd/go-reassemble/analyze/rif4"
	"github.com/W-Floyd/go-reassemble/analyze/signedimg"
	"github.com/W-Floyd/go-reassemble/analyze/singleimg"
	"github.com/W-Floyd/go-reassemble/analyze/sparse"
	"github.com/W-Floyd/go-reassemble/analyze/splash"
	sqliteblobana "github.com/W-Floyd/go-reassemble/analyze/sqliteblob"
	"github.com/W-Floyd/go-reassemble/analyze/squashfs"
	"github.com/W-Floyd/go-reassemble/analyze/super"
	"github.com/W-Floyd/go-reassemble/analyze/tagrec"
	"github.com/W-Floyd/go-reassemble/analyze/tar"
	"github.com/W-Floyd/go-reassemble/analyze/ubi"
	"github.com/W-Floyd/go-reassemble/analyze/ubifs"
	"github.com/W-Floyd/go-reassemble/analyze/uimage"
	"github.com/W-Floyd/go-reassemble/analyze/vdex"
	xzana "github.com/W-Floyd/go-reassemble/analyze/xz"
	"github.com/W-Floyd/go-reassemble/analyze/zimage"
	"github.com/W-Floyd/go-reassemble/analyze/zip"
	zipcryptoana "github.com/W-Floyd/go-reassemble/analyze/zipcrypto"
	zipvfsana "github.com/W-Floyd/go-reassemble/analyze/zipvfs"
	zlibseqana "github.com/W-Floyd/go-reassemble/analyze/zlibseq"
	"github.com/W-Floyd/go-reassemble/analyze/zlibstream"
	zstdana "github.com/W-Floyd/go-reassemble/analyze/zstd"
	"github.com/W-Floyd/go-reassemble/ops/adpcm5"
	"github.com/W-Floyd/go-reassemble/ops/adpcm5wav"
	"github.com/W-Floyd/go-reassemble/ops/aerithhdr"
	"github.com/W-Floyd/go-reassemble/ops/aescbc"
	"github.com/W-Floyd/go-reassemble/ops/aesctr"
	"github.com/W-Floyd/go-reassemble/ops/blockmap"
	"github.com/W-Floyd/go-reassemble/ops/cdex"
	"github.com/W-Floyd/go-reassemble/ops/celzx"
	"github.com/W-Floyd/go-reassemble/ops/dtb"
	"github.com/W-Floyd/go-reassemble/ops/hdiffpatch"
	"github.com/W-Floyd/go-reassemble/ops/inflate"
	"github.com/W-Floyd/go-reassemble/ops/lguxor"
	"github.com/W-Floyd/go-reassemble/ops/lz4"
	"github.com/W-Floyd/go-reassemble/ops/lz4blocks"
	"github.com/W-Floyd/go-reassemble/ops/lzma"
	"github.com/W-Floyd/go-reassemble/ops/lzoblocks"
	"github.com/W-Floyd/go-reassemble/ops/partclone"
	"github.com/W-Floyd/go-reassemble/ops/preflate"
	"github.com/W-Floyd/go-reassemble/ops/rankflate"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/ops/sqliteblob"
	"github.com/W-Floyd/go-reassemble/ops/verity"
	"github.com/W-Floyd/go-reassemble/ops/xz"
	"github.com/W-Floyd/go-reassemble/ops/zipcrypto"
	"github.com/W-Floyd/go-reassemble/ops/zipvfs"
	zlibop "github.com/W-Floyd/go-reassemble/ops/zlib"
	"github.com/W-Floyd/go-reassemble/ops/zlibblocks"
	"github.com/W-Floyd/go-reassemble/ops/zlibseq"
	"github.com/W-Floyd/go-reassemble/ops/zstd"
	"github.com/W-Floyd/go-reassemble/ops/zstdblocks"
)

// Ops are every built-in op version. A released version is never removed from this list.
func Ops() []reassemble.Op {
	return []reassemble.Op{splice.Op{}, blockmap.Op{}, inflate.Op{}, preflate.Op{}, rankflate.Op{}, aescbc.Op{}, aesctr.Op{}, zipcrypto.Op{}, hdiffpatch.Op{}, zipvfs.Op{}, zipvfs.Op2{}, zlibop.Op{}, sqliteblob.Op{}, partclone.Op{}, lzoblocks.Op{}, lzoblocks.Op2{}, lz4.Op{}, lz4blocks.Op{}, zlibblocks.Op{}, lzma.Op{}, zlibseq.Op{}, dtb.Op{}, xz.Op{}, verity.Op{}, cdex.Op{}, cdex.Op2{}, lguxor.Op{}, aerithhdr.Op{}, celzx.Op{}, adpcm5.Op{}, adpcm5wav.Op{}, zstd.Op{}, zstd.Op2{}, zstdblocks.Op{}}
}

// Registry returns a registry with every built-in op and analyzer. Its zipcrypto and aerith
// analyzers have no passwords: replace them with ones that have a secrets directory's.
func Registry() *reassemble.Registry {
	r := reassemble.NewRegistry()
	for _, op := range Ops() {
		if err := r.RegisterOp(op); err != nil {
			panic(err)
		}
	}
	r.SetDiffer(hdiffpatch.Differ{})
	for _, a := range []struct {
		a reassemble.Analyzer
		p int
	}{{aerith.New(nil), 311}, {lgu.Analyzer{}, 310}, {zip.Analyzer{}, 300}, {gzip.Analyzer{}, 250}, {tar.Analyzer{}, 200}, {ext4.Analyzer{}, 150}, {squashfs.Analyzer{}, 149}, {erofs.Analyzer{}, 148}, {ubifs.Analyzer{}, 148}, {sparse.Analyzer{}, 147}, {super.Analyzer{}, 147}, {mbrpack.Analyzer{}, 147}, {ubi.Analyzer{}, 146}, {partcloneana.Analyzer{}, 145}, {f3s.Analyzer{}, 144}, {exfat.Analyzer{}, 144}, {fat.Analyzer{}, 143}, {efd.Analyzer{}, 143}, {efd.Stream{}, 142}, {mbr.Analyzer{}, 141}, {gpt.Analyzer{}, 141}, {bootimg.Analyzer{}, 140}, {celzxana.Analyzer{}, 139}, {singleimg.Analyzer{}, 139}, {cerom.Analyzer{}, 138}, {qcdt.Analyzer{}, 135}, {fdt.Analyzer{}, 134}, {lkrom.Analyzer{}, 133}, {uimage.Analyzer{}, 132}, {signedimg.Analyzer{}, 131}, {zimage.Analyzer{}, 130}, {kimage.Analyzer{}, 129}, {tagrec.Analyzer{}, 125}, {splash.Analyzer{}, 124}, {vdex.Analyzer{}, 123}, {elfsym.Analyzer{}, 122}, {rif4.Analyzer{}, 122}, {adpcm5ana.Analyzer{}, 122}, {adpcm5ana.WAV{}, 122}, {xzana.Analyzer{}, 121}, {zstdana.Analyzer{}, 121}, {lz4ana.Analyzer{}, 120}, {cpio.Analyzer{}, 100}, {zipvfsana.Analyzer{}, 90}, {zipvfsana.NDSC{}, 89}, {zlibseqana.HAFZ{}, 85}, {sqliteblobana.Analyzer{}, 80}, {zlibstream.Analyzer{}, 60}, {deflate.Analyzer{}, 50}, {zipcryptoana.New(r, nil), 40}, {cerom.Scan{}, 2}, {imxboot.Analyzer{}, 1}, {cpioscan.Analyzer{}, 0}, {zlibseqana.Scan{}, -1}, {carve.Analyzer{}, -2}} {
		if err := r.RegisterAnalyzer(a.a, a.p); err != nil {
			panic(err)
		}
	}
	return r
}

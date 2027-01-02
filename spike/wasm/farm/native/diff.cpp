// What ops/hdiffpatch's Differ does, as a module that imports nothing but WASI's stubs: one thread, and
// the same settings as internal/hdiffpatch, so the same patches.
#include <stdlib.h>
#include <stdint.h>
#include <vector>
#include "HDiffPatch/libHDiffPatch/HDiff/diff.h"
#include "HDiffPatch/libHDiffPatch/HPatch/patch.h"
#include "HDiffPatch/compress_plugin_demo.h"
#include "libsais/libsais.h"
#include "libsais/libsais64.h"

#define API(name) extern "C" __attribute__((export_name(#name)))

extern int _hdiff_is_out_diff_info;

extern "C" int32_t hdp_sais32(const uint8_t *t, int32_t *sa, int32_t n, int) { return libsais(t, sa, n, 0, 0) ? -1 : 0; }
extern "C" int32_t hdp_sais64(const uint8_t *t, int64_t *sa, int64_t n, int) { return libsais64(t, sa, n, 0, 0) ? -1 : 0; }

// A throw traps. The host drops the instance and the server diffs the chunk itself.
extern "C" void *__cxa_allocate_exception(size_t) { __builtin_trap(); }
extern "C" void __cxa_throw(void *, void *, void *(*)(void *)) { __builtin_trap(); }

static std::vector<unsigned char> out;

static hpatch_BOOL write(const hpatch_TStreamOutput *, hpatch_StreamPos_t pos, const unsigned char *d, const unsigned char *e) {
	size_t end = (size_t)pos + (e - d);
	if (out.size() < end) out.resize(end);
	memcpy(out.data() + pos, d, e - d);
	return hpatch_TRUE;
}

API(alloc) unsigned char *alloc(size_t n) { return (unsigned char *)malloc(n); }
API(release) void release(unsigned char *p) { free(p); }

// diff leaves both inputs scrambled, and the patch at result() until the next.
API(diff) size_t diff(unsigned char *base, size_t basen, unsigned char *target, size_t targetn, int level, int dict, int score, int block) {
	_hdiff_is_out_diff_info = 0;
	out.clear();
	hpatch_TStreamOutput o = {};
	o.streamSize = ~(hpatch_StreamPos_t)0;
	o.write = write;
	TCompressPlugin_zstd z = zstdCompressPlugin;
	z.compress_level = level;
	z.dict_bits = dict;
	z.thread_num = 1;
	create_single_compressed_diff_block(target, target + targetn, base, base + basen, &o, &z.base, kDefaultPatchStepMemSize, block, score, false, 1);
	return out.size();
}
API(result) unsigned char *result() { return out.data(); }
// unzstd gives 0 if the n bytes at p do not hold exactly size.
API(unzstd) int unzstd(unsigned char *to, size_t size, const unsigned char *p, size_t n) { return ZSTD_decompress(to, size, p, n) == size; }

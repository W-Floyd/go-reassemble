// The C face of the vendored HDiffPatch for cgo: no C++ exception crosses it.
#include "hdp.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <exception>
#include <vector>
#ifdef __linux__
#include <sys/mman.h>
#endif
#include "HDiffPatch/libHDiffPatch/HDiff/diff.h"
#include "HDiffPatch/libHDiffPatch/HPatch/patch.h"
#include "HDiffPatch/compress_plugin_demo.h"
#include "HDiffPatch/decompress_plugin_demo.h"

extern "C" int hdpGoRead(uintptr_t h, uint64_t pos, unsigned char *p, size_t n);
extern "C" int hdpGoWrite(uintptr_t h, uint64_t pos, unsigned char *p, size_t n);
extern int _hdiff_is_out_diff_info; // diff.cpp prints progress to stdout unless 0

namespace {

struct goIn {
	hpatch_TStreamInput base;
	uintptr_t h;
};

hpatch_BOOL goRead(const hpatch_TStreamInput *s, hpatch_StreamPos_t pos, unsigned char *d, unsigned char *e) {
	if (e == d) return hpatch_TRUE;
	return hdpGoRead(((const goIn *)s->streamImport)->h, pos, d, (size_t)(e - d)) == 0;
}

void initIn(goIn *in, uintptr_t h, uint64_t n) {
	memset(in, 0, sizeof(*in));
	in->base.streamImport = in;
	in->base.streamSize = n;
	in->base.read = goRead;
	in->h = h;
}

struct goOut {
	hpatch_TStreamOutput base;
	uintptr_t h;
};

hpatch_BOOL goWrite(const hpatch_TStreamOutput *s, hpatch_StreamPos_t pos, const unsigned char *d, const unsigned char *e) {
	if (e == d) return hpatch_TRUE;
	return hdpGoWrite(((const goOut *)s->streamImport)->h, pos, (unsigned char *)d, (size_t)(e - d)) == 0;
}

// vecOut collects a patch, which the diff may write back into to fill in its header; with
// no vector it only measures.
struct vecOut {
	hpatch_TStreamOutput base;
	std::vector<unsigned char> *v;
	uint64_t size;
};

hpatch_BOOL vecWrite(const hpatch_TStreamOutput *s, hpatch_StreamPos_t pos, const unsigned char *d, const unsigned char *e) {
	vecOut *o = (vecOut *)s->streamImport;
	uint64_t end = pos + (uint64_t)(e - d);
	if (o->v) {
		if (o->v->size() < end) o->v->resize((size_t)end);
		memcpy(o->v->data() + pos, d, (size_t)(e - d));
	}
	if (end > o->size) o->size = end;
	return hpatch_TRUE;
}

void initVec(vecOut *o, std::vector<unsigned char> *v) {
	memset(o, 0, sizeof(*o));
	o->base.streamImport = o;
	o->base.streamSize = ~(hpatch_StreamPos_t)0;
	o->base.write = vecWrite;
	o->v = v;
}

// threads above 1 runs zstd's workers, whose output differs from one thread's: patches are
// checked by rebuilding, not by their bytes.
TCompressPlugin_zstd zstdPlugin(int level, int dictBits, int threads) {
	TCompressPlugin_zstd p = zstdCompressPlugin;
	p.compress_level = level;
	p.dict_bits = dictBits;
	p.thread_num = threads < 8 ? threads : 8; // ZstdThreads
	return p;
}

void setErr(char *err, size_t cap, const char *msg) { snprintf(err, cap, "%s", msg); }

void give(std::vector<unsigned char> *v, hdp_patch *out) {
	out->data = v->data();
	out->size = v->size();
	out->vec = v;
}

} // namespace

extern "C" int hdp_diff_mem(unsigned char *newp, size_t newn, unsigned char *oldp, size_t oldn,
		int level, int dict_bits, int match_score, size_t block, int threads,
		hdp_patch *out, char *err, size_t errcap) {
	_hdiff_is_out_diff_info = 0;
	std::vector<unsigned char> *v = 0;
	try {
		v = new std::vector<unsigned char>();
		vecOut o;
		initVec(&o, v);
		TCompressPlugin_zstd z = zstdPlugin(level, dict_bits, threads);
		create_single_compressed_diff_block(newp, newp + newn, oldp, oldp + oldn, &o.base, &z.base,
				kDefaultPatchStepMemSize, block, match_score, false, (size_t)threads);
		give(v, out);
		return 0;
	} catch (std::exception &e) {
		setErr(err, errcap, e.what());
	} catch (...) {
		setErr(err, errcap, "unknown C++ exception");
	}
	delete v;
	return -1;
}

extern "C" int hdp_diff_stream(uintptr_t newh, uint64_t newn, uintptr_t oldh, uint64_t oldn,
		int level, int dict_bits, size_t block, hdp_patch *out, uint64_t *size,
		char *err, size_t errcap) {
	_hdiff_is_out_diff_info = 0;
	std::vector<unsigned char> *v = 0;
	try {
		if (out) v = new std::vector<unsigned char>();
		goIn n, o;
		initIn(&n, newh, newn);
		initIn(&o, oldh, oldn);
		vecOut w;
		initVec(&w, v);
		TCompressPlugin_zstd z = zstdPlugin(level, dict_bits, 1);
		create_single_compressed_diff_stream(&n.base, &o.base, &w.base, &z.base,
				kDefaultPatchStepMemSize, block, 0);
		*size = w.size;
		if (out) give(v, out);
		return 0;
	} catch (std::exception &e) {
		setErr(err, errcap, e.what());
	} catch (...) {
		setErr(err, errcap, "unknown C++ exception");
	}
	delete v;
	return -1;
}

extern "C" void hdp_patch_free(hdp_patch *p) {
	delete (std::vector<unsigned char> *)p->vec;
	p->vec = 0;
	p->data = 0;
	p->size = 0;
}

namespace {

struct listener {
	sspatch_listener_t base;
	size_t ioCache;
	uint64_t maxStep;
	uint64_t newn, oldn;
	hdp_info *info;
	unsigned char *cache;
	const char *err;
};

hpatch_BOOL onDiffInfo(sspatch_listener_t *l, const hpatch_singleCompressedDiffInfo *info,
		hpatch_TDecompress **plugin, unsigned char **cache, unsigned char **cacheEnd) {
	listener *s = (listener *)l->import;
	hdp_info *o = s->info;
	o->new_size = info->newDataSize;
	o->old_size = info->oldDataSize;
	o->uncompressed_size = info->uncompressedSize;
	o->compressed_size = info->compressedSize;
	o->cover_count = info->coverCount;
	o->step_mem = info->stepMemSize;
	snprintf(o->compress_type, sizeof(o->compress_type), "%s", info->compressType);
	if (info->newDataSize != s->newn || info->oldDataSize != s->oldn) {
		s->err = "patch is for other sizes";
		return hpatch_FALSE;
	}
	if (info->stepMemSize > s->maxStep) {
		s->err = "patch needs too large a step";
		return hpatch_FALSE;
	}
	if (info->compressedSize == 0) {
		*plugin = 0;
	} else if (zstdDecompressPlugin.is_can_open(info->compressType)) {
		*plugin = &zstdDecompressPlugin;
	} else {
		s->err = "patch is not compressed with zstd";
		return hpatch_FALSE;
	}
	size_t n = (size_t)info->stepMemSize + s->ioCache;
	s->cache = (unsigned char *)malloc(n);
	if (!s->cache) {
		s->err = "out of memory";
		return hpatch_FALSE;
	}
	*cache = s->cache;
	*cacheEnd = s->cache + n;
	return hpatch_TRUE;
}

} // namespace

extern "C" int hdp_patch_stream(uintptr_t oldh, uint64_t oldn, uintptr_t diffh, uint64_t diffn,
		uintptr_t outh, uint64_t newn, size_t io_cache, uint64_t max_step,
		hdp_info *info, char *err, size_t errcap) {
	goIn o, d;
	initIn(&o, oldh, oldn);
	initIn(&d, diffh, diffn);
	goOut w;
	memset(&w, 0, sizeof(w));
	w.base.streamImport = &w;
	w.base.streamSize = newn;
	w.base.write = goWrite;
	w.h = outh;
	listener l;
	memset(&l, 0, sizeof(l));
	l.base.import = &l;
	l.base.onDiffInfo = onDiffInfo;
	l.ioCache = io_cache < hpatch_kStreamCacheSize * 3 ? hpatch_kStreamCacheSize * 3 : io_cache;
	l.maxStep = max_step;
	l.newn = newn;
	l.oldn = oldn;
	l.info = info;
	memset(info, 0, sizeof(*info));
	hpatch_BOOL ok = patch_single_stream(&l.base, &w.base, &o.base, &d.base, 0, 0, 1);
	free(l.cache);
	if (!ok) {
		setErr(err, errcap, l.err ? l.err : "patch failed");
		return -1;
	}
	return 0;
}

extern "C" void *hdp_zstd_new(int level, int window_log, uint64_t pledged, int workers) {
	ZSTD_CCtx *c = ZSTD_createCCtx();
	if (!c) return 0;
	size_t r = ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, level);
	if (!ZSTD_isError(r)) r = ZSTD_CCtx_setParameter(c, ZSTD_c_windowLog, window_log);
	if (!ZSTD_isError(r) && workers > 1) r = ZSTD_CCtx_setParameter(c, ZSTD_c_nbWorkers, workers);
	if (!ZSTD_isError(r)) r = ZSTD_CCtx_setPledgedSrcSize(c, pledged);
	if (ZSTD_isError(r)) {
		ZSTD_freeCCtx(c);
		return 0;
	}
	return c;
}

extern "C" int hdp_zstd_feed(void *ctx, const unsigned char *p, size_t n, int end, uint64_t *size) {
	ZSTD_CCtx *c = (ZSTD_CCtx *)ctx;
	unsigned char buf[1 << 16];
	ZSTD_inBuffer in = {p, n, 0};
	for (;;) {
		ZSTD_outBuffer out = {buf, sizeof(buf), 0};
		size_t r = ZSTD_compressStream2(c, &out, &in, end ? ZSTD_e_end : ZSTD_e_continue);
		if (ZSTD_isError(r)) return -1;
		*size += out.pos;
		if (end ? r == 0 : in.pos == in.size) return 0;
	}
}

extern "C" void hdp_zstd_free(void *ctx) { ZSTD_freeCCtx((ZSTD_CCtx *)ctx); }

extern "C" int hdp_huge = 1;

// hdp_hugepages advises Linux, while hdp_huge is set, to back the 2 MiB-aligned part of
// [p, p+n) with huge pages, compacting memory for them on fault. HDiffPatch's suffix array
// is zeroed before libsais sees it; collapsing it (MADV_COLLAPSE) failed on a fragmented
// server, so it is not advised.
extern "C" void hdp_hugepages(void *p, size_t n) {
#ifdef __linux__
	if (!hdp_huge) return;
	const uintptr_t huge = 2 << 20;
	uintptr_t start = ((uintptr_t)p + huge - 1) & ~(huge - 1), end = ((uintptr_t)p + n) & ~(huge - 1);
	if (end <= start) return;
	madvise((void *)start, end - start, MADV_HUGEPAGE);
#else
	(void)p; (void)n;
#endif
}
